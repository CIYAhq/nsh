//! FastCDC + SIMD BLAKE3 Resumable Delta File Transfer Engine.
//!
//! Uses `fastcdc::v2020` content-defined chunking (default 64 KiB min / 256 KiB avg /
//! 1 MiB max, plus a smaller profile for unit tests) paired with per-chunk and
//! whole-file `blake3` hashes to support both `rsync`-class delta deduplication and
//! exact-chunk resumption after mid-transfer disconnects.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use fastcdc::v2020::{
    AVERAGE_MAX, AVERAGE_MIN, FastCDC, MAXIMUM_MAX, MAXIMUM_MIN, MINIMUM_MAX, MINIMUM_MIN,
    StreamCDC,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Protocol version for the NSH FastCDC file-sync wire protocol (v1).
pub const FILE_SYNC_PROTOCOL_VERSION: u16 = 1;

/// Protocol version 2 supporting zero-bloat streaming, adaptive Zstd, and parallel QUIC bulk stripes.
pub const FILE_SYNC_PROTOCOL_V2: u16 = 2;

/// Capability flag: peer supports adaptive Zstd block/chunk compression.
pub const SYNC_FLAG_ZSTD: u32 = 1 << 0;

/// Capability flag: peer supports raw QUIC bulk stripe streams.
pub const SYNC_FLAG_QUIC_BULK: u32 = 1 << 1;

/// Capability flag: peer supports dedicated raw PQ-TLS-1.3 TCP bulk streams (`ALPN = nsh-bulk/1`).
pub const SYNC_FLAG_TCP_BULK: u32 = 1 << 2;

/// Bit shift for the 4-bit stripe count hint packed into `HelloV2.flags` (bits `8..=11`).
pub const SYNC_FLAG_STRIPE_HINT_SHIFT: u32 = 8;

/// Bitmask for the 4-bit stripe count hint in `HelloV2.flags` (bits `8..=11`).
pub const SYNC_FLAG_STRIPE_HINT_MASK: u32 = 0x0F << SYNC_FLAG_STRIPE_HINT_SHIFT;

/// Encodes an optional stripe count hint (`1..=15`) into `HelloV2.flags` bits `8..=11`.
///
/// `None` or `Some(0)` encodes `0` (defer to server default). Values above `15` clamp to `15`.
#[inline]
pub fn encode_stripe_hint(stripes: Option<u16>) -> u32 {
    match stripes {
        Some(n) if n > 0 => {
            ((u32::from(n.min(0x0F))) << SYNC_FLAG_STRIPE_HINT_SHIFT) & SYNC_FLAG_STRIPE_HINT_MASK
        }
        _ => 0,
    }
}

/// Decodes an optional stripe count hint from `HelloV2.flags` bits `8..=11`.
///
/// Returns `None` if no explicit hint was encoded (`0`).
#[inline]
pub fn decode_stripe_hint(flags: u32) -> Option<u16> {
    let raw = ((flags & SYNC_FLAG_STRIPE_HINT_MASK) >> SYNC_FLAG_STRIPE_HINT_SHIFT) as u16;
    if raw == 0 { None } else { Some(raw) }
}

/// Transfer mode: fixed-block zero-bloat streaming transfer.
pub const SYNC_MODE_STREAM: u8 = 0;

/// Transfer mode: FastCDC content-defined delta transfer.
pub const SYNC_MODE_DELTA: u8 = 1;

/// Maximum wire string / manifest / chunk / bitmap sizes to defend against malformed frames.
const MAX_WIRE_PATH_LEN: usize = 64 * 1024;
const MAX_WIRE_CHUNKS: usize = 4_000_000;
const MAX_WIRE_CHUNK_DATA: usize = MAXIMUM_MAX;
const MAX_WIRE_BITMAP_LEN: usize = 4 * 1024 * 1024;
const MAX_WIRE_STREAM_PAYLOAD: usize = crate::stream_io::MAX_STREAM_BLOCK_SIZE as usize + 65_536;
const MAX_WIRE_CHUNK_V2_PAYLOAD: usize = MAX_WIRE_CHUNK_DATA + 65_536;

/// Monotonic counter for generating collision-free atomic temp file names.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Errors returned by the FastCDC + BLAKE3 delta transfer engine.
#[derive(Debug, Error)]
pub enum DeltaError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid FastCDC chunk profile (min={min}, avg={avg}, max={max}): {reason}")]
    InvalidProfile {
        min: usize,
        avg: usize,
        max: usize,
        reason: &'static str,
    },

    #[error("missing chunk index {index} (hash {hash}) required to reconstruct destination file")]
    MissingChunk { index: u32, hash: String },

    #[error("chunk {index} length mismatch: expected {expected} bytes, got {actual}")]
    ChunkLengthMismatch {
        index: u32,
        expected: u32,
        actual: usize,
    },

    #[error("chunk {index} BLAKE3 hash mismatch: expected {expected}, got {actual}")]
    ChunkHashMismatch {
        index: u32,
        expected: String,
        actual: String,
    },

    #[error("final file integrity mismatch: expected BLAKE3 {expected}, got {actual}")]
    IntegrityMismatch { expected: String, actual: String },

    #[error("final file size mismatch: expected {expected} bytes, wrote {actual}")]
    FileSizeMismatch { expected: u64, actual: u64 },

    #[error("wire decode error: {0}")]
    WireDecode(String),

    #[error("chunk count overflow: file has more than u32::MAX chunks")]
    ChunkCountOverflow,
}

/// Content-defined chunking size parameters for `fastcdc::v2020`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkProfile {
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
}

impl ChunkProfile {
    /// Production NSH profile: 64 KiB min / 256 KiB avg / 1 MiB max.
    pub const DEFAULT: Self = Self {
        min_size: 64 * 1024,
        avg_size: 256 * 1024,
        max_size: 1024 * 1024,
    };

    /// Smaller profile suited for unit tests and small files: 8 KiB min / 32 KiB avg / 128 KiB max.
    pub const SMALL: Self = Self {
        min_size: 8 * 1024,
        avg_size: 32 * 1024,
        max_size: 128 * 1024,
    };

    /// Validate that chunk parameters satisfy `fastcdc::v2020` invariants.
    pub fn validate(&self) -> Result<(), DeltaError> {
        let err = |reason: &'static str| DeltaError::InvalidProfile {
            min: self.min_size,
            avg: self.avg_size,
            max: self.max_size,
            reason,
        };
        if !(MINIMUM_MIN..=MINIMUM_MAX).contains(&self.min_size) {
            return Err(err("min_size out of supported range"));
        }
        if !(AVERAGE_MIN..=AVERAGE_MAX).contains(&self.avg_size) {
            return Err(err("avg_size out of supported range"));
        }
        if !(MAXIMUM_MIN..=MAXIMUM_MAX).contains(&self.max_size) {
            return Err(err("max_size out of supported range"));
        }
        if !(self.min_size <= self.avg_size && self.avg_size <= self.max_size) {
            return Err(err("must satisfy min_size <= avg_size <= max_size"));
        }
        if !self.min_size.is_multiple_of(2)
            || !self.avg_size.is_multiple_of(2)
            || !self.max_size.is_multiple_of(2)
        {
            return Err(err("min_size, avg_size, and max_size must be even"));
        }
        Ok(())
    }
}

impl Default for ChunkProfile {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Metadata for a single content-defined chunk inside a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkMeta {
    pub index: u32,
    pub offset: u64,
    pub length: u32,
    pub hash: [u8; 32],
}

/// Complete FastCDC + BLAKE3 manifest for a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileManifest {
    pub file_size: u64,
    pub total_hash: [u8; 32],
    pub chunks: Vec<ChunkMeta>,
}

/// Computed delta transfer plan reconciling source, existing destination, and partial resume state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaPlan {
    /// Source chunk indices that must be requested from the sender.
    pub missing_chunks: Vec<u32>,
    /// `(src_chunk_index, dst_existing_offset)` pairs reusable directly from an existing destination file.
    pub reusable_chunks: Vec<(u32, u64)>,
    /// Source chunk indices already present in `partial_received_hashes` (skipped on resume).
    pub already_received_chunks: Vec<u32>,
    /// Total size of the target file in bytes.
    pub total_bytes: u64,
    /// Number of payload bytes corresponding to `missing_chunks`.
    pub bytes_to_transfer: u64,
}

/// Transfer summary returned after atomically applying chunks and verifying file integrity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransferStats {
    pub total_bytes: u64,
    pub bytes_transferred: u64,
    pub chunks_reused: u32,
    pub chunks_sent: u32,
    pub savings_pct: f64,
}

/// Stream a file from disk and compute its FastCDC + BLAKE3 [`FileManifest`] using [`ChunkProfile::DEFAULT`].
pub fn compute_manifest(path: impl AsRef<Path>) -> Result<FileManifest, DeltaError> {
    compute_manifest_with_profile(path, ChunkProfile::DEFAULT)
}

/// Stream a file from disk and compute its FastCDC + BLAKE3 [`FileManifest`] with an explicit [`ChunkProfile`].
pub fn compute_manifest_with_profile(
    path: impl AsRef<Path>,
    profile: ChunkProfile,
) -> Result<FileManifest, DeltaError> {
    profile.validate()?;
    let file = File::open(path.as_ref())?;
    let reader = BufReader::with_capacity(256 * 1024, file);
    compute_manifest_from_reader(reader, profile)
}

/// Compute a [`FileManifest`] by streaming any [`Read`] source with `fastcdc::v2020::StreamCDC`.
pub fn compute_manifest_from_reader<R: Read>(
    reader: R,
    profile: ChunkProfile,
) -> Result<FileManifest, DeltaError> {
    profile.validate()?;
    let chunker = StreamCDC::new(reader, profile.min_size, profile.avg_size, profile.max_size);

    let mut total_hasher = blake3::Hasher::new();
    let mut chunks = Vec::new();
    let mut total_size: u64 = 0;

    for (idx, chunk_res) in chunker.enumerate() {
        let chunk = chunk_res.map_err(std::io::Error::from)?;
        let index = u32::try_from(idx).map_err(|_| DeltaError::ChunkCountOverflow)?;
        let length = u32::try_from(chunk.length).map_err(|_| DeltaError::ChunkCountOverflow)?;

        total_hasher.update(&chunk.data);
        let chunk_hash = *blake3::hash(&chunk.data).as_bytes();

        chunks.push(ChunkMeta {
            index,
            offset: chunk.offset,
            length,
            hash: chunk_hash,
        });
        total_size += chunk.length as u64;
    }

    Ok(FileManifest {
        file_size: total_size,
        total_hash: *total_hasher.finalize().as_bytes(),
        chunks,
    })
}

/// Compute a [`FileManifest`] directly from an in-memory byte slice using `fastcdc::v2020::FastCDC`.
pub fn compute_manifest_from_bytes(
    data: &[u8],
    profile: ChunkProfile,
) -> Result<FileManifest, DeltaError> {
    profile.validate()?;
    let chunker = FastCDC::new(data, profile.min_size, profile.avg_size, profile.max_size);
    let total_hash = *blake3::hash(data).as_bytes();
    let mut chunks = Vec::new();

    for (idx, chunk) in chunker.enumerate() {
        let index = u32::try_from(idx).map_err(|_| DeltaError::ChunkCountOverflow)?;
        let length = u32::try_from(chunk.length).map_err(|_| DeltaError::ChunkCountOverflow)?;
        let slice = &data[chunk.offset..chunk.offset + chunk.length];
        let hash = *blake3::hash(slice).as_bytes();

        chunks.push(ChunkMeta {
            index,
            offset: chunk.offset as u64,
            length,
            hash,
        });
    }

    Ok(FileManifest {
        file_size: data.len() as u64,
        total_hash,
        chunks,
    })
}

/// Read a single chunk from an already-open [`File`] using positional I/O
/// ([`crate::stream_io::read_exact_at`]), avoiding repeated `File::open` syscalls.
///
/// Optionally verifies that the chunk's BLAKE3 digest matches `meta.hash`.
pub fn read_chunk_from_open_file(
    file: &File,
    meta: &ChunkMeta,
    verify_hash: bool,
) -> Result<Vec<u8>, DeltaError> {
    let mut buf = vec![0u8; meta.length as usize];
    crate::stream_io::read_exact_at(file, &mut buf, meta.offset)?;
    if verify_hash {
        let actual = *blake3::hash(&buf).as_bytes();
        if actual != meta.hash {
            return Err(DeltaError::ChunkHashMismatch {
                index: meta.index,
                expected: hex::encode(meta.hash),
                actual: hex::encode(actual),
            });
        }
    }
    Ok(buf)
}

/// Read and verify a single chunk from a source file according to its [`ChunkMeta`].
pub fn read_chunk_from_file(
    path: impl AsRef<Path>,
    meta: &ChunkMeta,
) -> Result<Vec<u8>, DeltaError> {
    let file = File::open(path.as_ref())?;
    read_chunk_from_open_file(&file, meta, true)
}

/// Compute an exact delta and resumption plan.
///
/// For each chunk in `src_manifest`:
/// 1. If its BLAKE3 hash is in `partial_received_hashes`, it was already received during an
///    earlier interrupted attempt and is recorded in `already_received_chunks` (not re-requested).
/// 2. Else if `existing_dst_manifest_opt` contains a chunk with identical `(hash, length)`, it is
///    recorded in `reusable_chunks` as `(src_chunk_index, existing_dst_offset)`.
/// 3. Else it is added to `missing_chunks` for wire transfer.
pub fn compute_delta_plan(
    src_manifest: &FileManifest,
    existing_dst_manifest_opt: Option<&FileManifest>,
    partial_received_hashes: &HashSet<[u8; 32]>,
) -> DeltaPlan {
    let mut dst_index: HashMap<([u8; 32], u32), u64> = HashMap::new();
    if let Some(dst_manifest) = existing_dst_manifest_opt {
        dst_index.reserve(dst_manifest.chunks.len());
        for c in &dst_manifest.chunks {
            dst_index.entry((c.hash, c.length)).or_insert(c.offset);
        }
    }

    let mut missing_chunks = Vec::new();
    let mut reusable_chunks = Vec::new();
    let mut already_received_chunks = Vec::new();
    let mut bytes_to_transfer: u64 = 0;

    for chunk in &src_manifest.chunks {
        if partial_received_hashes.contains(&chunk.hash) {
            already_received_chunks.push(chunk.index);
        } else if let Some(&dst_offset) = dst_index.get(&(chunk.hash, chunk.length)) {
            reusable_chunks.push((chunk.index, dst_offset));
        } else {
            missing_chunks.push(chunk.index);
            bytes_to_transfer += u64::from(chunk.length);
        }
    }

    DeltaPlan {
        missing_chunks,
        reusable_chunks,
        already_received_chunks,
        total_bytes: src_manifest.file_size,
        bytes_to_transfer,
    }
}

/// Atomically reconstruct `dst_path` from `received_chunks` (keyed by chunk BLAKE3 hash) and
/// optional `existing_src_opt`, verify final BLAKE3 hash matches `src_manifest.total_hash`, and
/// atomically rename the verified temporary file into place.
///
/// For chunks not present in `received_chunks`, this function reuses matching chunks from
/// `existing_src_opt` (checking the same offset first in O(1), then falling back to content-indexed
/// lookup for shifted-offset edits).
pub fn apply_chunks_to_file(
    dst_path: impl AsRef<Path>,
    existing_src_opt: Option<&Path>,
    src_manifest: &FileManifest,
    received_chunks: &HashMap<[u8; 32], Vec<u8>>,
) -> Result<TransferStats, DeltaError> {
    apply_chunks_internal(dst_path.as_ref(), existing_src_opt, src_manifest, None, received_chunks)
}

/// Same as [`apply_chunks_to_file`], but uses a precomputed [`DeltaPlan`] to locate reusable
/// chunks in `existing_src_opt` without re-scanning the existing file even when offsets shifted.
pub fn apply_chunks_with_plan(
    dst_path: impl AsRef<Path>,
    existing_src_opt: Option<&Path>,
    src_manifest: &FileManifest,
    plan: &DeltaPlan,
    received_chunks: &HashMap<[u8; 32], Vec<u8>>,
) -> Result<TransferStats, DeltaError> {
    apply_chunks_internal(
        dst_path.as_ref(),
        existing_src_opt,
        src_manifest,
        Some(plan),
        received_chunks,
    )
}

fn apply_chunks_internal(
    dst_path: &Path,
    existing_src_opt: Option<&Path>,
    src_manifest: &FileManifest,
    plan_opt: Option<&DeltaPlan>,
    received_chunks: &HashMap<[u8; 32], Vec<u8>>,
) -> Result<TransferStats, DeltaError> {
    let parent = dst_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = dst_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let unique = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path: PathBuf = parent.join(format!(
        ".nsh-tmp-{file_name}-{}-{unique}",
        std::process::id()
    ));

    // Pre-build reusable offset map from DeltaPlan if provided.
    let plan_reusable: HashMap<u32, u64> = plan_opt
        .map(|p| p.reusable_chunks.iter().copied().collect())
        .unwrap_or_default();

    let mut existing_file = match existing_src_opt {
        Some(p) if p.exists() => Some(File::open(p)?),
        _ => None,
    };
    let existing_len = match &existing_file {
        Some(f) => f.metadata()?.len(),
        None => 0,
    };

    // Lazy fallback index if a chunk was shifted in `existing_src_opt` and no DeltaPlan was given.
    let mut lazy_existing_index: Option<HashMap<([u8; 32], u32), u64>> = None;

    let write_result = (|| -> Result<TransferStats, DeltaError> {
        let tmp_file = File::create(&tmp_path)?;
        let mut writer = BufWriter::with_capacity(256 * 1024, tmp_file);
        let mut total_hasher = blake3::Hasher::new();

        let mut written_bytes: u64 = 0;
        let mut bytes_transferred: u64 = 0;
        let mut chunks_reused: u32 = 0;
        let mut chunks_sent: u32 = 0;
        let mut reusable_buf = Vec::new();

        for chunk in &src_manifest.chunks {
            if let Some(data) = received_chunks.get(&chunk.hash) {
                if data.len() != chunk.length as usize {
                    return Err(DeltaError::ChunkLengthMismatch {
                        index: chunk.index,
                        expected: chunk.length,
                        actual: data.len(),
                    });
                }
                let actual = *blake3::hash(data).as_bytes();
                if actual != chunk.hash {
                    return Err(DeltaError::ChunkHashMismatch {
                        index: chunk.index,
                        expected: hex::encode(chunk.hash),
                        actual: hex::encode(actual),
                    });
                }
                writer.write_all(data)?;
                total_hasher.update(data);
                written_bytes += data.len() as u64;
                bytes_transferred += data.len() as u64;
                chunks_sent += 1;
                continue;
            }

            // Try to reuse from existing_src_opt.
            let Some(ref mut src_file) = existing_file else {
                return Err(DeltaError::MissingChunk {
                    index: chunk.index,
                    hash: hex::encode(chunk.hash),
                });
            };

            let len = chunk.length as usize;
            reusable_buf.resize(len, 0);

            let mut found = false;

            // 1. Exact offset from precomputed DeltaPlan.
            if let Some(&dst_offset) = plan_reusable.get(&chunk.index)
                && dst_offset.saturating_add(chunk.length as u64) <= existing_len
            {
                src_file.seek(SeekFrom::Start(dst_offset))?;
                src_file.read_exact(&mut reusable_buf)?;
                if *blake3::hash(&reusable_buf).as_bytes() == chunk.hash {
                    found = true;
                }
            }

            // 2. Fast-path probe at identical byte offset (covers in-place edits in O(1)).
            if !found && chunk.offset.saturating_add(chunk.length as u64) <= existing_len {
                src_file.seek(SeekFrom::Start(chunk.offset))?;
                src_file.read_exact(&mut reusable_buf)?;
                if *blake3::hash(&reusable_buf).as_bytes() == chunk.hash {
                    found = true;
                }
            }

            // 3. Fallback: build content-addressed index of existing file (handles shifted offsets).
            if !found {
                let idx_map = match &mut lazy_existing_index {
                    Some(map) => map,
                    None => {
                        let mut map = HashMap::new();
                        if let Some(existing_path) = existing_src_opt {
                            for profile in [ChunkProfile::DEFAULT, ChunkProfile::SMALL] {
                                if let Ok(m) = compute_manifest_with_profile(existing_path, profile) {
                                    for c in m.chunks {
                                        map.entry((c.hash, c.length)).or_insert(c.offset);
                                    }
                                }
                            }
                        }
                        lazy_existing_index.insert(map)
                    }
                };
                if let Some(&dst_offset) = idx_map.get(&(chunk.hash, chunk.length))
                    && dst_offset.saturating_add(chunk.length as u64) <= existing_len
                {
                    src_file.seek(SeekFrom::Start(dst_offset))?;
                    src_file.read_exact(&mut reusable_buf)?;
                    if *blake3::hash(&reusable_buf).as_bytes() == chunk.hash {
                        found = true;
                    }
                }
            }

            if !found {
                return Err(DeltaError::MissingChunk {
                    index: chunk.index,
                    hash: hex::encode(chunk.hash),
                });
            }

            writer.write_all(&reusable_buf)?;
            total_hasher.update(&reusable_buf);
            written_bytes += len as u64;
            chunks_reused += 1;
        }

        writer.flush()?;
        let inner_file = writer.into_inner().map_err(|e| e.into_error())?;
        inner_file.sync_all()?;

        if written_bytes != src_manifest.file_size {
            return Err(DeltaError::FileSizeMismatch {
                expected: src_manifest.file_size,
                actual: written_bytes,
            });
        }

        let final_hash = *total_hasher.finalize().as_bytes();
        if final_hash != src_manifest.total_hash {
            return Err(DeltaError::IntegrityMismatch {
                expected: hex::encode(src_manifest.total_hash),
                actual: hex::encode(final_hash),
            });
        }

        let savings_pct = if src_manifest.file_size == 0 {
            100.0
        } else {
            ((1.0 - (bytes_transferred as f64 / src_manifest.file_size as f64)) * 100.0)
                .clamp(0.0, 100.0)
        };

        Ok(TransferStats {
            total_bytes: src_manifest.file_size,
            bytes_transferred,
            chunks_reused,
            chunks_sent,
            savings_pct,
        })
    })();

    match write_result {
        Ok(stats) => {
            if let Err(err) = fs::rename(&tmp_path, dst_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(DeltaError::Io(err));
            }
            Ok(stats)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// High-level convenience helper performing a complete local FastCDC + BLAKE3 delta
/// synchronization from `src_path` to `dst_path`, reusing unchanged chunks from `dst_path`
/// if it already exists.
pub fn sync_files_with_delta(
    src_path: impl AsRef<Path>,
    dst_path: impl AsRef<Path>,
    profile: ChunkProfile,
) -> anyhow::Result<TransferStats> {
    use anyhow::Context;

    let src_path = src_path.as_ref();
    let dst_path = dst_path.as_ref();

    let src_manifest = compute_manifest_with_profile(src_path, profile)
        .with_context(|| format!("failed to compute source manifest for {}", src_path.display()))?;
    let existing_manifest = if dst_path.exists() {
        Some(
            compute_manifest_with_profile(dst_path, profile).with_context(|| {
                format!(
                    "failed to compute existing destination manifest for {}",
                    dst_path.display()
                )
            })?,
        )
    } else {
        None
    };

    let plan = compute_delta_plan(&src_manifest, existing_manifest.as_ref(), &HashSet::new());
    let mut received = HashMap::with_capacity(plan.missing_chunks.len());
    for &idx in &plan.missing_chunks {
        let meta = &src_manifest.chunks[idx as usize];
        let bytes = read_chunk_from_file(src_path, meta)
            .with_context(|| format!("failed to read source chunk {idx}"))?;
        received.insert(meta.hash, bytes);
    }

    let existing_ref = dst_path.exists().then_some(dst_path);
    let stats = apply_chunks_with_plan(dst_path, existing_ref, &src_manifest, &plan, &received)
        .with_context(|| format!("failed to apply chunks to {}", dst_path.display()))?;
    Ok(stats)
}

// ============================================================================
// Compact Binary & Serde Wire Messages
// ============================================================================

/// Initial handshake message advertising file path, size, and FastCDC profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSyncHello {
    pub protocol_version: u16,
    pub file_path: String,
    pub file_size: u64,
    pub profile: ChunkProfile,
}

/// Wire message carrying a file's FastCDC + BLAKE3 manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSyncManifest {
    pub manifest: FileManifest,
}

/// Receiver's response listing the exact chunk indices missing from local state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSyncNeedChunks {
    pub missing_chunks: Vec<u32>,
}

/// Single chunk data frame transferred over a QUIC/H2 stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSyncChunk {
    pub index: u32,
    pub offset: u64,
    pub hash: [u8; 32],
    pub data: Vec<u8>,
}

/// Completion confirmation with final BLAKE3 digest and transfer accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSyncComplete {
    pub total_hash: [u8; 32],
    pub total_bytes: u64,
    pub bytes_transferred: u64,
    pub chunks_reused: u32,
    pub chunks_sent: u32,
}

mod bytes_serde {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Bytes, D::Error> {
        let v = Vec::<u8>::deserialize(deserializer)?;
        Ok(Bytes::from(v))
    }
}

/// Tagged envelope of all compact binary FileSync wire messages (v1 tags `0x01..=0x05`,
/// v2 tags `0x10..=0x14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileSyncMessage {
    Hello(FileSyncHello),
    Manifest(FileSyncManifest),
    NeedChunks(FileSyncNeedChunks),
    Chunk(FileSyncChunk),
    Complete(FileSyncComplete),
    /// Protocol v2 handshake advertising quick signature, capabilities, and optional resume bitmap.
    HelloV2 {
        protocol_version: u16,
        flags: u32,
        file_path: String,
        file_size: u64,
        block_size: u32,
        profile: ChunkProfile,
        quick_sig: [u8; 32],
        dst_exists_hint: u8,
        have_bitmap: Vec<u8>,
    },
    /// Protocol v2 mode negotiation response selecting Stream (`0`) or Delta (`1`) mode and
    /// optional parallel QUIC bulk stripe parameters.
    ModeSelect {
        mode: u8,
        flags: u32,
        file_size: u64,
        block_size: u32,
        quick_sig: [u8; 32],
        have_bitmap: Vec<u8>,
        transfer_id: u64,
        stream_token: [u8; 16],
        stripe_count: u16,
    },
    /// Protocol v2 fixed-size streaming block with codec tag (`CODEC_RAW` / `CODEC_ZSTD`).
    StreamBlock {
        block_index: u32,
        offset: u64,
        raw_len: u32,
        codec: u8,
        #[serde(with = "bytes_serde")]
        payload: Bytes,
    },
    /// Protocol v2 end-of-stream integrity digest and transfer accounting.
    StreamEnd {
        total_hash: [u8; 32],
        total_bytes: u64,
        wire_bytes_sent: u64,
    },
    /// Protocol v2 FastCDC delta chunk with codec tag (`CODEC_RAW` / `CODEC_ZSTD`).
    ChunkV2 {
        index: u32,
        offset: u64,
        raw_len: u32,
        codec: u8,
        hash: [u8; 32],
        #[serde(with = "bytes_serde")]
        payload: Bytes,
    },
}

const TAG_HELLO: u8 = 0x01;
const TAG_MANIFEST: u8 = 0x02;
const TAG_NEED_CHUNKS: u8 = 0x03;
const TAG_CHUNK: u8 = 0x04;
const TAG_COMPLETE: u8 = 0x05;

const TAG_HELLO_V2: u8 = 0x10;
const TAG_MODE_SELECT: u8 = 0x11;
const TAG_STREAM_BLOCK: u8 = 0x12;
const TAG_STREAM_END: u8 = 0x13;
const TAG_CHUNK_V2: u8 = 0x14;

impl FileSyncMessage {
    /// Encode this wire message into a compact binary buffer.
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::new();
        self.encode_into(&mut buf);
        buf.freeze()
    }

    /// Append this wire message's compact binary representation to `dst`.
    pub fn encode_into(&self, dst: &mut BytesMut) {
        match self {
            FileSyncMessage::Hello(msg) => {
                let path_bytes = msg.file_path.as_bytes();
                dst.reserve(1 + 2 + 4 + path_bytes.len() + 8 + 12);
                dst.put_u8(TAG_HELLO);
                dst.put_u16(msg.protocol_version);
                dst.put_u32(path_bytes.len() as u32);
                dst.put_slice(path_bytes);
                dst.put_u64(msg.file_size);
                dst.put_u32(msg.profile.min_size as u32);
                dst.put_u32(msg.profile.avg_size as u32);
                dst.put_u32(msg.profile.max_size as u32);
            }
            FileSyncMessage::Manifest(msg) => {
                let m = &msg.manifest;
                dst.reserve(1 + 8 + 32 + 4 + m.chunks.len() * (4 + 8 + 4 + 32));
                dst.put_u8(TAG_MANIFEST);
                dst.put_u64(m.file_size);
                dst.put_slice(&m.total_hash);
                dst.put_u32(m.chunks.len() as u32);
                for c in &m.chunks {
                    dst.put_u32(c.index);
                    dst.put_u64(c.offset);
                    dst.put_u32(c.length);
                    dst.put_slice(&c.hash);
                }
            }
            FileSyncMessage::NeedChunks(msg) => {
                dst.reserve(1 + 4 + msg.missing_chunks.len() * 4);
                dst.put_u8(TAG_NEED_CHUNKS);
                dst.put_u32(msg.missing_chunks.len() as u32);
                for &idx in &msg.missing_chunks {
                    dst.put_u32(idx);
                }
            }
            FileSyncMessage::Chunk(msg) => {
                dst.reserve(1 + 4 + 8 + 32 + 4 + msg.data.len());
                dst.put_u8(TAG_CHUNK);
                dst.put_u32(msg.index);
                dst.put_u64(msg.offset);
                dst.put_slice(&msg.hash);
                dst.put_u32(msg.data.len() as u32);
                dst.put_slice(&msg.data);
            }
            FileSyncMessage::Complete(msg) => {
                dst.reserve(1 + 32 + 8 + 8 + 4 + 4);
                dst.put_u8(TAG_COMPLETE);
                dst.put_slice(&msg.total_hash);
                dst.put_u64(msg.total_bytes);
                dst.put_u64(msg.bytes_transferred);
                dst.put_u32(msg.chunks_reused);
                dst.put_u32(msg.chunks_sent);
            }
            FileSyncMessage::HelloV2 {
                protocol_version,
                flags,
                file_path,
                file_size,
                block_size,
                profile,
                quick_sig,
                dst_exists_hint,
                have_bitmap,
            } => {
                let path_bytes = file_path.as_bytes();
                dst.reserve(
                    1 + 2 + 4 + 4 + path_bytes.len() + 8 + 4 + 12 + 32 + 1 + 4 + have_bitmap.len(),
                );
                dst.put_u8(TAG_HELLO_V2);
                dst.put_u16(*protocol_version);
                dst.put_u32(*flags);
                dst.put_u32(path_bytes.len() as u32);
                dst.put_slice(path_bytes);
                dst.put_u64(*file_size);
                dst.put_u32(*block_size);
                dst.put_u32(profile.min_size as u32);
                dst.put_u32(profile.avg_size as u32);
                dst.put_u32(profile.max_size as u32);
                dst.put_slice(quick_sig);
                dst.put_u8(*dst_exists_hint);
                dst.put_u32(have_bitmap.len() as u32);
                dst.put_slice(have_bitmap);
            }
            FileSyncMessage::ModeSelect {
                mode,
                flags,
                file_size,
                block_size,
                quick_sig,
                have_bitmap,
                transfer_id,
                stream_token,
                stripe_count,
            } => {
                dst.reserve(1 + 1 + 4 + 8 + 4 + 32 + 4 + have_bitmap.len() + 8 + 16 + 2);
                dst.put_u8(TAG_MODE_SELECT);
                dst.put_u8(*mode);
                dst.put_u32(*flags);
                dst.put_u64(*file_size);
                dst.put_u32(*block_size);
                dst.put_slice(quick_sig);
                dst.put_u32(have_bitmap.len() as u32);
                dst.put_slice(have_bitmap);
                dst.put_u64(*transfer_id);
                dst.put_slice(stream_token);
                dst.put_u16(*stripe_count);
            }
            FileSyncMessage::StreamBlock {
                block_index,
                offset,
                raw_len,
                codec,
                payload,
            } => {
                dst.reserve(1 + 4 + 8 + 4 + 1 + 4 + payload.len());
                dst.put_u8(TAG_STREAM_BLOCK);
                dst.put_u32(*block_index);
                dst.put_u64(*offset);
                dst.put_u32(*raw_len);
                dst.put_u8(*codec);
                dst.put_u32(payload.len() as u32);
                dst.put_slice(payload);
            }
            FileSyncMessage::StreamEnd {
                total_hash,
                total_bytes,
                wire_bytes_sent,
            } => {
                dst.reserve(1 + 32 + 8 + 8);
                dst.put_u8(TAG_STREAM_END);
                dst.put_slice(total_hash);
                dst.put_u64(*total_bytes);
                dst.put_u64(*wire_bytes_sent);
            }
            FileSyncMessage::ChunkV2 {
                index,
                offset,
                raw_len,
                codec,
                hash,
                payload,
            } => {
                dst.reserve(1 + 4 + 8 + 4 + 1 + 32 + 4 + payload.len());
                dst.put_u8(TAG_CHUNK_V2);
                dst.put_u32(*index);
                dst.put_u64(*offset);
                dst.put_u32(*raw_len);
                dst.put_u8(*codec);
                dst.put_slice(hash);
                dst.put_u32(payload.len() as u32);
                dst.put_slice(payload);
            }
        }
    }

    /// Decode a wire message from a compact binary slice.
    pub fn decode(mut src: &[u8]) -> Result<Self, DeltaError> {
        let msg = Self::decode_from(&mut src)?;
        if !src.is_empty() {
            return Err(DeltaError::WireDecode(format!(
                "trailing {} bytes after message",
                src.len()
            )));
        }
        Ok(msg)
    }

    /// Decode one wire message from the front of `src`, advancing the slice.
    pub fn decode_from(src: &mut &[u8]) -> Result<Self, DeltaError> {
        ensure_remaining(src, 1)?;
        let tag = src.get_u8();
        match tag {
            TAG_HELLO => {
                ensure_remaining(src, 2 + 4)?;
                let protocol_version = src.get_u16();
                let path_len = src.get_u32() as usize;
                if path_len > MAX_WIRE_PATH_LEN {
                    return Err(DeltaError::WireDecode("file_path exceeds limit".into()));
                }
                ensure_remaining(src, path_len + 8 + 12)?;
                let path_slice = &src[..path_len];
                let file_path = std::str::from_utf8(path_slice)
                    .map_err(|e| DeltaError::WireDecode(format!("invalid UTF-8 path: {e}")))?
                    .to_owned();
                src.advance(path_len);
                let file_size = src.get_u64();
                let profile = ChunkProfile {
                    min_size: src.get_u32() as usize,
                    avg_size: src.get_u32() as usize,
                    max_size: src.get_u32() as usize,
                };
                profile.validate()?;
                Ok(FileSyncMessage::Hello(FileSyncHello {
                    protocol_version,
                    file_path,
                    file_size,
                    profile,
                }))
            }
            TAG_MANIFEST => {
                ensure_remaining(src, 8 + 32 + 4)?;
                let file_size = src.get_u64();
                let total_hash = read_hash32(src)?;
                let chunk_count = src.get_u32() as usize;
                if chunk_count > MAX_WIRE_CHUNKS {
                    return Err(DeltaError::WireDecode("manifest chunk count exceeds limit".into()));
                }
                let entry_bytes = chunk_count
                    .checked_mul(4 + 8 + 4 + 32)
                    .ok_or_else(|| DeltaError::WireDecode("chunk byte length overflow".into()))?;
                ensure_remaining(src, entry_bytes)?;
                let mut chunks = Vec::with_capacity(chunk_count);
                for _ in 0..chunk_count {
                    let index = src.get_u32();
                    let offset = src.get_u64();
                    let length = src.get_u32();
                    let hash = read_hash32(src)?;
                    chunks.push(ChunkMeta {
                        index,
                        offset,
                        length,
                        hash,
                    });
                }
                Ok(FileSyncMessage::Manifest(FileSyncManifest {
                    manifest: FileManifest {
                        file_size,
                        total_hash,
                        chunks,
                    },
                }))
            }
            TAG_NEED_CHUNKS => {
                ensure_remaining(src, 4)?;
                let count = src.get_u32() as usize;
                if count > MAX_WIRE_CHUNKS {
                    return Err(DeltaError::WireDecode("missing_chunks count exceeds limit".into()));
                }
                let byte_len = count
                    .checked_mul(4)
                    .ok_or_else(|| DeltaError::WireDecode("missing_chunks overflow".into()))?;
                ensure_remaining(src, byte_len)?;
                let mut missing_chunks = Vec::with_capacity(count);
                for _ in 0..count {
                    missing_chunks.push(src.get_u32());
                }
                Ok(FileSyncMessage::NeedChunks(FileSyncNeedChunks {
                    missing_chunks,
                }))
            }
            TAG_CHUNK => {
                ensure_remaining(src, 4 + 8 + 32 + 4)?;
                let index = src.get_u32();
                let offset = src.get_u64();
                let hash = read_hash32(src)?;
                let data_len = src.get_u32() as usize;
                if data_len > MAX_WIRE_CHUNK_DATA {
                    return Err(DeltaError::WireDecode("chunk payload exceeds max limit".into()));
                }
                ensure_remaining(src, data_len)?;
                let data = src[..data_len].to_vec();
                src.advance(data_len);
                Ok(FileSyncMessage::Chunk(FileSyncChunk {
                    index,
                    offset,
                    hash,
                    data,
                }))
            }
            TAG_COMPLETE => {
                ensure_remaining(src, 32 + 8 + 8 + 4 + 4)?;
                let total_hash = read_hash32(src)?;
                let total_bytes = src.get_u64();
                let bytes_transferred = src.get_u64();
                let chunks_reused = src.get_u32();
                let chunks_sent = src.get_u32();
                Ok(FileSyncMessage::Complete(FileSyncComplete {
                    total_hash,
                    total_bytes,
                    bytes_transferred,
                    chunks_reused,
                    chunks_sent,
                }))
            }
            TAG_HELLO_V2 => {
                ensure_remaining(src, 2 + 4 + 4)?;
                let protocol_version = src.get_u16();
                let flags = src.get_u32();
                let path_len = src.get_u32() as usize;
                if path_len > MAX_WIRE_PATH_LEN {
                    return Err(DeltaError::WireDecode("HelloV2 file_path exceeds limit".into()));
                }
                ensure_remaining(src, path_len + 8 + 4 + 12 + 32 + 1 + 4)?;
                let file_path = std::str::from_utf8(&src[..path_len])
                    .map_err(|e| DeltaError::WireDecode(format!("invalid UTF-8 path: {e}")))?
                    .to_owned();
                src.advance(path_len);
                let file_size = src.get_u64();
                let block_size = src.get_u32();
                validate_wire_block_size(block_size)?;
                let profile = ChunkProfile {
                    min_size: src.get_u32() as usize,
                    avg_size: src.get_u32() as usize,
                    max_size: src.get_u32() as usize,
                };
                profile.validate()?;
                let quick_sig = read_hash32(src)?;
                let dst_exists_hint = src.get_u8();
                let bitmap_len = src.get_u32() as usize;
                if bitmap_len > MAX_WIRE_BITMAP_LEN {
                    return Err(DeltaError::WireDecode(
                        "HelloV2 have_bitmap exceeds limit".into(),
                    ));
                }
                ensure_remaining(src, bitmap_len)?;
                let have_bitmap = src[..bitmap_len].to_vec();
                src.advance(bitmap_len);
                Ok(FileSyncMessage::HelloV2 {
                    protocol_version,
                    flags,
                    file_path,
                    file_size,
                    block_size,
                    profile,
                    quick_sig,
                    dst_exists_hint,
                    have_bitmap,
                })
            }
            TAG_MODE_SELECT => {
                ensure_remaining(src, 1 + 4 + 8 + 4 + 32 + 4)?;
                let mode = src.get_u8();
                if mode != SYNC_MODE_STREAM && mode != SYNC_MODE_DELTA {
                    return Err(DeltaError::WireDecode(format!(
                        "invalid ModeSelect mode {mode}"
                    )));
                }
                let flags = src.get_u32();
                let file_size = src.get_u64();
                let block_size = src.get_u32();
                validate_wire_block_size(block_size)?;
                let quick_sig = read_hash32(src)?;
                let bitmap_len = src.get_u32() as usize;
                if bitmap_len > MAX_WIRE_BITMAP_LEN {
                    return Err(DeltaError::WireDecode(
                        "ModeSelect have_bitmap exceeds limit".into(),
                    ));
                }
                ensure_remaining(src, bitmap_len + 8 + 16 + 2)?;
                let have_bitmap = src[..bitmap_len].to_vec();
                src.advance(bitmap_len);
                let transfer_id = src.get_u64();
                let mut stream_token = [0u8; 16];
                stream_token.copy_from_slice(&src[..16]);
                src.advance(16);
                let stripe_count = src.get_u16();
                Ok(FileSyncMessage::ModeSelect {
                    mode,
                    flags,
                    file_size,
                    block_size,
                    quick_sig,
                    have_bitmap,
                    transfer_id,
                    stream_token,
                    stripe_count,
                })
            }
            TAG_STREAM_BLOCK => {
                ensure_remaining(src, 4 + 8 + 4 + 1 + 4)?;
                let block_index = src.get_u32();
                let offset = src.get_u64();
                let raw_len = src.get_u32();
                if raw_len > crate::stream_io::MAX_STREAM_BLOCK_SIZE {
                    return Err(DeltaError::WireDecode(format!(
                        "StreamBlock raw_len {raw_len} exceeds MAX_STREAM_BLOCK_SIZE"
                    )));
                }
                let codec = src.get_u8();
                validate_wire_codec(codec)?;
                let payload_len = src.get_u32() as usize;
                if payload_len > MAX_WIRE_STREAM_PAYLOAD {
                    return Err(DeltaError::WireDecode(
                        "StreamBlock payload exceeds max limit".into(),
                    ));
                }
                if codec == crate::stream_io::CODEC_RAW && payload_len != raw_len as usize {
                    return Err(DeltaError::WireDecode(format!(
                        "StreamBlock raw payload length {payload_len} != raw_len {raw_len}"
                    )));
                }
                ensure_remaining(src, payload_len)?;
                let payload = Bytes::copy_from_slice(&src[..payload_len]);
                src.advance(payload_len);
                Ok(FileSyncMessage::StreamBlock {
                    block_index,
                    offset,
                    raw_len,
                    codec,
                    payload,
                })
            }
            TAG_STREAM_END => {
                ensure_remaining(src, 32 + 8 + 8)?;
                let total_hash = read_hash32(src)?;
                let total_bytes = src.get_u64();
                let wire_bytes_sent = src.get_u64();
                Ok(FileSyncMessage::StreamEnd {
                    total_hash,
                    total_bytes,
                    wire_bytes_sent,
                })
            }
            TAG_CHUNK_V2 => {
                ensure_remaining(src, 4 + 8 + 4 + 1 + 32 + 4)?;
                let index = src.get_u32();
                let offset = src.get_u64();
                let raw_len = src.get_u32();
                if raw_len as usize > MAX_WIRE_CHUNK_DATA {
                    return Err(DeltaError::WireDecode(format!(
                        "ChunkV2 raw_len {raw_len} exceeds MAX_WIRE_CHUNK_DATA"
                    )));
                }
                let codec = src.get_u8();
                validate_wire_codec(codec)?;
                let hash = read_hash32(src)?;
                let payload_len = src.get_u32() as usize;
                if payload_len > MAX_WIRE_CHUNK_V2_PAYLOAD {
                    return Err(DeltaError::WireDecode(
                        "ChunkV2 payload exceeds max limit".into(),
                    ));
                }
                if codec == crate::stream_io::CODEC_RAW && payload_len != raw_len as usize {
                    return Err(DeltaError::WireDecode(format!(
                        "ChunkV2 raw payload length {payload_len} != raw_len {raw_len}"
                    )));
                }
                ensure_remaining(src, payload_len)?;
                let payload = Bytes::copy_from_slice(&src[..payload_len]);
                src.advance(payload_len);
                Ok(FileSyncMessage::ChunkV2 {
                    index,
                    offset,
                    raw_len,
                    codec,
                    hash,
                    payload,
                })
            }
            other => Err(DeltaError::WireDecode(format!(
                "unknown FileSyncMessage tag 0x{other:02x}"
            ))),
        }
    }
}

fn ensure_remaining(src: &[u8], needed: usize) -> Result<(), DeltaError> {
    if src.len() < needed {
        return Err(DeltaError::WireDecode(format!(
            "truncated frame: need {needed} bytes, have {}",
            src.len()
        )));
    }
    Ok(())
}

fn read_hash32(src: &mut &[u8]) -> Result<[u8; 32], DeltaError> {
    ensure_remaining(src, 32)?;
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&src[..32]);
    src.advance(32);
    Ok(hash)
}

fn validate_wire_block_size(block_size: u32) -> Result<(), DeltaError> {
    if block_size == 0 {
        return Ok(());
    }
    let chunk_len = blake3::CHUNK_LEN as u32;
    if block_size < chunk_len
        || block_size > crate::stream_io::MAX_STREAM_BLOCK_SIZE
        || !block_size.is_power_of_two()
    {
        return Err(DeltaError::WireDecode(format!(
            "invalid wire block_size {block_size}"
        )));
    }
    Ok(())
}

fn validate_wire_codec(codec: u8) -> Result<(), DeltaError> {
    if codec != crate::stream_io::CODEC_RAW && codec != crate::stream_io::CODEC_ZSTD {
        return Err(DeltaError::WireDecode(format!(
            "unsupported wire codec {codec}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64* PRNG for repeatable, high-entropy test payloads.
    fn fill_pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut x = seed.max(1);
        for chunk in out.chunks_mut(8) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let val = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&val[..n]);
        }
        out
    }

    fn temp_test_dir(name: &str) -> PathBuf {
        let unique = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-transfer-delta-{name}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fastcdc_delta_4mb_with_64kb_middle_edit_saves_over_90pct() {
        let dir = temp_test_dir("4mb-64kb-edit");
        let existing_path = dir.join("existing.bin");
        let src_path = dir.join("updated.bin");
        let dst_path = dir.join("reconstructed.bin");

        let file_len = 4 * 1024 * 1024; // 4 MiB
        let original = fill_pseudo_random(file_len, 0xDEAD_BEEF_CAFE_BABE);
        let mut modified = original.clone();
        // Overwrite 64 KiB right in the middle.
        let edit_offset = 2 * 1024 * 1024;
        let edit_len = 64 * 1024;
        let patch = fill_pseudo_random(edit_len, 0x1234_5678_9ABC_DEF0);
        modified[edit_offset..edit_offset + edit_len].copy_from_slice(&patch);

        fs::write(&existing_path, &original).unwrap();
        fs::write(&src_path, &modified).unwrap();

        // Use SMALL profile (8 KiB / 32 KiB / 128 KiB) for high-granularity delta on 4 MiB.
        let profile = ChunkProfile::SMALL;
        let existing_manifest = compute_manifest_with_profile(&existing_path, profile).unwrap();
        let src_manifest = compute_manifest_with_profile(&src_path, profile).unwrap();

        // Verify streaming and slice-based FastCDC produce byte-for-byte identical manifests.
        let slice_manifest = compute_manifest_from_bytes(&modified, profile).unwrap();
        assert_eq!(src_manifest, slice_manifest);

        let plan = compute_delta_plan(&src_manifest, Some(&existing_manifest), &HashSet::new());
        assert!(!plan.missing_chunks.is_empty());
        assert!(!plan.reusable_chunks.is_empty());

        // Transfer ONLY the missing chunks.
        let mut received = HashMap::new();
        for &idx in &plan.missing_chunks {
            let meta = &src_manifest.chunks[idx as usize];
            let chunk_bytes = read_chunk_from_file(&src_path, meta).unwrap();
            received.insert(meta.hash, chunk_bytes);
        }

        let stats = apply_chunks_to_file(&dst_path, Some(&existing_path), &src_manifest, &received)
            .unwrap();

        assert_eq!(stats.total_bytes, file_len as u64);
        assert!(
            stats.savings_pct > 90.0,
            "expected >90% savings on 4 MiB file with 64 KiB edit, got {:.2}% ({} / {} bytes transferred)",
            stats.savings_pct,
            stats.bytes_transferred,
            stats.total_bytes
        );

        let reconstructed = fs::read(&dst_path).unwrap();
        assert_eq!(reconstructed, modified);
        assert_eq!(
            *blake3::hash(&reconstructed).as_bytes(),
            src_manifest.total_hash
        );

        // Also verify DEFAULT profile (64 KiB / 256 KiB / 1 MiB) end-to-end on the same 4 MiB file.
        let dst_default = dir.join("reconstructed_default.bin");
        let exist_def = compute_manifest(&existing_path).unwrap();
        let src_def = compute_manifest(&src_path).unwrap();
        let plan_def = compute_delta_plan(&src_def, Some(&exist_def), &HashSet::new());
        let mut received_def = HashMap::new();
        for &idx in &plan_def.missing_chunks {
            let meta = &src_def.chunks[idx as usize];
            received_def.insert(meta.hash, read_chunk_from_file(&src_path, meta).unwrap());
        }
        let stats_def =
            apply_chunks_with_plan(&dst_default, Some(&existing_path), &src_def, &plan_def, &received_def)
                .unwrap();
        assert_eq!(fs::read(&dst_default).unwrap(), modified);
        assert!(stats_def.savings_pct > 80.0, "default profile savings {:.2}%", stats_def.savings_pct);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fastcdc_delta_handles_insertion_shifted_offsets() {
        let dir = temp_test_dir("shifted-insert");
        let existing_path = dir.join("old.bin");
        let src_path = dir.join("new.bin");
        let dst_path = dir.join("out.bin");

        let original = fill_pseudo_random(2 * 1024 * 1024, 0xAAAA_BBBB);
        let inserted = fill_pseudo_random(13_337, 0xCCCC_DDDD);
        let mut modified = Vec::with_capacity(original.len() + inserted.len());
        modified.extend_from_slice(&original[..1024 * 1024]);
        modified.extend_from_slice(&inserted);
        modified.extend_from_slice(&original[1024 * 1024..]);

        fs::write(&existing_path, &original).unwrap();
        fs::write(&src_path, &modified).unwrap();

        let profile = ChunkProfile::SMALL;
        let existing_manifest = compute_manifest_with_profile(&existing_path, profile).unwrap();
        let src_manifest = compute_manifest_with_profile(&src_path, profile).unwrap();
        let plan = compute_delta_plan(&src_manifest, Some(&existing_manifest), &HashSet::new());

        let mut received = HashMap::new();
        for &idx in &plan.missing_chunks {
            let meta = &src_manifest.chunks[idx as usize];
            received.insert(meta.hash, read_chunk_from_file(&src_path, meta).unwrap());
        }

        // Works even via the 4-arg apply_chunks_to_file without passing plan!
        let stats = apply_chunks_to_file(&dst_path, Some(&existing_path), &src_manifest, &received)
            .unwrap();
        assert!(stats.savings_pct > 90.0, "expected >90% savings on insertion, got {:.2}%", stats.savings_pct);
        assert_eq!(fs::read(&dst_path).unwrap(), modified);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mid_transfer_interruption_and_exact_chunk_resumption() {
        let dir = temp_test_dir("resume");
        let src_path = dir.join("large.bin");
        let dst_path = dir.join("resumed.bin");

        let payload = fill_pseudo_random(2 * 1024 * 1024, 0xFEED_FACE_1234_5678);
        fs::write(&src_path, &payload).unwrap();

        let profile = ChunkProfile::SMALL;
        let src_manifest = compute_manifest_with_profile(&src_path, profile).unwrap();
        let total_chunks = src_manifest.chunks.len();
        assert!(total_chunks >= 20, "need multiple chunks to test 50% interruption");

        // Attempt 1: initial transfer (no existing dst, no partial hashes).
        let plan1 = compute_delta_plan(&src_manifest, None, &HashSet::new());
        assert_eq!(plan1.missing_chunks.len(), total_chunks);

        // Simulate disconnect after receiving exactly 50% of chunks.
        let split_at = total_chunks / 2;
        let mut received_store: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
        let mut partial_hashes: HashSet<[u8; 32]> = HashSet::new();
        let mut sent_in_attempt1: HashSet<u32> = HashSet::new();

        for &idx in &plan1.missing_chunks[..split_at] {
            let meta = &src_manifest.chunks[idx as usize];
            let data = read_chunk_from_file(&src_path, meta).unwrap();
            received_store.insert(meta.hash, data);
            partial_hashes.insert(meta.hash);
            sent_in_attempt1.insert(idx);
        }

        // Attempt 2: resume with `partial_received_hashes`.
        let plan2 = compute_delta_plan(&src_manifest, None, &partial_hashes);
        assert_eq!(plan2.already_received_chunks.len(), split_at);
        assert_eq!(plan2.missing_chunks.len(), total_chunks - split_at);

        // Assert ZERO duplicate chunks are requested/resent!
        for &idx in &plan2.missing_chunks {
            assert!(
                !sent_in_attempt1.contains(&idx),
                "chunk {idx} was already received in attempt 1 and must not be resent"
            );
            let meta = &src_manifest.chunks[idx as usize];
            let data = read_chunk_from_file(&src_path, meta).unwrap();
            received_store.insert(meta.hash, data);
        }

        let stats = apply_chunks_to_file(&dst_path, None, &src_manifest, &received_store).unwrap();
        assert_eq!(stats.total_bytes, payload.len() as u64);
        assert_eq!(stats.chunks_sent as usize, total_chunks);
        assert_eq!(stats.chunks_reused, 0);

        let reconstructed = fs::read(&dst_path).unwrap();
        assert_eq!(reconstructed, payload);
        assert_eq!(
            *blake3::hash(&reconstructed).as_bytes(),
            src_manifest.total_hash
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wire_messages_roundtrip_and_tamper_rejection() {
        let dir = temp_test_dir("wire-tamper");
        let dst_path = dir.join("out.bin");

        let data = fill_pseudo_random(128 * 1024, 99);
        let manifest = compute_manifest_from_bytes(&data, ChunkProfile::SMALL).unwrap();

        let messages = vec![
            FileSyncMessage::Hello(FileSyncHello {
                protocol_version: FILE_SYNC_PROTOCOL_VERSION,
                file_path: "/srv/data/model.bin".into(),
                file_size: manifest.file_size,
                profile: ChunkProfile::SMALL,
            }),
            FileSyncMessage::Manifest(FileSyncManifest {
                manifest: manifest.clone(),
            }),
            FileSyncMessage::NeedChunks(FileSyncNeedChunks {
                missing_chunks: vec![0, 2, 3],
            }),
            FileSyncMessage::Chunk(FileSyncChunk {
                index: 0,
                offset: manifest.chunks[0].offset,
                hash: manifest.chunks[0].hash,
                data: data[..manifest.chunks[0].length as usize].to_vec(),
            }),
            FileSyncMessage::Complete(FileSyncComplete {
                total_hash: manifest.total_hash,
                total_bytes: manifest.file_size,
                bytes_transferred: 32768,
                chunks_reused: 2,
                chunks_sent: 1,
            }),
        ];

        for msg in &messages {
            let encoded = msg.encode();
            let decoded = FileSyncMessage::decode(&encoded).unwrap();
            assert_eq!(&decoded, msg);
        }

        // Verify tampered chunk is rejected and does NOT leave a destination file behind.
        let mut received = HashMap::new();
        for c in &manifest.chunks {
            let mut slice = data[c.offset as usize..c.offset as usize + c.length as usize].to_vec();
            if c.index == 0 {
                slice[0] ^= 0xFF; // corrupt byte!
            }
            received.insert(c.hash, slice);
        }
        let err = apply_chunks_to_file(&dst_path, None, &manifest, &received).unwrap_err();
        assert!(matches!(err, DeltaError::ChunkHashMismatch { index: 0, .. }));
        assert!(!dst_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_file_manifest_and_apply() {
        let dir = temp_test_dir("empty");
        let src_path = dir.join("empty.bin");
        let dst_path = dir.join("empty_out.bin");
        fs::write(&src_path, b"").unwrap();

        let manifest = compute_manifest(&src_path).unwrap();
        assert_eq!(manifest.file_size, 0);
        assert!(manifest.chunks.is_empty());
        assert_eq!(manifest.total_hash, *blake3::hash(b"").as_bytes());

        let stats = apply_chunks_to_file(&dst_path, None, &manifest, &HashMap::new()).unwrap();
        assert_eq!(stats.total_bytes, 0);
        assert_eq!(stats.savings_pct, 100.0);
        assert_eq!(fs::read(&dst_path).unwrap(), b"");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wire_v2_messages_roundtrip_and_bounds_validation() {
        let messages = vec![
            FileSyncMessage::HelloV2 {
                protocol_version: FILE_SYNC_PROTOCOL_V2,
                flags: SYNC_FLAG_ZSTD | SYNC_FLAG_QUIC_BULK,
                file_path: "/var/backups/dataset.tar".into(),
                file_size: 10 * 1024 * 1024 * 1024,
                block_size: crate::stream_io::STREAM_BLOCK_SIZE,
                profile: ChunkProfile::DEFAULT,
                quick_sig: [0x11; 32],
                dst_exists_hint: 1,
                have_bitmap: vec![0xFF, 0x0F, 0xA5],
            },
            FileSyncMessage::ModeSelect {
                mode: SYNC_MODE_STREAM,
                flags: SYNC_FLAG_ZSTD | SYNC_FLAG_QUIC_BULK,
                file_size: 10 * 1024 * 1024 * 1024,
                block_size: crate::stream_io::STREAM_BLOCK_SIZE,
                quick_sig: [0x22; 32],
                have_bitmap: vec![0x01, 0x02],
                transfer_id: 0xDEAD_BEEF_1234_5678,
                stream_token: [0x33; 16],
                stripe_count: 4,
            },
            FileSyncMessage::StreamBlock {
                block_index: 9,
                offset: 9 * 1024 * 1024,
                raw_len: 1024 * 1024,
                codec: crate::stream_io::CODEC_ZSTD,
                payload: Bytes::from_static(b"compressed-block-payload"),
            },
            FileSyncMessage::StreamEnd {
                total_hash: [0x44; 32],
                total_bytes: 123_456_789,
                wire_bytes_sent: 45_678_901,
            },
            FileSyncMessage::ChunkV2 {
                index: 12,
                offset: 3_145_728,
                raw_len: 65_536,
                codec: crate::stream_io::CODEC_ZSTD,
                hash: [0x55; 32],
                payload: Bytes::from_static(b"compressed-delta-chunk"),
            },
        ];

        for msg in &messages {
            let encoded = msg.encode();
            let decoded = FileSyncMessage::decode(&encoded).unwrap();
            assert_eq!(&decoded, msg);
        }

        // Verify strict bounds validation rejects invalid mode, invalid codec, and oversized raw_len.
        let bad_mode = FileSyncMessage::ModeSelect {
            mode: 99,
            flags: 0,
            file_size: 1024,
            block_size: crate::stream_io::STREAM_BLOCK_SIZE,
            quick_sig: [0; 32],
            have_bitmap: Vec::new(),
            transfer_id: 1,
            stream_token: [0; 16],
            stripe_count: 1,
        }
        .encode();
        assert!(matches!(
            FileSyncMessage::decode(&bad_mode),
            Err(DeltaError::WireDecode(_))
        ));

        let bad_codec = FileSyncMessage::StreamBlock {
            block_index: 0,
            offset: 0,
            raw_len: 1024,
            codec: 7,
            payload: Bytes::from_static(b"abc"),
        }
        .encode();
        assert!(matches!(
            FileSyncMessage::decode(&bad_codec),
            Err(DeltaError::WireDecode(_))
        ));

        let bad_raw_len = FileSyncMessage::StreamBlock {
            block_index: 0,
            offset: 0,
            raw_len: crate::stream_io::MAX_STREAM_BLOCK_SIZE + 1,
            codec: crate::stream_io::CODEC_ZSTD,
            payload: Bytes::from_static(b"abc"),
        }
        .encode();
        assert!(matches!(
            FileSyncMessage::decode(&bad_raw_len),
            Err(DeltaError::WireDecode(_))
        ));
    }

    #[test]
    fn stripe_hint_flag_encoding_roundtrips_and_preserves_capability_bits() {
        let base_flags = SYNC_FLAG_ZSTD | SYNC_FLAG_QUIC_BULK | SYNC_FLAG_TCP_BULK;
        assert_eq!(encode_stripe_hint(None), 0);
        assert_eq!(encode_stripe_hint(Some(0)), 0);
        assert_eq!(decode_stripe_hint(base_flags), None);

        for stripes in 1u16..=15 {
            let combined = base_flags | encode_stripe_hint(Some(stripes));
            assert_eq!(combined & base_flags, base_flags);
            assert_eq!(decode_stripe_hint(combined), Some(stripes));
        }

        // Values above 15 saturate cleanly to 15 without clobbering adjacent bits.
        let clamped = base_flags | encode_stripe_hint(Some(64));
        assert_eq!(clamped & base_flags, base_flags);
        assert_eq!(decode_stripe_hint(clamped), Some(15));
    }
}
