#![forbid(unsafe_code)]
//! High-throughput zero-bloat streaming, adaptive Zstd compression, and safe parallel
//! BLAKE3 Merkle verification engine for `nsh-transfer`.
//!
//! Designed for both fresh multi-gigabyte transfers (preallocated staging + out-of-order
//! parallel QUIC stripes + zero re-read BLAKE3 verification) and FastCDC delta transfers
//! (preallocated staging + coalesced reusable chunk copy + zero in-memory chunk `HashMap`).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use blake3::hazmat::{HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root};
use bytes::Bytes;
use fastcdc::v2020::{FastCDC, MAXIMUM_MAX};

use crate::delta::{ChunkMeta, ChunkProfile, DeltaError, DeltaPlan, FileManifest, TransferStats};

/// Default fixed block size for streaming transfers (1 MiB, power-of-two multiple of `blake3::CHUNK_LEN`).
pub const STREAM_BLOCK_SIZE: u32 = 1024 * 1024;

/// Maximum permitted streaming block size (4 MiB).
pub const MAX_STREAM_BLOCK_SIZE: u32 = 4 * 1024 * 1024;

/// Wire payload codec: raw uncompressed bytes.
pub const CODEC_RAW: u8 = 0;

/// Wire payload codec: Zstd compressed bytes.
pub const CODEC_ZSTD: u8 = 1;

/// Sentinel block/chunk index signaling clean end-of-stripe on raw QUIC bulk streams.
pub const BULK_BLOCK_SENTINEL: u32 = u32::MAX;

/// Encoded length in bytes of [`BulkBlockHeader`] on a raw QUIC bulk stream.
pub const BULK_BLOCK_HEADER_LEN: usize = 21;

/// Encoded length in bytes of [`BulkDeltaChunkHeader`] on a raw QUIC bulk stream.
pub const BULK_DELTA_CHUNK_HEADER_LEN: usize = 53;

/// Magic header for streaming transfer resume `.meta` sidecar files.
const STREAM_META_MAGIC: &[u8; 8] = b"NSHPART1";

/// Magic header for delta transfer resume `.meta` sidecar files.
const DELTA_META_MAGIC: &[u8; 8] = b"NSHDLTA1";

/// Number of newly received blocks/chunks between periodic `.meta` checkpoint flushes.
const META_FLUSH_INTERVAL: u32 = 32;

/// Maximum coalesced I/O run length when copying reusable chunks from an existing destination file.
const MAX_COALESCED_COPY_BYTES: usize = 4 * 1024 * 1024;

/// Sliding window size used by [`compute_manifest_fast`] (16 MiB).
const FAST_MANIFEST_WINDOW_BYTES: usize = 16 * 1024 * 1024;

/// Maximum worker threads spawned by `std::thread::scope` for parallel hashing.
const MAX_HASH_THREADS: usize = 4;

// ============================================================================
// Safe Positional I/O
// ============================================================================

/// Safely read exactly `buf.len()` bytes from `file` starting at `offset` without mutating
/// the file descriptor's seek cursor. Safe for concurrent calls across threads on the same `File`.
#[cfg(unix)]
pub fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;

    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("unexpected EOF reading at offset {offset}"),
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset = offset.saturating_add(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Fallback positional read on non-Unix platforms using `try_clone + seek + read_exact`.
#[cfg(not(unix))]
pub fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::io::{Seek, SeekFrom};

    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read_exact(buf)
}

/// Safely write all of `buf` to `file` starting at `offset` without mutating the file
/// descriptor's seek cursor. Safe for concurrent non-overlapping writes across threads.
#[cfg(unix)]
pub fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;

    while !buf.is_empty() {
        match file.write_at(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("write_at returned 0 bytes at offset {offset}"),
                ));
            }
            Ok(n) => {
                buf = &buf[n..];
                offset = offset.saturating_add(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Fallback positional write on non-Unix platforms using `try_clone + seek + write_all`.
#[cfg(not(unix))]
pub fn write_all_at(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};

    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.write_all(buf)
}

// ============================================================================
// Quick Signature Probe
// ============================================================================

/// Fast (<0.1 ms) signature probe combining file size, modification timestamp, and up to
/// 64 KiB from the head and tail of `file`. Used for instant resume validation without
/// reading the entire file.
pub fn compute_quick_sig(file: &File) -> Result<(u64, [u8; 32]), DeltaError> {
    const SAMPLE_LEN: usize = 64 * 1024;

    let meta = file.metadata()?;
    let file_size = meta.len();

    let (mtime_secs, mtime_nanos): (i64, u32) = match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (i64::try_from(d.as_secs()).unwrap_or(i64::MAX), d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                (
                    -(i64::try_from(d.as_secs()).unwrap_or(i64::MAX)),
                    d.subsec_nanos(),
                )
            }
        },
        Err(_) => (0, 0),
    };

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"nsh-quick-sig-v1");
    hasher.update(&file_size.to_be_bytes());
    hasher.update(&mtime_secs.to_be_bytes());
    hasher.update(&mtime_nanos.to_be_bytes());

    if file_size > 0 {
        let head_len = (file_size as usize).min(SAMPLE_LEN);
        let mut buf = vec![0u8; head_len];
        read_exact_at(file, &mut buf, 0)?;
        hasher.update(&buf);

        if file_size > SAMPLE_LEN as u64 {
            let tail_offset = file_size - SAMPLE_LEN as u64;
            buf.resize(SAMPLE_LEN, 0);
            read_exact_at(file, &mut buf, tail_offset)?;
            hasher.update(&buf);
        }
    }

    Ok((file_size, *hasher.finalize().as_bytes()))
}

// ============================================================================
// Compact BitSet
// ============================================================================

/// Compact bitset tracking received streaming blocks or FastCDC chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitSet {
    bits: Vec<u8>,
    num_bits: usize,
}

impl BitSet {
    /// Create a zeroed bitset of `num_bits` bits.
    pub fn new(num_bits: usize) -> Self {
        Self {
            bits: vec![0u8; num_bits.div_ceil(8)],
            num_bits,
        }
    }

    /// Reconstruct a [`BitSet`] from raw bytes, validating byte length and masking trailing bits.
    pub fn from_bytes(mut bytes: Vec<u8>, num_bits: usize) -> Result<Self, DeltaError> {
        let expected_len = num_bits.div_ceil(8);
        if bytes.len() != expected_len {
            return Err(DeltaError::WireDecode(format!(
                "bitset length mismatch: expected {expected_len} bytes for {num_bits} bits, got {}",
                bytes.len()
            )));
        }
        let rem = num_bits % 8;
        if rem != 0
            && let Some(last) = bytes.last_mut()
        {
            *last &= (1u8 << rem) - 1;
        }
        Ok(Self {
            bits: bytes,
            num_bits,
        })
    }

    /// Set bit `index`. Returns `true` if the bit transitioned from 0 to 1, `false` if already
    /// set or out of bounds.
    pub fn set(&mut self, index: usize) -> bool {
        if index >= self.num_bits {
            return false;
        }
        let byte_idx = index / 8;
        let mask = 1u8 << (index % 8);
        let was_set = (self.bits[byte_idx] & mask) != 0;
        self.bits[byte_idx] |= mask;
        !was_set
    }

    /// Return `true` if bit `index` is set (`false` if out of bounds).
    pub fn is_set(&self, index: usize) -> bool {
        if index >= self.num_bits {
            return false;
        }
        (self.bits[index / 8] & (1u8 << (index % 8))) != 0
    }

    /// Return total number of set bits.
    pub fn count_ones(&self) -> usize {
        self.bits.iter().map(|b| b.count_ones() as usize).sum()
    }

    /// Return `true` if all `num_bits` bits are set.
    pub fn is_complete(&self) -> bool {
        self.count_ones() == self.num_bits
    }

    /// Underlying compact byte slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
    }

    /// Total number of tracked bits.
    pub fn len(&self) -> usize {
        self.num_bits
    }

    /// Return `true` if tracking zero bits.
    pub fn is_empty(&self) -> bool {
        self.num_bits == 0
    }
}

// ============================================================================
// Safe Parallel BLAKE3 Merkle Block Tree
// ============================================================================

/// Compute the expected raw byte length of `block_index` for a file of `file_size` divided
/// into fixed `block_size` blocks, or `None` if `block_index` is out of range.
pub fn expected_block_len(file_size: u64, block_size: u32, block_index: u32) -> Option<u32> {
    if file_size == 0 || block_size == 0 {
        return None;
    }
    let offset = u64::from(block_index).checked_mul(u64::from(block_size))?;
    if offset >= file_size {
        return None;
    }
    let remaining = file_size - offset;
    Some(remaining.min(u64::from(block_size)) as u32)
}

/// Validates that `block_size` is a power-of-two multiple of `blake3::CHUNK_LEN` (1024).
fn validate_blake3_block_size(block_size: u32) -> Result<(), DeltaError> {
    let chunk_len = blake3::CHUNK_LEN as u32;
    if block_size < chunk_len || !block_size.is_power_of_two() || !block_size.is_multiple_of(chunk_len)
    {
        return Err(DeltaError::WireDecode(format!(
            "invalid BLAKE3 block_size {block_size}: must be a power-of-two multiple of {chunk_len}"
        )));
    }
    Ok(())
}

/// Order-independent parallel BLAKE3 Merkle tree over fixed power-of-two blocks.
///
/// Each block's chaining value can be computed independently on any thread via
/// [`Blake3BlockTree::hash_block`] and inserted in any order via [`Blake3BlockTree::set_block_cv`].
/// [`Blake3BlockTree::finalize`] merges the block chaining values into the **exact** standard
/// `blake3::hash` digest of the complete file.
#[derive(Debug, Clone)]
pub struct Blake3BlockTree {
    file_size: u64,
    block_size: u32,
    cvs: Vec<Option<[u8; 32]>>,
    present_count: usize,
}

impl Blake3BlockTree {
    /// Construct a new block tree for `file_size` bytes partitioned into `block_size`-byte blocks.
    ///
    /// `block_size` must be a power-of-two multiple of `blake3::CHUNK_LEN` (1024).
    pub fn new(file_size: u64, block_size: u32) -> Result<Self, DeltaError> {
        validate_blake3_block_size(block_size)?;
        let num_blocks_u64 = if file_size == 0 {
            0
        } else {
            file_size.div_ceil(u64::from(block_size))
        };
        let num_blocks = usize::try_from(num_blocks_u64)
            .ok()
            .filter(|&n| n <= u32::MAX as usize)
            .ok_or(DeltaError::ChunkCountOverflow)?;

        Ok(Self {
            file_size,
            block_size,
            cvs: vec![None; num_blocks],
            present_count: 0,
        })
    }

    /// Pure, thread-safe per-block BLAKE3 hash / subtree chaining value calculation.
    ///
    /// - For empty files (`file_size == 0`), returns `blake3::hash(b"")`.
    /// - For single-block files (`file_size <= block_size`), returns the finalized root
    ///   `blake3::hash(data)`.
    /// - For multi-block files (`file_size > block_size`), returns the non-root subtree chaining
    ///   value at `offset = block_index * block_size` using safe `blake3::hazmat::HasherExt`.
    pub fn hash_block(file_size: u64, block_size: u32, block_index: u32, data: &[u8]) -> [u8; 32] {
        if file_size == 0 {
            return *blake3::hash(b"").as_bytes();
        }
        if file_size <= u64::from(block_size) {
            return *blake3::hash(data).as_bytes();
        }
        if data.is_empty() {
            return [0u8; 32];
        }
        let mut hasher = blake3::Hasher::new();
        let offset = u64::from(block_index) * u64::from(block_size);
        if offset > 0 {
            hasher.set_input_offset(offset);
        }
        hasher.update(data);
        hasher.finalize_non_root()
    }

    /// Store the computed chaining value (or single-block root hash) for `block_index`.
    pub fn set_block_cv(&mut self, block_index: u32, cv: [u8; 32]) -> Result<(), DeltaError> {
        let num_blocks = self.cvs.len();
        let slot = self.cvs.get_mut(block_index as usize).ok_or_else(|| {
            DeltaError::WireDecode(format!(
                "block_index {block_index} out of range (num_blocks={num_blocks})"
            ))
        })?;
        if slot.is_none() {
            self.present_count += 1;
        }
        *slot = Some(cv);
        Ok(())
    }

    /// Return `true` if `block_index` has a recorded chaining value.
    pub fn has_block(&self, block_index: u32) -> bool {
        self.cvs
            .get(block_index as usize)
            .is_some_and(Option::is_some)
    }

    /// Return `true` if every block in the file has a recorded chaining value.
    pub fn all_present(&self) -> bool {
        self.present_count == self.cvs.len()
    }

    /// Number of fixed-size blocks covering this file (`0` for empty files).
    pub fn num_blocks(&self) -> usize {
        self.cvs.len()
    }

    /// Total file size in bytes.
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Configured block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// Merge all block chaining values into the exact standard BLAKE3 root digest.
    pub fn finalize(&self) -> Result<[u8; 32], DeltaError> {
        if self.file_size == 0 {
            return Ok(*blake3::hash(b"").as_bytes());
        }
        if !self.all_present() {
            let missing = self
                .cvs
                .iter()
                .position(Option::is_none)
                .unwrap_or(0) as u32;
            return Err(DeltaError::MissingChunk {
                index: missing,
                hash: String::new(),
            });
        }
        if self.cvs.len() == 1 {
            return Ok(self.cvs[0].expect("checked present"));
        }

        let leaves: Vec<[u8; 32]> = self.cvs.iter().map(|c| c.expect("checked present")).collect();
        Ok(merge_cv_slice(&leaves, true))
    }
}

/// Recursively merge a slice of >= 2 subtree chaining values following BLAKE3's left-complete
/// binary tree topology (largest power-of-two strictly less than `cvs.len()` on the left).
fn merge_cv_slice(cvs: &[[u8; 32]], is_root: bool) -> [u8; 32] {
    if cvs.len() == 1 {
        debug_assert!(!is_root);
        return cvs[0];
    }
    let left_n = cvs.len().div_ceil(2).next_power_of_two();
    let left = merge_cv_slice(&cvs[..left_n], false);
    let right = merge_cv_slice(&cvs[left_n..], false);
    if is_root {
        *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes()
    } else {
        merge_subtrees_non_root(&left, &right, Mode::Hash)
    }
}

/// Hash the specified `block_indices` of `file` in parallel using `std::thread::scope`
/// (up to 4 threads, zero `rayon`), returning `(block_index, cv)` pairs.
pub fn hash_blocks_parallel(
    file: &File,
    file_size: u64,
    block_size: u32,
    block_indices: &[u32],
) -> Result<Vec<(u32, [u8; 32])>, DeltaError> {
    validate_blake3_block_size(block_size)?;
    if block_indices.is_empty() {
        return Ok(Vec::new());
    }

    let hw_threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let num_threads = hw_threads
        .min(MAX_HASH_THREADS)
        .min(block_indices.len())
        .max(1);

    if num_threads == 1 {
        let mut buf = vec![0u8; block_size as usize];
        let mut out = Vec::with_capacity(block_indices.len());
        for &idx in block_indices {
            let len = expected_block_len(file_size, block_size, idx).ok_or_else(|| {
                DeltaError::WireDecode(format!("block_index {idx} out of range for file_size {file_size}"))
            })? as usize;
            let offset = u64::from(idx) * u64::from(block_size);
            read_exact_at(file, &mut buf[..len], offset)?;
            let cv = Blake3BlockTree::hash_block(file_size, block_size, idx, &buf[..len]);
            out.push((idx, cv));
        }
        return Ok(out);
    }

    type BlockCvBatch = Vec<(u32, [u8; 32])>;
    let chunk_size = block_indices.len().div_ceil(num_threads);
    let results: Vec<Result<BlockCvBatch, DeltaError>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_threads);
        for slice in block_indices.chunks(chunk_size) {
            handles.push(scope.spawn(move || -> Result<BlockCvBatch, DeltaError> {
                let mut buf = vec![0u8; block_size as usize];
                let mut local = Vec::with_capacity(slice.len());
                for &idx in slice {
                    let len = expected_block_len(file_size, block_size, idx).ok_or_else(|| {
                        DeltaError::WireDecode(format!(
                            "block_index {idx} out of range for file_size {file_size}"
                        ))
                    })? as usize;
                    let offset = u64::from(idx) * u64::from(block_size);
                    read_exact_at(file, &mut buf[..len], offset)?;
                    let cv = Blake3BlockTree::hash_block(file_size, block_size, idx, &buf[..len]);
                    local.push((idx, cv));
                }
                Ok(local)
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(DeltaError::Io(io::Error::other(
                        "parallel BLAKE3 worker panicked",
                    )))
                })
            })
            .collect()
    });

    let mut combined = Vec::with_capacity(block_indices.len());
    for res in results {
        combined.extend(res?);
    }
    Ok(combined)
}

// ============================================================================
// Adaptive Zstd Compression & Safe Decompression
// ============================================================================

/// Tuning knobs for [`AdaptiveZstdCompressor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveZstdConfig {
    /// Main zstd compression level (negative values select ultra-fast zstd modes).
    pub level: i32,
    /// Ultra-fast probe compression level used on the first `probe_bytes` of a block.
    pub probe_level: i32,
    /// Number of bytes sampled when probing compressibility of large blocks.
    pub probe_bytes: usize,
    /// Minimum required compression savings percentage (0..=99) to transmit compressed bytes.
    pub min_savings_pct: u8,
    /// Upper bound on exponential bypass streak length for incompressible streams.
    pub max_bypass_blocks: u32,
}

impl Default for AdaptiveZstdConfig {
    fn default() -> Self {
        Self {
            level: -1,
            probe_level: -3,
            probe_bytes: 16 * 1024,
            min_savings_pct: 5,
            max_bypass_blocks: 64,
        }
    }
}

/// Reusable adaptive Zstd block compressor that automatically bypasses incompressible or
/// pre-compressed payloads with exponential backoff so encrypted/random streams run at
/// near-zero CPU overhead.
pub struct AdaptiveZstdCompressor {
    config: AdaptiveZstdConfig,
    compressor: zstd::bulk::Compressor<'static>,
    probe_compressor: zstd::bulk::Compressor<'static>,
    bypass_remaining: u32,
    bypass_streak: u32,
    scratch: Vec<u8>,
    probe_scratch: Vec<u8>,
}

impl AdaptiveZstdCompressor {
    /// Create a new adaptive compressor with explicit [`AdaptiveZstdConfig`].
    pub fn new(config: AdaptiveZstdConfig) -> Result<Self, DeltaError> {
        use zstd::zstd_safe::CParameter;

        let mut compressor = zstd::bulk::Compressor::new(config.level)?;
        compressor.set_parameter(CParameter::ChecksumFlag(false))?;
        compressor.set_parameter(CParameter::ContentSizeFlag(false))?;

        let mut probe_compressor = zstd::bulk::Compressor::new(config.probe_level)?;
        probe_compressor.set_parameter(CParameter::ChecksumFlag(false))?;
        probe_compressor.set_parameter(CParameter::ContentSizeFlag(false))?;

        Ok(Self {
            config,
            compressor,
            probe_compressor,
            bypass_remaining: 0,
            bypass_streak: 0,
            scratch: Vec::new(),
            probe_scratch: Vec::new(),
        })
    }

    /// Create a new adaptive compressor with [`AdaptiveZstdConfig::default`].
    pub fn with_default_config() -> Result<Self, DeltaError> {
        Self::new(AdaptiveZstdConfig::default())
    }

    /// Inspect the leading bytes of a file/stream; if they match a known already-compressed
    /// format (zstd, gzip, xz, lz4, bzip2, zip, 7z, png, jpeg, webp, mp4, mkv, ogg, flac),
    /// immediately prime bypass mode to avoid wasted compression CPU cycles.
    pub fn hint_magic_header(&mut self, header: &[u8]) {
        if is_precompressed_magic(header) {
            self.bypass_streak = self.config.max_bypass_blocks;
            self.bypass_remaining = self.config.max_bypass_blocks;
        }
    }

    /// Return `true` if the compressor is currently in incompressible bypass mode.
    pub fn is_bypassing(&self) -> bool {
        self.bypass_remaining > 0
    }

    /// Current configuration.
    pub fn config(&self) -> AdaptiveZstdConfig {
        self.config
    }

    /// Adaptively compress `raw`, returning `(codec, payload)` where `codec` is either
    /// [`CODEC_ZSTD`] or [`CODEC_RAW`].
    pub fn compress_adaptive(&mut self, raw: &[u8]) -> (u8, Bytes) {
        if self.try_compress_into_scratch(raw) {
            (CODEC_ZSTD, Bytes::copy_from_slice(&self.scratch))
        } else {
            (CODEC_RAW, Bytes::copy_from_slice(raw))
        }
    }

    /// Adaptively compress `raw` into caller-owned `out` buffer to avoid allocating when
    /// sending raw blocks directly from a reusable read buffer.
    ///
    /// Returns [`CODEC_ZSTD`] if `out` was populated with compressed bytes, or [`CODEC_RAW`]
    /// if the caller should send `raw` directly (`out` is cleared).
    pub fn compress_adaptive_into(&mut self, raw: &[u8], out: &mut Vec<u8>) -> u8 {
        out.clear();
        if self.try_compress_into_scratch(raw) {
            out.extend_from_slice(&self.scratch);
            CODEC_ZSTD
        } else {
            CODEC_RAW
        }
    }

    fn try_compress_into_scratch(&mut self, raw: &[u8]) -> bool {
        const MIN_COMPRESS_LEN: usize = 128;

        if raw.len() < MIN_COMPRESS_LEN {
            return false;
        }

        if self.bypass_remaining > 0 {
            self.bypass_remaining -= 1;
            return false;
        }

        let keep_pct = usize::from(100u8.saturating_sub(self.config.min_savings_pct.min(99)));
        let max_acceptable = |len: usize| len.saturating_mul(keep_pct) / 100;

        // Fast probe on large blocks before committing to compressing the full block.
        let probe_len = self.config.probe_bytes;
        if probe_len >= MIN_COMPRESS_LEN && raw.len() > probe_len.saturating_mul(2) {
            let sample = &raw[..probe_len];
            let bound = zstd::compress_bound(sample.len());
            self.probe_scratch.clear();
            if self.probe_scratch.capacity() < bound {
                self.probe_scratch.reserve(bound - self.probe_scratch.capacity());
            }
            let probe_ok = self
                .probe_compressor
                .compress_to_buffer(sample, &mut self.probe_scratch)
                .is_ok_and(|n| n <= max_acceptable(sample.len()));
            if !probe_ok {
                self.engage_bypass();
                return false;
            }
        }

        let bound = zstd::compress_bound(raw.len());
        self.scratch.clear();
        if self.scratch.capacity() < bound {
            self.scratch.reserve(bound - self.scratch.capacity());
        }
        match self.compressor.compress_to_buffer(raw, &mut self.scratch) {
            Ok(compressed_len) if compressed_len <= max_acceptable(raw.len()) => {
                self.bypass_streak = 0;
                self.bypass_remaining = 0;
                true
            }
            _ => {
                self.engage_bypass();
                false
            }
        }
    }

    fn engage_bypass(&mut self) {
        if self.config.max_bypass_blocks == 0 {
            self.bypass_streak = 0;
            self.bypass_remaining = 0;
            return;
        }
        self.bypass_streak = if self.bypass_streak == 0 {
            4.min(self.config.max_bypass_blocks)
        } else {
            self.bypass_streak
                .saturating_mul(2)
                .min(self.config.max_bypass_blocks)
        };
        self.bypass_remaining = self.bypass_streak;
    }
}

/// Detect common already-compressed archive, container, and image magic headers.
fn is_precompressed_magic(header: &[u8]) -> bool {
    // Zstd: 28 B5 2F FD
    if header.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return true;
    }
    // Gzip: 1F 8B
    if header.starts_with(&[0x1F, 0x8B]) {
        return true;
    }
    // XZ: FD 37 7A 58 5A 00
    if header.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return true;
    }
    // LZ4 frame: 04 22 4D 18
    if header.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
        return true;
    }
    // Bzip2: "BZh"
    if header.starts_with(b"BZh") {
        return true;
    }
    // ZIP / JAR / APK / DOCX: 50 4B 03 04
    if header.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return true;
    }
    // 7z: 37 7A BC AF 27 1C
    if header.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return true;
    }
    // PNG
    if header.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return true;
    }
    // JPEG
    if header.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return true;
    }
    // WebP: RIFF....WEBP
    if header.len() >= 12 && &header[0..4] == b"RIFF" && &header[8..12] == b"WEBP" {
        return true;
    }
    // MP4 / MOV: ....ftyp
    if header.len() >= 8 && &header[4..8] == b"ftyp" {
        return true;
    }
    // MKV / WebM (EBML)
    if header.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return true;
    }
    // Ogg / FLAC
    if header.starts_with(b"OggS") || header.starts_with(b"fLaC") {
        return true;
    }
    false
}

/// Reusable Zstd/raw block decompressor with strict decompression-bomb bounds.
pub struct BlockDecompressor {
    decompressor: zstd::bulk::Decompressor<'static>,
}

impl BlockDecompressor {
    /// Create a new reusable [`BlockDecompressor`].
    pub fn new() -> Result<Self, DeltaError> {
        Ok(Self {
            decompressor: zstd::bulk::Decompressor::new()?,
        })
    }

    /// Decompress `payload` into a newly allocated `Vec<u8>` of exact length `expected_raw_len`,
    /// enforcing `expected_raw_len <= max_allowed_len` before allocating.
    pub fn decompress(
        &mut self,
        codec: u8,
        payload: &[u8],
        expected_raw_len: usize,
        max_allowed_len: usize,
    ) -> Result<Vec<u8>, DeltaError> {
        let mut out = Vec::new();
        self.decompress_into(codec, payload, expected_raw_len, max_allowed_len, &mut out)?;
        Ok(out)
    }

    /// Decompress `payload` into reusable `dst` buffer, enforcing strict decompression-bomb
    /// bounds (`expected_raw_len <= max_allowed_len` and exact output byte count).
    pub fn decompress_into(
        &mut self,
        codec: u8,
        payload: &[u8],
        expected_raw_len: usize,
        max_allowed_len: usize,
        dst: &mut Vec<u8>,
    ) -> Result<(), DeltaError> {
        if expected_raw_len > max_allowed_len {
            return Err(DeltaError::WireDecode(format!(
                "decompression bomb rejected: expected_raw_len {expected_raw_len} exceeds max_allowed_len {max_allowed_len}"
            )));
        }

        match codec {
            CODEC_RAW => {
                if payload.len() != expected_raw_len {
                    return Err(DeltaError::WireDecode(format!(
                        "raw payload length mismatch: expected {expected_raw_len}, got {}",
                        payload.len()
                    )));
                }
                dst.clear();
                dst.extend_from_slice(payload);
                Ok(())
            }
            CODEC_ZSTD => {
                // Resize to exact `expected_raw_len` and pass a bounded `&mut [u8]` slice to
                // `decompress_to_buffer` so zstd can NEVER write past `expected_raw_len` even
                // when `dst.capacity()` is larger from a previous block.
                dst.resize(expected_raw_len, 0);
                let written = self
                    .decompressor
                    .decompress_to_buffer(payload, &mut dst[..expected_raw_len])
                    .map_err(|e| {
                        DeltaError::WireDecode(format!(
                            "zstd decompression failed (expected {expected_raw_len} bytes): {e}"
                        ))
                    })?;
                if written != expected_raw_len {
                    return Err(DeltaError::WireDecode(format!(
                        "zstd decompressed length mismatch: expected {expected_raw_len}, got {written}"
                    )));
                }
                Ok(())
            }
            other => Err(DeltaError::WireDecode(format!(
                "unsupported compression codec {other}"
            ))),
        }
    }
}

// ============================================================================
// Staging & Resume Helpers
// ============================================================================

/// Compute deterministic `(staging_tmp_path, staging_meta_path)` for a streaming transfer to
/// `dst_path`: `.nsh-part-<name>.tmp` and `.nsh-part-<name>.meta` in `dst_path`'s parent directory.
pub fn stream_staging_paths(dst_path: &Path) -> (PathBuf, PathBuf) {
    let parent = dst_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dst_path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("file"));
    (
        parent.join(format!(".nsh-part-{file_name}.tmp")),
        parent.join(format!(".nsh-part-{file_name}.meta")),
    )
}

/// Compute deterministic `(staging_tmp_path, staging_meta_path)` for a delta transfer to
/// `dst_path`: `.nsh-delta-<name>.tmp` and `.nsh-delta-<name>.meta` in `dst_path`'s parent directory.
pub fn delta_staging_paths(dst_path: &Path) -> (PathBuf, PathBuf) {
    let parent = dst_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dst_path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("file"));
    (
        parent.join(format!(".nsh-delta-{file_name}.tmp")),
        parent.join(format!(".nsh-delta-{file_name}.meta")),
    )
}

/// Probe whether a matching interrupted streaming transfer exists for `dst_path`.
///
/// Returns `Some(have_bitmap_bytes)` if both `.nsh-part-*.tmp` and `.nsh-part-*.meta` exist,
/// match `(expected_file_size, expected_block_size, expected_quick_sig)`, and have a valid
/// preallocated staging file size.
pub fn probe_stream_partial(
    dst_path: &Path,
    expected_file_size: u64,
    expected_block_size: u32,
    expected_quick_sig: [u8; 32],
) -> Option<Vec<u8>> {
    validate_blake3_block_size(expected_block_size).ok()?;
    let (tmp_path, meta_path) = stream_staging_paths(dst_path);

    let tmp_meta = fs::metadata(&tmp_path).ok()?;
    if tmp_meta.len() != expected_file_size {
        return None;
    }

    let raw_meta = fs::read(&meta_path).ok()?;
    // Format: magic(8) + file_size(8) + block_size(4) + quick_sig(32) + bitmap_len(4) + bitmap
    const HEADER_LEN: usize = 8 + 8 + 4 + 32 + 4;
    if raw_meta.len() < HEADER_LEN || &raw_meta[0..8] != STREAM_META_MAGIC {
        return None;
    }
    let file_size = u64::from_be_bytes(raw_meta[8..16].try_into().ok()?);
    let block_size = u32::from_be_bytes(raw_meta[16..20].try_into().ok()?);
    let mut quick_sig = [0u8; 32];
    quick_sig.copy_from_slice(&raw_meta[20..52]);
    let bitmap_len = u32::from_be_bytes(raw_meta[52..56].try_into().ok()?) as usize;

    if file_size != expected_file_size
        || block_size != expected_block_size
        || quick_sig != expected_quick_sig
        || raw_meta.len() != HEADER_LEN + bitmap_len
    {
        return None;
    }

    let num_blocks = if file_size == 0 {
        0
    } else {
        usize::try_from(file_size.div_ceil(u64::from(block_size))).ok()?
    };
    let bitset = BitSet::from_bytes(raw_meta[HEADER_LEN..].to_vec(), num_blocks).ok()?;
    Some(bitset.as_bytes().to_vec())
}

/// Return `true` if a valid `.nsh-delta-*.tmp` + `.nsh-delta-*.meta` partial delta staging pair
/// exists for `dst_path`.
pub fn has_delta_partial(dst_path: &Path) -> bool {
    let (tmp_path, meta_path) = delta_staging_paths(dst_path);
    if !tmp_path.is_file() || !meta_path.is_file() {
        return false;
    }
    fs::read(&meta_path)
        .map(|b| b.len() >= 8 && &b[0..8] == DELTA_META_MAGIC)
        .unwrap_or(false)
}

/// Atomically write a small sidecar `.meta` file via temporary sibling + rename.
fn write_meta_atomic(meta_path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp_name = meta_path.as_os_str().to_os_string();
    tmp_name.push(".wr");
    let wr_path = PathBuf::from(tmp_name);
    fs::write(&wr_path, data)?;
    fs::rename(&wr_path, meta_path)
}

// ============================================================================
// StreamReceiver (Zero-Bloat Preallocated Streaming + Parallel Stripe Support)
// ============================================================================

/// High-throughput streaming file receiver supporting out-of-order block writes, parallel
/// lock-free QUIC stripe workers, checkpointed resume via tiny `.meta` bitsets, and zero
/// re-read BLAKE3 Merkle verification.
pub struct StreamReceiver {
    dst_path: PathBuf,
    tmp_path: PathBuf,
    meta_path: PathBuf,
    staging_file: Arc<File>,
    file_size: u64,
    block_size: u32,
    quick_sig: [u8; 32],
    tree: Blake3BlockTree,
    have_bitmap: BitSet,
    decompressor: BlockDecompressor,
    decomp_buf: Vec<u8>,
    blocks_since_flush: u32,
    wire_bytes_received: u64,
    blocks_received: u32,
    blocks_reused: u32,
}

impl StreamReceiver {
    /// Open a new preallocated staging file or resume a matching interrupted streaming transfer.
    pub fn open_or_resume(
        dst_path: impl AsRef<Path>,
        file_size: u64,
        block_size: u32,
        quick_sig: [u8; 32],
    ) -> Result<Self, DeltaError> {
        if block_size > MAX_STREAM_BLOCK_SIZE {
            return Err(DeltaError::WireDecode(format!(
                "block_size {block_size} exceeds MAX_STREAM_BLOCK_SIZE {MAX_STREAM_BLOCK_SIZE}"
            )));
        }
        let tree = Blake3BlockTree::new(file_size, block_size)?;
        let dst_path = dst_path.as_ref().to_path_buf();
        let parent = dst_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let (tmp_path, meta_path) = stream_staging_paths(&dst_path);
        let num_blocks = tree.num_blocks();

        let (staging_file, have_bitmap, blocks_reused) =
            if let Some(bitmap_bytes) =
                probe_stream_partial(&dst_path, file_size, block_size, quick_sig)
            {
                let file = OpenOptions::new().read(true).write(true).open(&tmp_path)?;
                let bitset = BitSet::from_bytes(bitmap_bytes, num_blocks)?;
                let reused = bitset.count_ones() as u32;
                (file, bitset, reused)
            } else {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&tmp_path)?;
                file.set_len(file_size)?;
                let bitset = BitSet::new(num_blocks);
                (file, bitset, 0)
            };

        let receiver = Self {
            dst_path,
            tmp_path,
            meta_path,
            staging_file: Arc::new(staging_file),
            file_size,
            block_size,
            quick_sig,
            tree,
            have_bitmap,
            decompressor: BlockDecompressor::new()?,
            decomp_buf: Vec::new(),
            blocks_since_flush: 0,
            wire_bytes_received: 0,
            blocks_received: 0,
            blocks_reused,
        };

        if blocks_reused == 0 {
            receiver.flush_meta()?;
        }

        Ok(receiver)
    }

    /// Compact bitset of blocks currently present on disk (advertised to sender for resume).
    pub fn have_bitmap(&self) -> Vec<u8> {
        self.have_bitmap.as_bytes().to_vec()
    }

    /// Cloneable handle to the preallocated staging file for lock-free concurrent `pwrite`s
    /// across parallel QUIC stripe tasks.
    pub fn staging_file(&self) -> Arc<File> {
        Arc::clone(&self.staging_file)
    }

    /// Expected total file size in bytes.
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Fixed block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// Total number of blocks in this transfer.
    pub fn num_blocks(&self) -> usize {
        self.tree.num_blocks()
    }

    /// Decompress, hash via [`Blake3BlockTree::hash_block`], `pwrite` to exact `offset`, and
    /// record the block in the tree and resume bitmap.
    pub fn write_block(
        &mut self,
        block_index: u32,
        offset: u64,
        raw_len: u32,
        codec: u8,
        payload: &[u8],
    ) -> Result<(), DeltaError> {
        let expected_len = expected_block_len(self.file_size, self.block_size, block_index)
            .ok_or_else(|| {
                DeltaError::WireDecode(format!(
                    "block_index {block_index} out of bounds for file_size {}",
                    self.file_size
                ))
            })?;
        let expected_offset = u64::from(block_index) * u64::from(self.block_size);
        if offset != expected_offset {
            return Err(DeltaError::WireDecode(format!(
                "block {block_index} offset mismatch: expected {expected_offset}, got {offset}"
            )));
        }
        if raw_len != expected_len {
            return Err(DeltaError::ChunkLengthMismatch {
                index: block_index,
                expected: expected_len,
                actual: raw_len as usize,
            });
        }

        self.decompressor.decompress_into(
            codec,
            payload,
            raw_len as usize,
            self.block_size as usize,
            &mut self.decomp_buf,
        )?;
        let cv = Blake3BlockTree::hash_block(
            self.file_size,
            self.block_size,
            block_index,
            &self.decomp_buf,
        );
        write_all_at(&self.staging_file, &self.decomp_buf, offset)?;
        self.record_prewritten_block(block_index, cv, payload.len() as u64)
    }

    /// Parallel-worker-friendly completion hook: after a worker task has already decompressed,
    /// computed `cv = Blake3BlockTree::hash_block(...)`, and called
    /// `write_all_at(&staging_file, raw, offset)` lock-free, record the block under brief lock.
    pub fn record_prewritten_block(
        &mut self,
        block_index: u32,
        cv: [u8; 32],
        wire_len: u64,
    ) -> Result<(), DeltaError> {
        self.tree.set_block_cv(block_index, cv)?;
        let newly_set = self.have_bitmap.set(block_index as usize);
        self.wire_bytes_received = self.wire_bytes_received.saturating_add(wire_len);
        if newly_set {
            self.blocks_received = self.blocks_received.saturating_add(1);
        }
        self.blocks_since_flush = self.blocks_since_flush.saturating_add(1);
        if self.blocks_since_flush >= META_FLUSH_INTERVAL {
            self.flush_meta()?;
            self.blocks_since_flush = 0;
        }
        Ok(())
    }

    /// Persist the compact `.meta` resume sidecar atomically.
    pub fn flush_meta(&self) -> Result<(), DeltaError> {
        let bm = self.have_bitmap.as_bytes();
        let mut buf = Vec::with_capacity(8 + 8 + 4 + 32 + 4 + bm.len());
        buf.extend_from_slice(STREAM_META_MAGIC);
        buf.extend_from_slice(&self.file_size.to_be_bytes());
        buf.extend_from_slice(&self.block_size.to_be_bytes());
        buf.extend_from_slice(&self.quick_sig);
        buf.extend_from_slice(&(bm.len() as u32).to_be_bytes());
        buf.extend_from_slice(bm);
        write_meta_atomic(&self.meta_path, &buf)?;
        Ok(())
    }

    /// Verify exact whole-file BLAKE3 digest without re-reading freshly written blocks (only
    /// hashing any blocks resumed from disk in parallel), `sync_data()`, atomically rename
    /// staging file into `dst_path`, and clean up `.meta`.
    pub fn finalize(mut self, expected_total_hash: [u8; 32]) -> Result<TransferStats, DeltaError> {
        if !self.have_bitmap.is_complete() {
            let missing = (0..self.have_bitmap.len())
                .find(|&i| !self.have_bitmap.is_set(i))
                .unwrap_or(0) as u32;
            return Err(DeltaError::MissingChunk {
                index: missing,
                hash: String::new(),
            });
        }

        // Only re-hash blocks that came from a resumed `.tmp` file (freshly written blocks
        // already populated `self.tree` with zero extra disk I/O!).
        let resumed_indices: Vec<u32> = (0..self.tree.num_blocks() as u32)
            .filter(|&i| !self.tree.has_block(i))
            .collect();
        if !resumed_indices.is_empty() {
            let computed = hash_blocks_parallel(
                &self.staging_file,
                self.file_size,
                self.block_size,
                &resumed_indices,
            )?;
            for (idx, cv) in computed {
                self.tree.set_block_cv(idx, cv)?;
            }
        }

        let actual_hash = self.tree.finalize()?;
        if actual_hash != expected_total_hash {
            let _ = fs::remove_file(&self.meta_path);
            let _ = fs::remove_file(&self.tmp_path);
            return Err(DeltaError::IntegrityMismatch {
                expected: hex::encode(expected_total_hash),
                actual: hex::encode(actual_hash),
            });
        }

        // Drop handle before atomic rename (matches scp/rsync page-cache writeback semantics
        // without blocking several seconds on synchronous fsync for multi-GB copies).
        drop(self.staging_file);
        fs::rename(&self.tmp_path, &self.dst_path)?;
        let _ = fs::remove_file(&self.meta_path);

        let savings_pct = if self.file_size == 0 {
            100.0
        } else {
            ((1.0 - (self.wire_bytes_received as f64 / self.file_size as f64)) * 100.0)
                .clamp(0.0, 100.0)
        };

        Ok(TransferStats {
            total_bytes: self.file_size,
            bytes_transferred: self.wire_bytes_received,
            chunks_reused: self.blocks_reused,
            chunks_sent: self.blocks_received,
            savings_pct,
        })
    }
}

// ============================================================================
// DeltaReceiver (Zero-Memory-Bloat Preallocated Delta Staging + Resume)
// ============================================================================

/// High-throughput FastCDC delta receiver using a preallocated `.nsh-delta-*.tmp` staging file
/// and tiny `.nsh-delta-*.meta` bitset — zero in-memory `HashMap` of received chunk payloads.
pub struct DeltaReceiver {
    dst_path: PathBuf,
    tmp_path: PathBuf,
    meta_path: PathBuf,
    staging_file: Arc<File>,
    manifest: FileManifest,
    have_bitmap: BitSet,
    decompressor: BlockDecompressor,
    decomp_buf: Vec<u8>,
    chunks_since_flush: u32,
    wire_bytes_received: u64,
    chunks_sent: u32,
    chunks_reused: u32,
}

impl DeltaReceiver {
    /// Open a preallocated `.nsh-delta-*.tmp` staging file or resume an interrupted delta
    /// transfer matching `manifest`.
    ///
    /// Returns `(receiver, already_received_hashes)` where `already_received_hashes` can be
    /// passed directly into [`crate::delta::compute_delta_plan`] so already-written chunks are
    /// never re-requested.
    pub fn open_or_resume(
        dst_path: impl AsRef<Path>,
        manifest: FileManifest,
    ) -> Result<(Self, HashSet<[u8; 32]>), DeltaError> {
        let dst_path = dst_path.as_ref().to_path_buf();
        let parent = dst_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let (tmp_path, meta_path) = delta_staging_paths(&dst_path);
        let num_chunks = manifest.chunks.len();

        let resumed_bitset = probe_delta_meta(&tmp_path, &meta_path, &manifest);

        let (staging_file, have_bitmap, already_have, chunks_reused) =
            if let Some(bitset) = resumed_bitset {
                let file = OpenOptions::new().read(true).write(true).open(&tmp_path)?;

                // Only include a chunk hash in `already_have` if EVERY occurrence of that hash
                // in `manifest` is already present in `bitset` (handles duplicate chunks safely).
                let mut hash_all_present: HashMap<[u8; 32], bool> =
                    HashMap::with_capacity(num_chunks);
                for (i, c) in manifest.chunks.iter().enumerate() {
                    let present = bitset.is_set(i);
                    hash_all_present
                        .entry(c.hash)
                        .and_modify(|all| *all &= present)
                        .or_insert(present);
                }
                let already_have: HashSet<[u8; 32]> = hash_all_present
                    .into_iter()
                    .filter_map(|(h, all)| all.then_some(h))
                    .collect();
                let reused = bitset.count_ones() as u32;
                (file, bitset, already_have, reused)
            } else {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&tmp_path)?;
                file.set_len(manifest.file_size)?;
                let bitset = BitSet::new(num_chunks);
                (file, bitset, HashSet::new(), 0)
            };

        let receiver = Self {
            dst_path,
            tmp_path,
            meta_path,
            staging_file: Arc::new(staging_file),
            manifest,
            have_bitmap,
            decompressor: BlockDecompressor::new()?,
            decomp_buf: Vec::new(),
            chunks_since_flush: 0,
            wire_bytes_received: 0,
            chunks_sent: 0,
            chunks_reused,
        };

        if chunks_reused == 0 {
            receiver.flush_meta()?;
        }

        Ok((receiver, already_have))
    }

    /// Cloneable handle to the preallocated staging file for lock-free concurrent writes.
    pub fn staging_file(&self) -> Arc<File> {
        Arc::clone(&self.staging_file)
    }

    /// Target manifest being reconstructed.
    pub fn manifest(&self) -> &FileManifest {
        &self.manifest
    }

    /// Compact bitset of chunks currently written to staging.
    pub fn have_bitmap(&self) -> Vec<u8> {
        self.have_bitmap.as_bytes().to_vec()
    }

    /// Decompress, verify BLAKE3 hash, `pwrite` to exact chunk offset, and update resume bitset.
    pub fn write_received_chunk(
        &mut self,
        index: u32,
        offset: u64,
        raw_len: u32,
        codec: u8,
        expected_hash: [u8; 32],
        payload: &[u8],
    ) -> Result<(), DeltaError> {
        let meta = self.manifest.chunks.get(index as usize).ok_or_else(|| {
            DeltaError::WireDecode(format!(
                "delta chunk index {index} out of bounds (num_chunks={})",
                self.manifest.chunks.len()
            ))
        })?;
        if meta.offset != offset {
            return Err(DeltaError::WireDecode(format!(
                "chunk {index} offset mismatch: expected {}, got {offset}",
                meta.offset
            )));
        }
        if meta.length != raw_len {
            return Err(DeltaError::ChunkLengthMismatch {
                index,
                expected: meta.length,
                actual: raw_len as usize,
            });
        }
        if meta.hash != expected_hash {
            return Err(DeltaError::ChunkHashMismatch {
                index,
                expected: hex::encode(meta.hash),
                actual: hex::encode(expected_hash),
            });
        }

        self.decompressor.decompress_into(
            codec,
            payload,
            raw_len as usize,
            MAXIMUM_MAX,
            &mut self.decomp_buf,
        )?;

        let actual_hash = *blake3::hash(&self.decomp_buf).as_bytes();
        if actual_hash != expected_hash {
            return Err(DeltaError::ChunkHashMismatch {
                index,
                expected: hex::encode(expected_hash),
                actual: hex::encode(actual_hash),
            });
        }

        write_all_at(&self.staging_file, &self.decomp_buf, offset)?;
        self.record_prewritten_chunk(index, payload.len() as u64)
    }

    /// Parallel-worker-friendly completion hook after a worker has decompressed, verified,
    /// and positional-written chunk `index` to `staging_file()`.
    pub fn record_prewritten_chunk(
        &mut self,
        index: u32,
        wire_len: u64,
    ) -> Result<(), DeltaError> {
        if index as usize >= self.manifest.chunks.len() {
            return Err(DeltaError::WireDecode(format!(
                "delta chunk index {index} out of bounds (num_chunks={})",
                self.manifest.chunks.len()
            )));
        }
        let newly_set = self.have_bitmap.set(index as usize);
        self.wire_bytes_received = self.wire_bytes_received.saturating_add(wire_len);
        if newly_set {
            self.chunks_sent = self.chunks_sent.saturating_add(1);
        }
        self.chunks_since_flush = self.chunks_since_flush.saturating_add(1);
        if self.chunks_since_flush >= META_FLUSH_INTERVAL {
            self.flush_meta()?;
            self.chunks_since_flush = 0;
        }
        Ok(())
    }

    /// Copy all reusable chunks specified in `plan` from `existing_path` into `staging` using a
    /// single `File::open` and contiguous-run coalescing up to 4 MiB per I/O call.
    ///
    /// Safe to execute concurrently on a background thread using `receiver.staging_file()`,
    /// followed by [`DeltaReceiver::record_reused_chunks`].
    pub fn copy_reusable_chunks(
        staging: &File,
        existing_path: &Path,
        manifest: &FileManifest,
        plan: &DeltaPlan,
    ) -> Result<u32, DeltaError> {
        copy_reusable_chunks(staging, existing_path, manifest, plan)
    }

    /// Record reusable chunks previously copied via [`copy_reusable_chunks`] into this
    /// receiver's resume bitset and accounting, then flush `.meta`.
    pub fn record_reused_chunks(&mut self, reusable: &[(u32, u64)]) -> Result<(), DeltaError> {
        for &(idx, _) in reusable {
            if idx as usize >= self.manifest.chunks.len() {
                return Err(DeltaError::WireDecode(format!(
                    "reusable chunk index {idx} out of bounds (num_chunks={})",
                    self.manifest.chunks.len()
                )));
            }
            if self.have_bitmap.set(idx as usize) {
                self.chunks_reused = self.chunks_reused.saturating_add(1);
            }
        }
        self.flush_meta()
    }

    /// Convenience method: copy all reusable chunks not yet present in `have_bitmap` from
    /// `existing_path` into staging (with contiguous-run coalescing), mark them present, and
    /// flush `.meta`.
    pub fn apply_reusable_chunks(
        &mut self,
        existing_path: &Path,
        plan: &DeltaPlan,
    ) -> Result<u32, DeltaError> {
        let pending: Vec<(u32, u64)> = plan
            .reusable_chunks
            .iter()
            .copied()
            .filter(|&(idx, _)| !self.have_bitmap.is_set(idx as usize))
            .collect();
        if pending.is_empty() {
            return Ok(0);
        }
        let filtered_plan = DeltaPlan {
            missing_chunks: Vec::new(),
            reusable_chunks: pending,
            already_received_chunks: Vec::new(),
            total_bytes: plan.total_bytes,
            bytes_to_transfer: 0,
        };
        let copied = copy_reusable_chunks(
            &self.staging_file,
            existing_path,
            &self.manifest,
            &filtered_plan,
        )?;
        self.record_reused_chunks(&filtered_plan.reusable_chunks)?;
        Ok(copied)
    }

    /// Persist the compact `.nsh-delta-*.meta` resume sidecar atomically.
    pub fn flush_meta(&self) -> Result<(), DeltaError> {
        let bm = self.have_bitmap.as_bytes();
        let mut buf = Vec::with_capacity(8 + 8 + 32 + 4 + 4 + bm.len());
        buf.extend_from_slice(DELTA_META_MAGIC);
        buf.extend_from_slice(&self.manifest.file_size.to_be_bytes());
        buf.extend_from_slice(&self.manifest.total_hash);
        buf.extend_from_slice(&(self.manifest.chunks.len() as u32).to_be_bytes());
        buf.extend_from_slice(&(bm.len() as u32).to_be_bytes());
        buf.extend_from_slice(bm);
        write_meta_atomic(&self.meta_path, &buf)?;
        Ok(())
    }

    /// Verify all chunks are present, perform parallel whole-file BLAKE3 verification via
    /// [`Blake3BlockTree`] + [`hash_blocks_parallel`], `sync_data()`, atomically rename staging
    /// file into `dst_path`, and remove `.meta`.
    pub fn finalize(self) -> Result<TransferStats, DeltaError> {
        if !self.have_bitmap.is_complete() {
            let missing = (0..self.have_bitmap.len())
                .find(|&i| !self.have_bitmap.is_set(i))
                .unwrap_or(0);
            let hash = self
                .manifest
                .chunks
                .get(missing)
                .map(|c| hex::encode(c.hash))
                .unwrap_or_default();
            return Err(DeltaError::MissingChunk {
                index: missing as u32,
                hash,
            });
        }

        let actual_hash = if self.manifest.file_size == 0 {
            *blake3::hash(b"").as_bytes()
        } else {
            let mut tree = Blake3BlockTree::new(self.manifest.file_size, STREAM_BLOCK_SIZE)?;
            let all_blocks: Vec<u32> = (0..tree.num_blocks() as u32).collect();
            let cvs = hash_blocks_parallel(
                &self.staging_file,
                self.manifest.file_size,
                STREAM_BLOCK_SIZE,
                &all_blocks,
            )?;
            for (idx, cv) in cvs {
                tree.set_block_cv(idx, cv)?;
            }
            tree.finalize()?
        };

        if actual_hash != self.manifest.total_hash {
            let _ = fs::remove_file(&self.meta_path);
            let _ = fs::remove_file(&self.tmp_path);
            return Err(DeltaError::IntegrityMismatch {
                expected: hex::encode(self.manifest.total_hash),
                actual: hex::encode(actual_hash),
            });
        }

        // Drop handle before atomic rename (matches scp/rsync page-cache writeback semantics).
        drop(self.staging_file);
        fs::rename(&self.tmp_path, &self.dst_path)?;
        let _ = fs::remove_file(&self.meta_path);

        let savings_pct = if self.manifest.file_size == 0 {
            100.0
        } else {
            ((1.0 - (self.wire_bytes_received as f64 / self.manifest.file_size as f64)) * 100.0)
                .clamp(0.0, 100.0)
        };

        Ok(TransferStats {
            total_bytes: self.manifest.file_size,
            bytes_transferred: self.wire_bytes_received,
            chunks_reused: self.chunks_reused,
            chunks_sent: self.chunks_sent,
            savings_pct,
        })
    }
}

/// Copy reusable chunks from `existing_path` into `staging` using a single `File::open` and
/// contiguous-run coalescing up to 4 MiB per read/write pair.
pub fn copy_reusable_chunks(
    staging: &File,
    existing_path: &Path,
    manifest: &FileManifest,
    plan: &DeltaPlan,
) -> Result<u32, DeltaError> {
    if plan.reusable_chunks.is_empty() {
        return Ok(0);
    }

    let existing_file = File::open(existing_path)?;
    let existing_len = existing_file.metadata()?.len();

    // Resolve (new_offset, existing_offset, length) triples and sort by new_offset for
    // sequential writes and maximum contiguous coalescing.
    let mut entries: Vec<(u64, u64, u32)> = Vec::with_capacity(plan.reusable_chunks.len());
    for &(chunk_idx, existing_offset) in &plan.reusable_chunks {
        let meta = manifest.chunks.get(chunk_idx as usize).ok_or_else(|| {
            DeltaError::WireDecode(format!(
                "reusable chunk index {chunk_idx} out of bounds (num_chunks={})",
                manifest.chunks.len()
            ))
        })?;
        let end_existing = existing_offset
            .checked_add(u64::from(meta.length))
            .ok_or_else(|| DeltaError::WireDecode("existing offset overflow".into()))?;
        if end_existing > existing_len {
            return Err(DeltaError::MissingChunk {
                index: chunk_idx,
                hash: hex::encode(meta.hash),
            });
        }
        entries.push((meta.offset, existing_offset, meta.length));
    }
    entries.sort_unstable_by_key(|&(new_off, _, _)| new_off);

    let mut copy_buf: Vec<u8> = Vec::new();
    let mut copied_chunks: u32 = 0;

    let mut i = 0;
    while i < entries.len() {
        let (run_new_off, run_existing_off, first_len) = entries[i];
        let mut run_len = first_len as usize;
        let mut j = i + 1;

        while j < entries.len() {
            let (next_new_off, next_existing_off, next_len) = entries[j];
            let next_len_usize = next_len as usize;
            if next_new_off == run_new_off + run_len as u64
                && next_existing_off == run_existing_off + run_len as u64
                && run_len.saturating_add(next_len_usize) <= MAX_COALESCED_COPY_BYTES
            {
                run_len += next_len_usize;
                j += 1;
            } else {
                break;
            }
        }

        if copy_buf.len() < run_len {
            copy_buf.resize(run_len, 0);
        }
        read_exact_at(&existing_file, &mut copy_buf[..run_len], run_existing_off)?;
        write_all_at(staging, &copy_buf[..run_len], run_new_off)?;

        copied_chunks = copied_chunks.saturating_add((j - i) as u32);
        i = j;
    }

    Ok(copied_chunks)
}

fn probe_delta_meta(tmp_path: &Path, meta_path: &Path, manifest: &FileManifest) -> Option<BitSet> {
    let tmp_meta = fs::metadata(tmp_path).ok()?;
    if tmp_meta.len() != manifest.file_size {
        return None;
    }

    let raw = fs::read(meta_path).ok()?;
    // Format: magic(8) + file_size(8) + total_hash(32) + num_chunks(4) + bitmap_len(4) + bitmap
    const HEADER_LEN: usize = 8 + 8 + 32 + 4 + 4;
    if raw.len() < HEADER_LEN || &raw[0..8] != DELTA_META_MAGIC {
        return None;
    }
    let file_size = u64::from_be_bytes(raw[8..16].try_into().ok()?);
    let mut total_hash = [0u8; 32];
    total_hash.copy_from_slice(&raw[16..48]);
    let num_chunks = u32::from_be_bytes(raw[48..52].try_into().ok()?) as usize;
    let bitmap_len = u32::from_be_bytes(raw[52..56].try_into().ok()?) as usize;

    if file_size != manifest.file_size
        || total_hash != manifest.total_hash
        || num_chunks != manifest.chunks.len()
        || raw.len() != HEADER_LEN + bitmap_len
    {
        return None;
    }

    BitSet::from_bytes(raw[HEADER_LEN..].to_vec(), num_chunks).ok()
}

// ============================================================================
// Fast Sliding-Window FastCDC + Parallel BLAKE3 Manifest Builder
// ============================================================================

/// Compute a [`FileManifest`] identical to [`crate::delta::compute_manifest_with_profile`],
/// using a single `File::open`, a 16 MiB sliding window `FastCDC` scan (eliminating per-chunk
/// heap allocations and memmoves), and multi-threaded `std::thread::scope` BLAKE3 chunk
/// hashing (up to 4 threads, zero `rayon`).
pub fn compute_manifest_fast(
    path: impl AsRef<Path>,
    profile: ChunkProfile,
) -> Result<FileManifest, DeltaError> {
    profile.validate()?;
    let mut file = File::open(path.as_ref())?;
    let file_len = file.metadata()?.len();

    if file_len == 0 {
        return Ok(FileManifest {
            file_size: 0,
            total_hash: *blake3::hash(b"").as_bytes(),
            chunks: Vec::new(),
        });
    }

    let window_cap = FAST_MANIFEST_WINDOW_BYTES
        .max(profile.max_size.saturating_mul(2))
        .min(usize::try_from(file_len).unwrap_or(usize::MAX).max(profile.max_size));
    let mut buf = vec![0u8; window_cap];
    let mut valid_len: usize = 0;
    let mut eof = false;

    let mut total_hasher = blake3::Hasher::new();
    let mut chunks: Vec<ChunkMeta> = Vec::with_capacity((file_len as usize / profile.avg_size) + 1);
    let mut file_offset: u64 = 0;
    let mut next_index: u32 = 0;

    let hw_threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let max_workers = hw_threads.clamp(1, MAX_HASH_THREADS);

    // Reusable vector of (local_offset, length) spans discovered in the current window.
    let mut spans: Vec<(usize, usize)> = Vec::new();

    loop {
        while !eof && valid_len < buf.len() {
            match file.read(&mut buf[valid_len..]) {
                Ok(0) => eof = true,
                Ok(n) => valid_len += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(DeltaError::Io(e)),
            }
        }

        if valid_len == 0 {
            break;
        }

        spans.clear();
        let mut pos: usize = 0;
        {
            let window = &buf[..valid_len];
            let chunker = FastCDC::new(window, profile.min_size, profile.avg_size, profile.max_size);
            while (valid_len - pos) >= profile.max_size || (eof && pos < valid_len) {
                let remaining = (valid_len - pos).min(profile.max_size);
                let (_gear_hash, cutpoint) = chunker.cut(pos, remaining);
                let len = cutpoint - pos;
                if len == 0 {
                    break;
                }
                spans.push((pos, len));
                pos = cutpoint;
            }
        }

        let consumed = pos;
        if consumed == 0 {
            break;
        }

        // Hash all discovered chunks in parallel AND update `total_hasher` over `&buf[..consumed]`
        // concurrently inside a single `std::thread::scope`.
        let consumed_slice = &buf[..consumed];
        let chunk_hashes: Vec<[u8; 32]> = if max_workers == 1 || spans.len() < 4 {
            total_hasher.update(consumed_slice);
            spans
                .iter()
                .map(|&(off, len)| *blake3::hash(&consumed_slice[off..off + len]).as_bytes())
                .collect()
        } else {
            let num_chunk_workers = max_workers.min(spans.len());
            let batch_size = spans.len().div_ceil(num_chunk_workers);
            std::thread::scope(|scope| {
                let total_handle = scope.spawn(|| {
                    total_hasher.update(consumed_slice);
                });

                let mut handles = Vec::with_capacity(num_chunk_workers);
                for span_batch in spans.chunks(batch_size) {
                    handles.push(scope.spawn(move || {
                        let mut hashes = Vec::with_capacity(span_batch.len());
                        for &(off, len) in span_batch {
                            hashes.push(*blake3::hash(&consumed_slice[off..off + len]).as_bytes());
                        }
                        hashes
                    }));
                }

                total_handle.join().expect("total_hasher thread panicked");
                let mut out = Vec::with_capacity(spans.len());
                for h in handles {
                    out.extend(h.join().expect("chunk hash worker panicked"));
                }
                out
            })
        };

        for (&(local_off, len), hash) in spans.iter().zip(chunk_hashes) {
            let length = u32::try_from(len).map_err(|_| DeltaError::ChunkCountOverflow)?;
            let index = next_index;
            next_index = next_index
                .checked_add(1)
                .ok_or(DeltaError::ChunkCountOverflow)?;
            chunks.push(ChunkMeta {
                index,
                offset: file_offset + local_off as u64,
                length,
                hash,
            });
        }

        file_offset += consumed as u64;
        if consumed < valid_len {
            buf.copy_within(consumed..valid_len, 0);
        }
        valid_len -= consumed;

        if eof && valid_len == 0 {
            break;
        }
    }

    Ok(FileManifest {
        file_size: file_offset,
        total_hash: *total_hasher.finalize().as_bytes(),
        chunks,
    })
}

// ============================================================================
// Compact Raw QUIC Bulk Stream Framing (21 bytes / block, 53 bytes / delta chunk)
// ============================================================================

/// Compact 21-byte big-endian header framing each streaming block on a raw QUIC bulk stripe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkBlockHeader {
    pub block_index: u32,
    pub offset: u64,
    pub raw_len: u32,
    pub codec: u8,
    pub payload_len: u32,
}

impl BulkBlockHeader {
    /// Clean end-of-stripe sentinel header (`block_index == BULK_BLOCK_SENTINEL`).
    pub const fn sentinel() -> Self {
        Self {
            block_index: BULK_BLOCK_SENTINEL,
            offset: 0,
            raw_len: 0,
            codec: CODEC_RAW,
            payload_len: 0,
        }
    }

    /// Return `true` if this header is an end-of-stripe sentinel.
    pub const fn is_sentinel(&self) -> bool {
        self.block_index == BULK_BLOCK_SENTINEL
    }
}

/// Encode [`BulkBlockHeader`] into its exact 21-byte big-endian wire representation.
pub fn encode_bulk_block_header(hdr: &BulkBlockHeader) -> [u8; BULK_BLOCK_HEADER_LEN] {
    let mut buf = [0u8; BULK_BLOCK_HEADER_LEN];
    buf[0..4].copy_from_slice(&hdr.block_index.to_be_bytes());
    buf[4..12].copy_from_slice(&hdr.offset.to_be_bytes());
    buf[12..16].copy_from_slice(&hdr.raw_len.to_be_bytes());
    buf[16] = hdr.codec;
    buf[17..21].copy_from_slice(&hdr.payload_len.to_be_bytes());
    buf
}

/// Decode a 21-byte big-endian buffer into a [`BulkBlockHeader`].
pub fn decode_bulk_block_header(buf: &[u8; BULK_BLOCK_HEADER_LEN]) -> BulkBlockHeader {
    BulkBlockHeader {
        block_index: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        offset: u64::from_be_bytes([
            buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
        ]),
        raw_len: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        codec: buf[16],
        payload_len: u32::from_be_bytes([buf[17], buf[18], buf[19], buf[20]]),
    }
}

/// Compact 53-byte big-endian header framing each FastCDC delta chunk on a raw QUIC bulk stripe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkDeltaChunkHeader {
    pub index: u32,
    pub offset: u64,
    pub raw_len: u32,
    pub codec: u8,
    pub hash: [u8; 32],
    pub payload_len: u32,
}

impl BulkDeltaChunkHeader {
    /// Clean end-of-stripe sentinel header (`index == BULK_BLOCK_SENTINEL`).
    pub const fn sentinel() -> Self {
        Self {
            index: BULK_BLOCK_SENTINEL,
            offset: 0,
            raw_len: 0,
            codec: CODEC_RAW,
            hash: [0u8; 32],
            payload_len: 0,
        }
    }

    /// Return `true` if this header is an end-of-stripe sentinel.
    pub const fn is_sentinel(&self) -> bool {
        self.index == BULK_BLOCK_SENTINEL
    }
}

/// Encode [`BulkDeltaChunkHeader`] into its exact 53-byte big-endian wire representation.
pub fn encode_bulk_delta_chunk_header(
    hdr: &BulkDeltaChunkHeader,
) -> [u8; BULK_DELTA_CHUNK_HEADER_LEN] {
    let mut buf = [0u8; BULK_DELTA_CHUNK_HEADER_LEN];
    buf[0..4].copy_from_slice(&hdr.index.to_be_bytes());
    buf[4..12].copy_from_slice(&hdr.offset.to_be_bytes());
    buf[12..16].copy_from_slice(&hdr.raw_len.to_be_bytes());
    buf[16] = hdr.codec;
    buf[17..49].copy_from_slice(&hdr.hash);
    buf[49..53].copy_from_slice(&hdr.payload_len.to_be_bytes());
    buf
}

/// Decode a 53-byte big-endian buffer into a [`BulkDeltaChunkHeader`].
pub fn decode_bulk_delta_chunk_header(
    buf: &[u8; BULK_DELTA_CHUNK_HEADER_LEN],
) -> BulkDeltaChunkHeader {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&buf[17..49]);
    BulkDeltaChunkHeader {
        index: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        offset: u64::from_be_bytes([
            buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
        ]),
        raw_len: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        codec: buf[16],
        hash,
        payload_len: u32::from_be_bytes([buf[49], buf[50], buf[51], buf[52]]),
    }
}

// ============================================================================
// Comprehensive Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::delta::{compute_delta_plan, compute_manifest_with_profile, read_chunk_from_open_file};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_test_dir(name: &str) -> PathBuf {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-transfer-stream-io-{name}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Deterministic xorshift64* PRNG for repeatable high-entropy test data.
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

    /// Deterministic Fisher-Yates shuffle for testing out-of-order block insertion.
    fn shuffle_indices(indices: &mut [u32], seed: u64) {
        let mut x = seed.max(1);
        for i in (1..indices.len()).rev() {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let j = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) as usize) % (i + 1);
            indices.swap(i, j);
        }
    }

    #[test]
    fn blake3_block_tree_matches_standard_blake3_all_edge_sizes_out_of_order() {
        let sizes: &[usize] = &[
            0,
            1,
            1023,
            1024,
            1025,
            1024 * 1024,
            1024 * 1024 + 1,
            5 * 1024 * 1024 + 12345,
        ];

        for &size in sizes {
            let data = fill_pseudo_random(size, (size as u64).wrapping_add(0xC0FFEE));
            let expected = *blake3::hash(&data).as_bytes();

            let mut tree = Blake3BlockTree::new(size as u64, STREAM_BLOCK_SIZE).unwrap();
            let num_blocks = tree.num_blocks();
            let mut order: Vec<u32> = (0..num_blocks as u32).collect();
            shuffle_indices(&mut order, (size as u64) ^ 0x9E37_79B9_7F4A_7C15);

            for &idx in &order {
                assert!(!tree.has_block(idx));
                let start = (idx as usize) * (STREAM_BLOCK_SIZE as usize);
                let end = (start + STREAM_BLOCK_SIZE as usize).min(size);
                let cv = Blake3BlockTree::hash_block(
                    size as u64,
                    STREAM_BLOCK_SIZE,
                    idx,
                    &data[start..end],
                );
                tree.set_block_cv(idx, cv).unwrap();
                assert!(tree.has_block(idx));
            }

            assert!(tree.all_present());
            let actual = tree.finalize().unwrap();
            assert_eq!(
                actual, expected,
                "Blake3BlockTree mismatch for size={size} with STREAM_BLOCK_SIZE"
            );
        }

        // Also test small power-of-two block sizes (1024, 2048, 4096) across many tree shapes.
        for block_size in [1024u32, 2048, 4096] {
            for num_blocks_approx in [2usize, 3, 4, 5, 7, 8, 9, 15, 16, 17] {
                let size = num_blocks_approx * block_size as usize - 137;
                let data = fill_pseudo_random(size, size as u64);
                let expected = *blake3::hash(&data).as_bytes();

                let mut tree = Blake3BlockTree::new(size as u64, block_size).unwrap();
                let mut order: Vec<u32> = (0..tree.num_blocks() as u32).collect();
                shuffle_indices(&mut order, size as u64 ^ 0x12345);
                for &idx in &order {
                    let start = (idx as usize) * (block_size as usize);
                    let end = (start + block_size as usize).min(size);
                    let cv = Blake3BlockTree::hash_block(size as u64, block_size, idx, &data[start..end]);
                    tree.set_block_cv(idx, cv).unwrap();
                }
                assert_eq!(tree.finalize().unwrap(), expected);
            }
        }

        // Reject non-power-of-two or <1024 block sizes.
        assert!(Blake3BlockTree::new(4096, 512).is_err());
        assert!(Blake3BlockTree::new(4096, 3072).is_err());
    }

    #[test]
    fn adaptive_zstd_compressible_incompressible_magic_and_bomb_rejection() {
        // 1. Highly compressible JSON/text -> CODEC_ZSTD and >70% savings.
        let mut comp = AdaptiveZstdCompressor::with_default_config().unwrap();
        let mut decomp = BlockDecompressor::new().unwrap();

        let json_line = br#"{"event":"ssh_session","host":"prod-eu-west-01.internal","user":"deploy","status":"ok","latency_ms":12.4}"#;
        let mut text_block = Vec::with_capacity(256 * 1024);
        while text_block.len() < 256 * 1024 {
            text_block.extend_from_slice(json_line);
            text_block.push(b'\n');
        }
        let (codec, compressed) = comp.compress_adaptive(&text_block);
        assert_eq!(codec, CODEC_ZSTD);
        let savings_pct = (1.0 - (compressed.len() as f64 / text_block.len() as f64)) * 100.0;
        assert!(
            savings_pct > 70.0,
            "expected >70% savings on JSON text, got {savings_pct:.2}%"
        );
        let roundtrip = decomp
            .decompress(codec, &compressed, text_block.len(), STREAM_BLOCK_SIZE as usize)
            .unwrap();
        assert_eq!(roundtrip, text_block);

        // 2. Incompressible pseudo-random bytes -> rapid bypass to CODEC_RAW.
        let mut rand_comp = AdaptiveZstdCompressor::with_default_config().unwrap();
        let random_block = fill_pseudo_random(256 * 1024, 0xABCD_EF01_2345_6789);
        let (c1, p1) = rand_comp.compress_adaptive(&random_block);
        assert_eq!(c1, CODEC_RAW);
        assert_eq!(p1.as_ref(), random_block.as_slice());
        assert!(rand_comp.is_bypassing(), "incompressible block should immediately engage bypass");

        let (c2, p2) = rand_comp.compress_adaptive(&random_block);
        assert_eq!(c2, CODEC_RAW);
        assert_eq!(p2.as_ref(), random_block.as_slice());

        // 3. Magic headers (zstd & gzip) trigger immediate bypass without compressing.
        for magic in [&[0x28u8, 0xB5, 0x2F, 0xFD, 0x00, 0x00][..], &[0x1F, 0x8B, 0x08, 0x00][..]] {
            let mut mcomp = AdaptiveZstdCompressor::with_default_config().unwrap();
            mcomp.hint_magic_header(magic);
            assert!(mcomp.is_bypassing());
            // Even compressible data is bypassed immediately after a precompressed magic hint.
            let (mc, _) = mcomp.compress_adaptive(&text_block);
            assert_eq!(mc, CODEC_RAW);
        }

        // 4. Decompression bomb rejection:
        // (a) expected_raw_len > max_allowed_len rejected before allocating.
        let err_max = decomp
            .decompress(CODEC_ZSTD, &compressed, text_block.len(), 64 * 1024)
            .unwrap_err();
        assert!(matches!(err_max, DeltaError::WireDecode(_)));

        // (b) zstd payload claiming small expected_raw_len but expanding larger rejected!
        let err_expand = decomp
            .decompress(CODEC_ZSTD, &compressed, 1024, STREAM_BLOCK_SIZE as usize)
            .unwrap_err();
        assert!(matches!(err_expand, DeltaError::WireDecode(_)));
    }

    #[test]
    fn stream_receiver_out_of_order_resume_and_corrupt_hash_rejection() {
        let dir = temp_test_dir("stream-rx");
        let src_path = dir.join("source.bin");
        let dst_path = dir.join("dest.bin");

        let file_size = 3 * 1024 * 1024 + 54321;
        let payload = fill_pseudo_random(file_size, 0x5555_AAAA_1111_2222);
        let expected_hash = *blake3::hash(&payload).as_bytes();
        fs::write(&src_path, &payload).unwrap();

        let src_file = File::open(&src_path).unwrap();
        let (probed_size, quick_sig) = compute_quick_sig(&src_file).unwrap();
        assert_eq!(probed_size, file_size as u64);

        let block_size = STREAM_BLOCK_SIZE;
        let num_blocks = file_size.div_ceil(block_size as usize);
        assert_eq!(num_blocks, 4);

        // Attempt 1: write 2 blocks out of order (blocks 3 and 1), flush meta, and simulate crash!
        {
            let mut rx1 =
                StreamReceiver::open_or_resume(&dst_path, file_size as u64, block_size, quick_sig)
                    .unwrap();
            let mut comp = AdaptiveZstdCompressor::with_default_config().unwrap();

            for idx in [3u32, 1u32] {
                let start = idx as usize * block_size as usize;
                let end = (start + block_size as usize).min(file_size);
                let slice = &payload[start..end];
                let (codec, wire) = comp.compress_adaptive(slice);
                rx1.write_block(idx, start as u64, slice.len() as u32, codec, &wire)
                    .unwrap();
            }
            rx1.flush_meta().unwrap();
        }

        // Verify probe_stream_partial detects exact blocks 1 & 3.
        let probed_bm = probe_stream_partial(&dst_path, file_size as u64, block_size, quick_sig)
            .expect("should detect partial transfer");
        let bs = BitSet::from_bytes(probed_bm, num_blocks).unwrap();
        assert!(!bs.is_set(0));
        assert!(bs.is_set(1));
        assert!(!bs.is_set(2));
        assert!(bs.is_set(3));

        // Attempt 2: resume, send ONLY missing blocks (2 and 0) via parallel prewritten path!
        let mut rx2 =
            StreamReceiver::open_or_resume(&dst_path, file_size as u64, block_size, quick_sig)
                .unwrap();
        let resumed_bs = BitSet::from_bytes(rx2.have_bitmap(), num_blocks).unwrap();
        assert_eq!(resumed_bs.count_ones(), 2);

        let staging = rx2.staging_file();
        for idx in [2u32, 0u32] {
            assert!(!resumed_bs.is_set(idx as usize));
            let start = idx as usize * block_size as usize;
            let end = (start + block_size as usize).min(file_size);
            let slice = &payload[start..end];
            let cv = Blake3BlockTree::hash_block(file_size as u64, block_size, idx, slice);
            write_all_at(&staging, slice, start as u64).unwrap();
            rx2.record_prewritten_block(idx, cv, slice.len() as u64)
                .unwrap();
        }
        drop(staging);

        let stats = rx2.finalize(expected_hash).unwrap();
        assert_eq!(stats.total_bytes, file_size as u64);
        assert_eq!(stats.chunks_reused, 2);
        assert_eq!(stats.chunks_sent, 2);
        assert_eq!(fs::read(&dst_path).unwrap(), payload);

        // Staging sidecar files must be cleaned up.
        let (tmp_path, meta_path) = stream_staging_paths(&dst_path);
        assert!(!tmp_path.exists());
        assert!(!meta_path.exists());

        // Attempt 3: corrupt expected hash must be rejected without creating destination file.
        let corrupt_dst = dir.join("corrupt.bin");
        let mut rx3 =
            StreamReceiver::open_or_resume(&corrupt_dst, file_size as u64, block_size, quick_sig)
                .unwrap();
        for idx in 0..num_blocks as u32 {
            let start = idx as usize * block_size as usize;
            let end = (start + block_size as usize).min(file_size);
            let slice = &payload[start..end];
            rx3.write_block(idx, start as u64, slice.len() as u32, CODEC_RAW, slice)
                .unwrap();
        }
        let mut bad_hash = expected_hash;
        bad_hash[0] ^= 0xFF;
        let err = rx3.finalize(bad_hash).unwrap_err();
        assert!(matches!(err, DeltaError::IntegrityMismatch { .. }));
        assert!(!corrupt_dst.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delta_receiver_reusable_chunks_resume_and_compute_manifest_fast_equivalence() {
        let dir = temp_test_dir("delta-rx-fast");
        let existing_path = dir.join("existing.bin");
        let src_path = dir.join("updated.bin");
        let dst_path = dir.join("target.bin");

        // Create a 3.5 MiB file and edit 128 KiB in the middle.
        let file_len = 3 * 1024 * 1024 + 512 * 1024;
        let original = fill_pseudo_random(file_len, 0x7777_8888_9999_AAAA);
        let mut updated = original.clone();
        let patch = fill_pseudo_random(128 * 1024, 0x1122_3344_5566_7788);
        updated[1024 * 1024..1024 * 1024 + patch.len()].copy_from_slice(&patch);

        fs::write(&existing_path, &original).unwrap();
        fs::write(&src_path, &updated).unwrap();

        // 1. Assert `compute_manifest_fast` matches `compute_manifest_with_profile` byte-for-byte
        //    on both SMALL and DEFAULT profiles!
        for profile in [ChunkProfile::SMALL, ChunkProfile::DEFAULT] {
            let slow = compute_manifest_with_profile(&src_path, profile).unwrap();
            let fast = compute_manifest_fast(&src_path, profile).unwrap();
            assert_eq!(
                fast, slow,
                "compute_manifest_fast diverged from compute_manifest_with_profile for {profile:?}"
            );
        }

        let profile = ChunkProfile::SMALL;
        let existing_manifest = compute_manifest_fast(&existing_path, profile).unwrap();
        let src_manifest = compute_manifest_fast(&src_path, profile).unwrap();
        let src_file = File::open(&src_path).unwrap();

        // 2. Attempt 1: copy reusable chunks + receive first half of missing chunks, then crash!
        let split_at: usize;
        let missing_count_1: usize;
        {
            let (mut rx1, already_have1) =
                DeltaReceiver::open_or_resume(&dst_path, src_manifest.clone()).unwrap();
            assert!(already_have1.is_empty());

            let plan1 =
                compute_delta_plan(&src_manifest, Some(&existing_manifest), &already_have1);
            assert!(!plan1.reusable_chunks.is_empty());
            assert!(plan1.missing_chunks.len() >= 2);
            missing_count_1 = plan1.missing_chunks.len();
            split_at = missing_count_1 / 2;

            let copied = rx1.apply_reusable_chunks(&existing_path, &plan1).unwrap();
            assert_eq!(copied as usize, plan1.reusable_chunks.len());

            let mut comp = AdaptiveZstdCompressor::with_default_config().unwrap();
            for &idx in &plan1.missing_chunks[..split_at] {
                let meta = &src_manifest.chunks[idx as usize];
                let raw = read_chunk_from_open_file(&src_file, meta, true).unwrap();
                let (codec, wire) = comp.compress_adaptive(&raw);
                rx1.write_received_chunk(idx, meta.offset, meta.length, codec, meta.hash, &wire)
                    .unwrap();
            }
            rx1.flush_meta().unwrap();
        }

        assert!(has_delta_partial(&dst_path));

        // 3. Attempt 2: resume from `.nsh-delta-*.meta`, verify zero duplicate chunks sent!
        let (mut rx2, already_have2) =
            DeltaReceiver::open_or_resume(&dst_path, src_manifest.clone()).unwrap();
        let plan2 = compute_delta_plan(&src_manifest, Some(&existing_manifest), &already_have2);
        assert!(plan2.reusable_chunks.is_empty(), "reusable chunks were already copied in attempt 1");
        assert_eq!(
            plan2.missing_chunks.len(),
            missing_count_1 - split_at,
            "must request ONLY the remaining unreceived chunks"
        );

        let mut comp = AdaptiveZstdCompressor::with_default_config().unwrap();
        for &idx in &plan2.missing_chunks {
            let meta = &src_manifest.chunks[idx as usize];
            let raw = read_chunk_from_open_file(&src_file, meta, true).unwrap();
            let (codec, wire) = comp.compress_adaptive(&raw);
            rx2.write_received_chunk(idx, meta.offset, meta.length, codec, meta.hash, &wire)
                .unwrap();
        }

        let stats = rx2.finalize().unwrap();
        assert_eq!(stats.total_bytes, file_len as u64);
        assert_eq!(fs::read(&dst_path).unwrap(), updated);
        assert!(!has_delta_partial(&dst_path));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bulk_headers_roundtrip_and_sentinel() {
        let bh = BulkBlockHeader {
            block_index: 42,
            offset: 42 * 1024 * 1024,
            raw_len: 1024 * 1024,
            codec: CODEC_ZSTD,
            payload_len: 123_456,
        };
        let encoded = encode_bulk_block_header(&bh);
        assert_eq!(encoded.len(), 21);
        assert_eq!(decode_bulk_block_header(&encoded), bh);
        assert!(!bh.is_sentinel());
        assert!(BulkBlockHeader::sentinel().is_sentinel());

        let dh = BulkDeltaChunkHeader {
            index: 7,
            offset: 987_654_321,
            raw_len: 262_144,
            codec: CODEC_RAW,
            hash: [0xAB; 32],
            payload_len: 262_144,
        };
        let d_enc = encode_bulk_delta_chunk_header(&dh);
        assert_eq!(d_enc.len(), 53);
        assert_eq!(decode_bulk_delta_chunk_header(&d_enc), dh);
        assert!(!dh.is_sentinel());
        assert!(BulkDeltaChunkHeader::sentinel().is_sentinel());
    }

    #[test]
    fn compute_manifest_fast_multi_window_and_empty_and_parallel_stream_rx() {
        let dir = temp_test_dir("multi-win-par");

        // 1. Empty file and tiny file (< min_size) equivalence.
        for (name, len) in [("empty.bin", 0usize), ("tiny.bin", 513usize)] {
            let p = dir.join(name);
            let data = fill_pseudo_random(len, len as u64 + 7);
            fs::write(&p, &data).unwrap();
            let slow = compute_manifest_with_profile(&p, ChunkProfile::DEFAULT).unwrap();
            let fast = compute_manifest_fast(&p, ChunkProfile::DEFAULT).unwrap();
            assert_eq!(fast, slow, "mismatch for {name}");
        }

        // 2. Multi-window file (>16 MiB) equivalence with StreamCDC.
        let big_path = dir.join("big_18m.bin");
        let big_len = 18 * 1024 * 1024 + 7777;
        let big_data = fill_pseudo_random(big_len, 0xCAFE_1234_5678_90AB);
        fs::write(&big_path, &big_data).unwrap();
        let slow_big = compute_manifest_with_profile(&big_path, ChunkProfile::DEFAULT).unwrap();
        let fast_big = compute_manifest_fast(&big_path, ChunkProfile::DEFAULT).unwrap();
        assert_eq!(fast_big, slow_big);

        // 3. Multi-threaded parallel stripe writes into StreamReceiver with zero lock contention.
        let dst_path = dir.join("parallel_out.bin");
        let expected_hash = slow_big.total_hash;
        let src_file = File::open(&big_path).unwrap();
        let (_, quick_sig) = compute_quick_sig(&src_file).unwrap();

        let rx = std::sync::Mutex::new(
            StreamReceiver::open_or_resume(&dst_path, big_len as u64, STREAM_BLOCK_SIZE, quick_sig)
                .unwrap(),
        );
        let staging = rx.lock().unwrap().staging_file();
        let num_blocks = rx.lock().unwrap().num_blocks() as u32;

        std::thread::scope(|scope| {
            for stripe in 0..4u32 {
                let rx_ref = &rx;
                let staging_ref = &staging;
                let data_ref = &big_data;
                scope.spawn(move || {
                    let mut idx = stripe;
                    while idx < num_blocks {
                        let start = idx as usize * STREAM_BLOCK_SIZE as usize;
                        let end = (start + STREAM_BLOCK_SIZE as usize).min(big_len);
                        let slice = &data_ref[start..end];
                        let cv = Blake3BlockTree::hash_block(
                            big_len as u64,
                            STREAM_BLOCK_SIZE,
                            idx,
                            slice,
                        );
                        write_all_at(staging_ref, slice, start as u64).unwrap();
                        rx_ref
                            .lock()
                            .unwrap()
                            .record_prewritten_block(idx, cv, slice.len() as u64)
                            .unwrap();
                        idx += 4;
                    }
                });
            }
        });
        drop(staging);

        let stats = rx.into_inner().unwrap().finalize(expected_hash).unwrap();
        assert_eq!(stats.total_bytes, big_len as u64);
        assert_eq!(stats.chunks_sent, num_blocks);
        assert_eq!(fs::read(&dst_path).unwrap(), big_data);

        // 4. Empty file StreamReceiver roundtrip.
        let empty_dst = dir.join("empty_stream_out.bin");
        let empty_rx =
            StreamReceiver::open_or_resume(&empty_dst, 0, STREAM_BLOCK_SIZE, [0u8; 32]).unwrap();
        let empty_stats = empty_rx
            .finalize(*blake3::hash(b"").as_bytes())
            .unwrap();
        assert_eq!(empty_stats.total_bytes, 0);
        assert_eq!(fs::read(&empty_dst).unwrap(), b"");

        let _ = fs::remove_dir_all(&dir);
    }
}
