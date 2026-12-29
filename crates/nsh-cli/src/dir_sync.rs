//! Blazing-Fast Recursive Directory Sync (`nsh cp -r`) for NSH.
//!
//! Architecture:
//! - **Zero-RTT incremental diff**: Both endpoints scan their directory trees in parallel
//!   and attach a content-based [`compute_dir_quick_sig`] (`<0.1 ms` per file via
//!   `nsh_transfer::stream_io::read_exact_at`). Unchanged files with matching size and
//!   quick signature are skipped immediately without opening a transfer stream.
//! - **Zstd mini-bundles for tiny files (`< 64 KiB`)**: Hundreds of small files,
//!   directories, and symlinks are packed into deterministic `NSHBND1\0` bundles,
//!   compressed with Zstd level 3, authenticated with BLAKE3, and applied atomically
//!   (temp file + rename) on the destination.
//! - **Parallel bulk transfers for medium/large files (`>= 64 KiB`)**: Dispatched
//!   concurrently (default concurrency `4`) through [`DirSyncRpcClient`] so production
//!   sessions automatically leverage `file_sync`'s PQ-TCP / QUIC multi-stripe engine
//!   and FastCDC delta sync.
//! - **Strict confinement**: Every relative path is validated via [`validate_rel_path`]
//!   and checked against intermediate symlink escapes before any read, write, or delete.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use nsh_transfer::stream_io::read_exact_at;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::file_sync::FileCopyOptions;

// ============================================================================
// Constants
// ============================================================================

/// Files strictly smaller than this threshold (64 KiB) are batched into Zstd mini-bundles.
pub const TINY_FILE_THRESHOLD: u64 = 64 * 1024;

/// Maximum uncompressed payload budget per mini-bundle (4 MiB).
pub const MAX_BUNDLE_RAW_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of entries packed into a single mini-bundle.
pub const MAX_BUNDLE_FILES: usize = 256;

/// Hard upper bound on decompressed mini-bundle size (8 MiB) to defeat Zstd decompression bombs.
pub const MAX_BUNDLE_DECOMPRESSED_BYTES: usize = MAX_BUNDLE_RAW_BYTES * 2;

/// Default parallel worker count for medium/large file transfers.
pub const DEFAULT_DIR_SYNC_CONCURRENCY: usize = 4;

/// Wire magic header for deterministic NSH mini-bundles.
pub const MINI_BUNDLE_MAGIC: &[u8; 8] = b"NSHBND1\0";

/// Zstd compression level used for mini-bundles.
const MINI_BUNDLE_ZSTD_LEVEL: i32 = 3;

/// Per-entry header framing overhead in `NSHBND1\0` (kind:1 + mode:4 + mtime:8 + rel_len:4 + payload_len:4).
const MINI_BUNDLE_ENTRY_FIXED_HEADER: usize = 1 + 4 + 8 + 4 + 4;

/// Sample window size (64 KiB) for [`compute_dir_quick_sig`].
const QUICK_SIG_SAMPLE_LEN: usize = 64 * 1024;

/// Monotonic counter used for collision-free atomic staging filenames.
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Core Options & Telemetry Types
// ============================================================================

/// Configuration options controlling recursive directory synchronization (`nsh cp -r`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirSyncOptions {
    /// Preserve POSIX permission bits and file modification timestamps.
    pub preserve: bool,
    /// Delete extraneous files and directories in destination not present in source.
    pub delete: bool,
    /// Glob patterns to exclude (e.g. `"target"`, `".git"`, `"*.tmp"`, `"build/*"`).
    pub excludes: Vec<String>,
    /// Dereference symlinks in source instead of recreating them as symlinks.
    pub follow_symlinks: bool,
    /// Transport and chunking options forwarded for medium/large file transfers.
    pub file_copy_opts: FileCopyOptions,
    /// Maximum number of concurrent medium/large file transfers (default `4`).
    pub concurrency: usize,
}

impl Default for DirSyncOptions {
    fn default() -> Self {
        Self {
            preserve: false,
            delete: false,
            excludes: Vec::new(),
            follow_symlinks: false,
            file_copy_opts: FileCopyOptions::default(),
            concurrency: DEFAULT_DIR_SYNC_CONCURRENCY,
        }
    }
}

/// Summary telemetry returned by [`sync_dir_upload`] and [`sync_dir_download`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirSyncStats {
    pub files_transferred: u64,
    pub files_skipped: u64,
    pub files_deleted: u64,
    pub dirs_created: u64,
    pub symlinks_created: u64,
    pub tiny_bundled_files: u64,
    pub bundles_sent: u64,
    pub total_bytes: u64,
    pub wire_bytes: u64,
    pub elapsed_ms: u64,
}

// ============================================================================
// Wire RPC Types
// ============================================================================

/// Filesystem entry classification for directory tree listings and mini-bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirEntryKind {
    File,
    Dir,
    Symlink,
}

impl DirEntryKind {
    fn to_wire_byte(self) -> u8 {
        match self {
            Self::File => 0,
            Self::Dir => 1,
            Self::Symlink => 2,
        }
    }

    fn from_wire_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Self::File),
            1 => Ok(Self::Dir),
            2 => Ok(Self::Symlink),
            other => bail!("invalid DirEntryKind wire tag: {other}"),
        }
    }
}

/// Metadata snapshot of a single entry inside a synced directory tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirTreeEntry {
    /// Canonical POSIX `/`-separated relative path inside the synced root.
    pub rel_path: String,
    pub kind: DirEntryKind,
    pub size: u64,
    pub mtime_secs: i64,
    pub mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_sig: Option<[u8; 32]>,
}

/// RPC request to list a directory tree (with optional excludes and content quick signatures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirListReq {
    pub root: String,
    pub excludes: Vec<String>,
    pub follow_symlinks: bool,
    pub compute_sigs: bool,
}

/// RPC response for [`DirListReq`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirListResp {
    pub exists: bool,
    pub is_dir: bool,
    pub entries: Vec<DirTreeEntry>,
}

/// RPC request to atomically apply a BLAKE3-verified Zstd mini-bundle under `root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirApplyBundleReq {
    pub root: String,
    pub preserve: bool,
    pub bundle_blake3_hex: String,
    pub compressed_zstd_b64: String,
}

/// RPC response for [`DirApplyBundleReq`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirApplyBundleResp {
    pub files_written: u64,
    pub dirs_created: u64,
    pub symlinks_created: u64,
    pub bytes_written: u64,
}

/// RPC request to pack and fetch a batch of tiny files/entries from `root` as a Zstd mini-bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirFetchBundleReq {
    pub root: String,
    pub rel_paths: Vec<String>,
}

/// RPC response for [`DirFetchBundleReq`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirFetchBundleResp {
    pub bundle_blake3_hex: String,
    pub compressed_zstd_b64: String,
    pub file_count: u64,
    pub raw_bytes: u64,
}

/// RPC request to delete a list of relative paths strictly confined within `root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirDeleteReq {
    pub root: String,
    pub rel_paths: Vec<String>,
}

/// RPC response for [`DirDeleteReq`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirDeleteResp {
    pub deleted: u64,
}

// ============================================================================
// Safe Relative Path Validation & Glob Exclude Matcher
// ============================================================================

/// Validate a POSIX `/`-separated relative path and convert it into a safe [`PathBuf`].
///
/// Rejects:
/// - empty paths,
/// - null bytes,
/// - leading `/` or any backslash `\`,
/// - Windows drive prefixes (e.g. `C:foo`, `C:/foo`),
/// - `.` or `..` traversal components,
/// - empty segments (e.g. `a//b` or trailing `/`).
///
/// Guarantees that joining the returned [`PathBuf`] onto a target root cannot traverse
/// outside that root via lexical path components.
pub fn validate_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() {
        bail!("relative path must not be empty");
    }
    if rel.contains('\0') {
        bail!("relative path contains null byte");
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        bail!("absolute path is not allowed: {rel:?}");
    }
    if rel.contains('\\') {
        bail!("backslash is not allowed in POSIX relative path: {rel:?}");
    }
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        bail!("Windows drive prefix is not allowed in relative path: {rel:?}");
    }

    let mut out = PathBuf::new();
    for seg in rel.split('/') {
        if seg.is_empty() {
            bail!("empty segment or trailing slash in relative path: {rel:?}");
        }
        if seg == "." || seg == ".." {
            bail!("traversal component {seg:?} is not allowed in relative path: {rel:?}");
        }
        out.push(seg);
    }

    if out.as_os_str().is_empty() {
        bail!("relative path resolved to empty path");
    }
    for comp in out.components() {
        match comp {
            Component::Normal(_) => {}
            other => {
                bail!("disallowed path component {other:?} in relative path: {rel:?}");
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobTok {
    StarStarSlash,
    StarStar,
    Star,
    AnyChar,
    Literal(char),
}

fn compile_glob(pattern: &str) -> Vec<GlobTok> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                let mut stars = 1;
                while i + stars < chars.len() && chars[i + stars] == '*' {
                    stars += 1;
                }
                i += stars;
                if stars >= 2 {
                    if i < chars.len() && chars[i] == '/' {
                        i += 1;
                        tokens.push(GlobTok::StarStarSlash);
                    } else {
                        tokens.push(GlobTok::StarStar);
                    }
                } else {
                    tokens.push(GlobTok::Star);
                }
            }
            '?' => {
                i += 1;
                tokens.push(GlobTok::AnyChar);
            }
            c => {
                i += 1;
                tokens.push(GlobTok::Literal(c));
            }
        }
    }
    tokens
}

/// Linear-space O(tokens * len) glob matcher supporting `**`, `*`, and `?`.
/// `*` and `?` do not cross `'/'`; `**` and `**/` cross `'/'`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let tokens = compile_glob(pattern);
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();

    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;

    for tok in tokens {
        curr.fill(false);
        match tok {
            GlobTok::Literal(c) => {
                for j in 1..=n {
                    curr[j] = prev[j - 1] && chars[j - 1] == c;
                }
            }
            GlobTok::AnyChar => {
                for j in 1..=n {
                    curr[j] = prev[j - 1] && chars[j - 1] != '/';
                }
            }
            GlobTok::Star => {
                curr[0] = prev[0];
                for j in 1..=n {
                    curr[j] = prev[j] || (curr[j - 1] && chars[j - 1] != '/');
                }
            }
            GlobTok::StarStar => {
                curr[0] = prev[0];
                for j in 1..=n {
                    curr[j] = prev[j] || curr[j - 1];
                }
            }
            GlobTok::StarStarSlash => {
                curr[0] = prev[0];
                let mut seen_prev = prev[0];
                for j in 1..=n {
                    let slash_match = seen_prev && chars[j - 1] == '/';
                    curr[j] = prev[j] || slash_match;
                    seen_prev |= prev[j];
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[n]
}

/// Return `true` if `rel_posix` should be excluded by any pattern in `patterns`.
///
/// Matching semantics:
/// - Patterns without `'/'` (e.g. `"target"`, `".git"`, `"*.tmp"`) match against the full
///   relative path OR any path component basename (so `"target"` excludes `"target"` and
///   `"sub/target/foo.o"`, and `"*.log"` excludes `"a/b/app.log"`).
/// - Patterns containing `'/'` (e.g. `"build/*"`, `"sub/*.log"`, `"a/**/b"`) match against
///   the full relative path OR any directory prefix of `rel_posix` (so `"build/*"` excludes
///   both `"build/out.o"` and `"build/nested/out.o"`).
pub fn matches_exclude(rel_posix: &str, patterns: &[String]) -> bool {
    let rel = rel_posix
        .trim_start_matches("./")
        .trim_start_matches('/')
        .trim_end_matches('/');
    if rel.is_empty() {
        return false;
    }

    for raw_pat in patterns {
        let pat = raw_pat
            .trim_start_matches("./")
            .trim_start_matches('/')
            .trim_end_matches('/');
        if pat.is_empty() {
            continue;
        }
        if pat.contains('/') {
            if glob_match(pat, rel) {
                return true;
            }
            // Also check directory prefixes so excluding a subtree like `build/*`
            // excludes nested descendants (`build/sub/file.o`).
            for (idx, ch) in rel.char_indices() {
                if ch == '/' && glob_match(pat, &rel[..idx]) {
                    return true;
                }
            }
        } else {
            if glob_match(pat, rel) {
                return true;
            }
            if rel.split('/').any(|comp| glob_match(pat, comp)) {
                return true;
            }
        }
    }
    false
}

// ============================================================================
// Fast Content-Based Quick Signature
// ============================================================================

/// Compute a fast (`< 0.1 ms`) content-based quick signature for incremental directory sync.
///
/// Unlike `nsh_transfer::stream_io::compute_quick_sig` (which hashes local `mtime_secs` and
/// `mtime_nanos` for same-host resume checks), this signature depends purely on file length
/// and sampled content bytes so identical files on different hosts or with `preserve = false`
/// produce matching signatures and skip in 0 RTTs:
/// - Files `<= 192 KiB` (including all tiny files and common source/config files): hashes
///   100% of the file content.
/// - Files `> 192 KiB`: hashes `file_size` plus three 64 KiB windows (head, middle, tail)
///   using `nsh_transfer::stream_io::read_exact_at`.
pub fn compute_dir_quick_sig(file: &File) -> Result<(u64, [u8; 32])> {
    let file_size = file.metadata()?.len();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"nsh-dir-quick-sig-v1");
    hasher.update(&file_size.to_be_bytes());

    if file_size > 0 {
        let full_threshold = (QUICK_SIG_SAMPLE_LEN as u64) * 3;
        if file_size <= full_threshold {
            let mut buf = vec![0u8; file_size as usize];
            read_exact_at(file, &mut buf, 0)?;
            hasher.update(&buf);
        } else {
            let mut buf = vec![0u8; QUICK_SIG_SAMPLE_LEN];
            read_exact_at(file, &mut buf, 0)?;
            hasher.update(&buf);

            let mid_offset = (file_size - QUICK_SIG_SAMPLE_LEN as u64) / 2;
            read_exact_at(file, &mut buf, mid_offset)?;
            hasher.update(&buf);

            let tail_offset = file_size - QUICK_SIG_SAMPLE_LEN as u64;
            read_exact_at(file, &mut buf, tail_offset)?;
            hasher.update(&buf);
        }
    }

    Ok((file_size, *hasher.finalize().as_bytes()))
}

// ============================================================================
// Deterministic Mini-Bundle Codec (`NSHBND1\0` + Zstd + BLAKE3)
// ============================================================================

/// Single unpacked entry inside an `NSHBND1\0` mini-bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiniBundleEntry {
    pub rel_path: String,
    pub kind: DirEntryKind,
    pub mode: u32,
    pub mtime_secs: i64,
    /// File bytes for `File`, UTF-8 symlink target for `Symlink`, empty for `Dir`.
    pub payload: Vec<u8>,
}

/// Zstd-compressed mini-bundle paired with the BLAKE3 digest of its uncompressed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedMiniBundle {
    pub blake3_hex: String,
    pub compressed_zstd: Vec<u8>,
    pub raw_bytes: u64,
}

/// Deterministically encode `entries` into an `NSHBND1\0` binary stream, hash the
/// uncompressed stream with BLAKE3, and compress with Zstd level 3.
pub fn encode_mini_bundle(entries: &[MiniBundleEntry]) -> Result<EncodedMiniBundle> {
    if entries.len() > u32::MAX as usize {
        bail!("too many entries in mini-bundle: {}", entries.len());
    }

    // Sort deterministically by `(rel_path, kind)` so identical sets always yield identical bytes & hashes.
    let mut ordered: Vec<&MiniBundleEntry> = entries.iter().collect();
    ordered.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.kind.to_wire_byte().cmp(&b.kind.to_wire_byte()))
    });

    let mut raw_len_est: usize = MINI_BUNDLE_MAGIC.len() + 4;
    for entry in &ordered {
        validate_rel_path(&entry.rel_path)?;
        match entry.kind {
            DirEntryKind::Dir => {
                if !entry.payload.is_empty() {
                    bail!(
                        "directory mini-bundle entry {:?} must have empty payload",
                        entry.rel_path
                    );
                }
            }
            DirEntryKind::Symlink => {
                let target = std::str::from_utf8(&entry.payload).with_context(|| {
                    format!(
                        "symlink target for {:?} is not valid UTF-8",
                        entry.rel_path
                    )
                })?;
                if target.is_empty() {
                    bail!(
                        "symlink mini-bundle entry {:?} must have non-empty target",
                        entry.rel_path
                    );
                }
            }
            DirEntryKind::File => {}
        }
        raw_len_est = raw_len_est
            .checked_add(MINI_BUNDLE_ENTRY_FIXED_HEADER)
            .and_then(|n| n.checked_add(entry.rel_path.len()))
            .and_then(|n| n.checked_add(entry.payload.len()))
            .ok_or_else(|| anyhow!("mini-bundle raw size overflow"))?;
    }

    if raw_len_est > MAX_BUNDLE_DECOMPRESSED_BYTES {
        bail!(
            "mini-bundle raw size {} exceeds maximum {}",
            raw_len_est,
            MAX_BUNDLE_DECOMPRESSED_BYTES
        );
    }

    let mut raw = Vec::with_capacity(raw_len_est);
    raw.extend_from_slice(MINI_BUNDLE_MAGIC);
    raw.extend_from_slice(&(ordered.len() as u32).to_le_bytes());

    for entry in ordered {
        let rel_bytes = entry.rel_path.as_bytes();
        let rel_len = u32::try_from(rel_bytes.len())
            .map_err(|_| anyhow!("relative path length exceeds u32"))?;
        let payload_len = u32::try_from(entry.payload.len())
            .map_err(|_| anyhow!("entry payload length exceeds u32"))?;

        raw.push(entry.kind.to_wire_byte());
        raw.extend_from_slice(&entry.mode.to_le_bytes());
        raw.extend_from_slice(&entry.mtime_secs.to_le_bytes());
        raw.extend_from_slice(&rel_len.to_le_bytes());
        raw.extend_from_slice(rel_bytes);
        raw.extend_from_slice(&payload_len.to_le_bytes());
        raw.extend_from_slice(&entry.payload);
    }

    let blake3_hex = blake3::hash(&raw).to_hex().to_string();
    let compressed_zstd = zstd::bulk::compress(&raw, MINI_BUNDLE_ZSTD_LEVEL)
        .context("zstd compress mini-bundle failed")?;

    Ok(EncodedMiniBundle {
        blake3_hex,
        compressed_zstd,
        raw_bytes: raw.len() as u64,
    })
}

/// Decompress a Zstd mini-bundle with a hard [`MAX_BUNDLE_DECOMPRESSED_BYTES`] cap,
/// verify its uncompressed BLAKE3 digest against `expected_blake3_hex`, and decode all entries.
pub fn decode_mini_bundle(
    compressed_zstd: &[u8],
    expected_blake3_hex: &str,
) -> Result<Vec<MiniBundleEntry>> {
    if expected_blake3_hex.len() != 64 {
        bail!(
            "invalid mini-bundle BLAKE3 hex length: expected 64, got {}",
            expected_blake3_hex.len()
        );
    }
    let expected_bytes = hex::decode(expected_blake3_hex)
        .context("invalid hex in expected_blake3_hex")?;

    // Stream-decompress with a hard +1 byte cap to prevent Zstd decompression bombs.
    let decoder = zstd::stream::read::Decoder::new(compressed_zstd)
        .context("initialize zstd mini-bundle decoder")?;
    let mut limited = decoder.take((MAX_BUNDLE_DECOMPRESSED_BYTES as u64) + 1);
    let mut raw = Vec::new();
    limited
        .read_to_end(&mut raw)
        .context("zstd decompress mini-bundle failed")?;

    if raw.len() > MAX_BUNDLE_DECOMPRESSED_BYTES {
        bail!(
            "mini-bundle decompressed size exceeds cap of {} bytes (possible decompression bomb)",
            MAX_BUNDLE_DECOMPRESSED_BYTES
        );
    }

    let actual_hash = blake3::hash(&raw);
    if actual_hash.as_bytes() != expected_bytes.as_slice() {
        bail!(
            "mini-bundle BLAKE3 mismatch: expected {}, actual {}",
            expected_blake3_hex,
            actual_hash.to_hex()
        );
    }

    if raw.len() < MINI_BUNDLE_MAGIC.len() + 4 {
        bail!("truncated mini-bundle header ({} bytes)", raw.len());
    }
    if &raw[..MINI_BUNDLE_MAGIC.len()] != MINI_BUNDLE_MAGIC {
        bail!("invalid mini-bundle magic header");
    }

    let mut pos = MINI_BUNDLE_MAGIC.len();
    let count = u32::from_le_bytes(raw[pos..pos + 4].try_into().expect("4 bytes")) as usize;
    pos += 4;

    // Guard against bogus `count` causing huge upfront allocations.
    let max_possible_entries = (raw.len() - pos) / MINI_BUNDLE_ENTRY_FIXED_HEADER;
    if count > max_possible_entries {
        bail!(
            "mini-bundle entry count {count} exceeds maximum possible for payload ({max_possible_entries})"
        );
    }

    let mut entries = Vec::with_capacity(count);
    for idx in 0..count {
        if pos + MINI_BUNDLE_ENTRY_FIXED_HEADER > raw.len() {
            bail!("truncated mini-bundle entry #{idx} header");
        }
        let kind = DirEntryKind::from_wire_byte(raw[pos])?;
        pos += 1;

        let mode = u32::from_le_bytes(raw[pos..pos + 4].try_into().expect("4 bytes"));
        pos += 4;

        let mtime_secs = i64::from_le_bytes(raw[pos..pos + 8].try_into().expect("8 bytes"));
        pos += 8;

        let rel_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().expect("4 bytes")) as usize;
        pos += 4;

        let rel_end = pos
            .checked_add(rel_len)
            .ok_or_else(|| anyhow!("mini-bundle rel_path length overflow"))?;
        if rel_end > raw.len() {
            bail!("truncated mini-bundle entry #{idx} rel_path");
        }
        let rel_path = std::str::from_utf8(&raw[pos..rel_end])
            .with_context(|| format!("invalid UTF-8 rel_path in mini-bundle entry #{idx}"))?
            .to_owned();
        validate_rel_path(&rel_path)?;
        pos = rel_end;

        if pos + 4 > raw.len() {
            bail!("truncated mini-bundle entry #{idx} payload_len");
        }
        let payload_len =
            u32::from_le_bytes(raw[pos..pos + 4].try_into().expect("4 bytes")) as usize;
        pos += 4;

        let payload_end = pos
            .checked_add(payload_len)
            .ok_or_else(|| anyhow!("mini-bundle payload length overflow"))?;
        if payload_end > raw.len() {
            bail!("truncated mini-bundle entry #{idx} payload");
        }
        let payload = raw[pos..payload_end].to_vec();
        pos = payload_end;

        match kind {
            DirEntryKind::Dir => {
                if !payload.is_empty() {
                    bail!(
                        "directory mini-bundle entry {:?} has non-empty payload",
                        rel_path
                    );
                }
            }
            DirEntryKind::Symlink => {
                let target = std::str::from_utf8(&payload).with_context(|| {
                    format!("invalid UTF-8 symlink target for {:?}", rel_path)
                })?;
                if target.is_empty() {
                    bail!("empty symlink target for {:?}", rel_path);
                }
            }
            DirEntryKind::File => {}
        }

        entries.push(MiniBundleEntry {
            rel_path,
            kind,
            mode,
            mtime_secs,
            payload,
        });
    }

    if pos != raw.len() {
        bail!(
            "mini-bundle has {} trailing unread bytes",
            raw.len() - pos
        );
    }

    Ok(entries)
}

// ============================================================================
// Filesystem Metadata & Safety Helpers
// ============================================================================

#[cfg(unix)]
fn metadata_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn metadata_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}

fn metadata_mtime_secs(meta: &fs::Metadata) -> i64 {
    match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            Err(e) => -(i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX)),
        },
        Err(_) => 0,
    }
}

fn mtime_secs_to_system_time(mtime_secs: i64) -> Option<SystemTime> {
    if mtime_secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(mtime_secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(mtime_secs.unsigned_abs()))
    }
}

#[cfg(unix)]
fn apply_file_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let masked = mode & 0o7777;
    if masked != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(masked))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn apply_file_mode(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

fn apply_open_file_preserve(file: &File, mode: u32, mtime_secs: i64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let masked = mode & 0o7777;
        if masked != 0 {
            file.set_permissions(fs::Permissions::from_mode(masked))?;
        }
    }
    #[cfg(not(unix))]
    let _ = mode;

    if let Some(st) = mtime_secs_to_system_time(mtime_secs) {
        let _ = file.set_modified(st);
    }
    Ok(())
}

fn apply_path_preserve(path: &Path, mode: u32, mtime_secs: i64) -> io::Result<()> {
    apply_file_mode(path, mode)?;
    if let Some(st) = mtime_secs_to_system_time(mtime_secs)
        && let Ok(f) = OpenOptions::new().write(true).open(path)
    {
        let _ = f.set_modified(st);
    }
    Ok(())
}

/// Ensure that no existing strict ancestor component between `root` and `root.join(rel)`
/// is a symlink, preventing symlink-traversal escapes outside `root`.
fn ensure_no_symlink_ancestors(root: &Path, rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    if comps.len() <= 1 {
        return Ok(());
    }
    for comp in &comps[..comps.len() - 1] {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to traverse symlink ancestor inside sync root: {}",
                        cur.display()
                    );
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Remaining ancestor components don't exist yet.
                break;
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("inspect ancestor {}", cur.display()));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_symlink_os(target: &str, link_path: &Path) -> Result<()> {
    std::os::unix::fs::symlink(target, link_path)
        .with_context(|| format!("create symlink {} -> {target}", link_path.display()))
}

#[cfg(not(unix))]
fn create_symlink_os(_target: &str, link_path: &Path) -> Result<()> {
    bail!(
        "symlink creation is not supported on this platform for {}",
        link_path.display()
    )
}

fn path_depth(rel_posix: &str) -> usize {
    rel_posix.split('/').count()
}

fn join_remote_posix(remote_root: &str, rel_posix: &str) -> Result<String> {
    if remote_root.is_empty() {
        bail!("remote root must not be empty");
    }
    if remote_root.ends_with('/') {
        Ok(format!("{remote_root}{rel_posix}"))
    } else {
        Ok(format!("{remote_root}/{rel_posix}"))
    }
}

/// Core blocking implementation for applying decoded mini-bundle entries under `root`.
fn apply_bundle_entries_blocking(
    root: &Path,
    entries: &[MiniBundleEntry],
    preserve: bool,
    defer_dir_modes: bool,
) -> Result<(DirApplyBundleResp, Vec<(PathBuf, u32)>)> {
    fs::create_dir_all(root)
        .with_context(|| format!("create sync root directory {}", root.display()))?;

    let mut files_written: u64 = 0;
    let mut dirs_created: u64 = 0;
    let mut symlinks_created: u64 = 0;
    let mut bytes_written: u64 = 0;
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    for entry in entries {
        let rel_pb = validate_rel_path(&entry.rel_path)?;
        ensure_no_symlink_ancestors(root, &rel_pb)?;
        let target = root.join(&rel_pb);

        match entry.kind {
            DirEntryKind::Dir => {
                match fs::symlink_metadata(&target) {
                    Ok(meta) if meta.file_type().is_dir() => {}
                    Ok(_) => {
                        // Existing file or symlink at directory path: replace it.
                        fs::remove_file(&target).with_context(|| {
                            format!("remove conflicting non-dir {}", target.display())
                        })?;
                        fs::create_dir_all(&target).with_context(|| {
                            format!("create directory {}", target.display())
                        })?;
                        dirs_created += 1;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir_all(&target).with_context(|| {
                            format!("create directory {}", target.display())
                        })?;
                        dirs_created += 1;
                    }
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("stat directory {}", target.display()));
                    }
                }
                if preserve && entry.mode != 0 {
                    dir_modes.push((target, entry.mode));
                }
            }
            DirEntryKind::File => {
                if let Some(parent) = target.parent()
                    && !parent.exists()
                {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("create parent directory {}", parent.display())
                    })?;
                }
                if let Ok(meta) = fs::symlink_metadata(&target)
                    && meta.file_type().is_dir()
                {
                    fs::remove_dir_all(&target).with_context(|| {
                        format!("remove conflicting directory {}", target.display())
                    })?;
                }

                let parent = target
                    .parent()
                    .ok_or_else(|| anyhow!("target path has no parent: {}", target.display()))?;
                let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp_name = format!(".nsh-dir-tmp-{}-{seq}", std::process::id());
                let tmp_path = parent.join(tmp_name);

                let write_res: Result<()> = (|| {
                    let mut tmp_file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&tmp_path)
                        .with_context(|| format!("create temp file {}", tmp_path.display()))?;
                    tmp_file
                        .write_all(&entry.payload)
                        .with_context(|| format!("write temp file {}", tmp_path.display()))?;
                    if preserve {
                        apply_open_file_preserve(&tmp_file, entry.mode, entry.mtime_secs)
                            .with_context(|| {
                                format!("preserve metadata on {}", tmp_path.display())
                            })?;
                    }
                    tmp_file
                        .flush()
                        .with_context(|| format!("flush temp file {}", tmp_path.display()))?;
                    drop(tmp_file);
                    fs::rename(&tmp_path, &target).with_context(|| {
                        format!(
                            "atomic rename {} -> {}",
                            tmp_path.display(),
                            target.display()
                        )
                    })?;
                    Ok(())
                })();

                if let Err(err) = write_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err);
                }

                files_written += 1;
                bytes_written += entry.payload.len() as u64;
            }
            DirEntryKind::Symlink => {
                if let Some(parent) = target.parent()
                    && !parent.exists()
                {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("create parent directory {}", parent.display())
                    })?;
                }
                if let Ok(meta) = fs::symlink_metadata(&target) {
                    if meta.file_type().is_dir() {
                        fs::remove_dir_all(&target).with_context(|| {
                            format!("remove conflicting directory {}", target.display())
                        })?;
                    } else {
                        fs::remove_file(&target).with_context(|| {
                            format!("remove existing entry {}", target.display())
                        })?;
                    }
                }
                let link_target = std::str::from_utf8(&entry.payload)
                    .context("symlink payload is not valid UTF-8")?;
                create_symlink_os(link_target, &target)?;
                symlinks_created += 1;
            }
        }
    }

    if preserve && !defer_dir_modes && !dir_modes.is_empty() {
        // Apply deepest directories first so restrictive modes on parent dirs don't block children.
        dir_modes.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));
        for (dir_path, mode) in dir_modes.drain(..) {
            let _ = apply_file_mode(&dir_path, mode);
        }
    }

    Ok((
        DirApplyBundleResp {
            files_written,
            dirs_created,
            symlinks_created,
            bytes_written,
        },
        dir_modes,
    ))
}

// ============================================================================
// Server-Side Directory RPC Handlers
// ============================================================================

/// Walk a directory tree on disk, applying glob excludes and optionally computing
/// content-based [`compute_dir_quick_sig`] digests for every regular file.
pub async fn handle_dir_list(req: DirListReq) -> Result<DirListResp> {
    tokio::task::spawn_blocking(move || handle_dir_list_blocking(&req))
        .await
        .map_err(|e| anyhow!("handle_dir_list worker panicked: {e}"))?
}

fn handle_dir_list_blocking(req: &DirListReq) -> Result<DirListResp> {
    let root = PathBuf::from(&req.root);
    let root_meta = match fs::metadata(&root) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(DirListResp {
                exists: false,
                is_dir: false,
                entries: Vec::new(),
            });
        }
        Err(e) => {
            return Err(e).with_context(|| format!("stat root {}", root.display()));
        }
    };

    if !root_meta.is_dir() {
        return Ok(DirListResp {
            exists: true,
            is_dir: false,
            entries: Vec::new(),
        });
    }

    #[cfg(unix)]
    let mut visited_dirs: HashSet<(u64, u64)> = {
        use std::os::unix::fs::MetadataExt;
        let mut s = HashSet::new();
        s.insert((root_meta.dev(), root_meta.ino()));
        s
    };

    let mut entries = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(root, String::new())];

    while let Some((dir_path, rel_prefix)) = stack.pop() {
        let read_dir = fs::read_dir(&dir_path)
            .with_context(|| format!("read_dir {}", dir_path.display()))?;
        for item in read_dir {
            let item = item.with_context(|| format!("read entry in {}", dir_path.display()))?;
            let file_name_os = item.file_name();
            let Some(name) = file_name_os.to_str() else {
                bail!(
                    "non-UTF-8 filename encountered in {}",
                    dir_path.display()
                );
            };
            let rel_posix = if rel_prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{rel_prefix}/{name}")
            };

            if matches_exclude(&rel_posix, &req.excludes) {
                continue;
            }

            let full_path = item.path();
            let sym_meta = fs::symlink_metadata(&full_path)
                .with_context(|| format!("symlink_metadata {}", full_path.display()))?;

            if sym_meta.file_type().is_symlink() {
                if req.follow_symlinks {
                    let target_meta = match fs::metadata(&full_path) {
                        Ok(m) => m,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            // Broken symlink when following: skip cleanly.
                            continue;
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("follow symlink metadata {}", full_path.display())
                            });
                        }
                    };
                    if target_meta.is_dir() {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            if !visited_dirs.insert((target_meta.dev(), target_meta.ino())) {
                                // Symlink cycle detected; skip descending.
                                continue;
                            }
                        }
                        entries.push(DirTreeEntry {
                            rel_path: rel_posix.clone(),
                            kind: DirEntryKind::Dir,
                            size: 0,
                            mtime_secs: metadata_mtime_secs(&target_meta),
                            mode: metadata_mode(&target_meta),
                            symlink_target: None,
                            quick_sig: None,
                        });
                        stack.push((full_path, rel_posix));
                    } else if target_meta.is_file() {
                        let quick_sig = if req.compute_sigs {
                            let f = File::open(&full_path).with_context(|| {
                                format!("open file {} for quick_sig", full_path.display())
                            })?;
                            let (_, sig) = compute_dir_quick_sig(&f)?;
                            Some(sig)
                        } else {
                            None
                        };
                        entries.push(DirTreeEntry {
                            rel_path: rel_posix,
                            kind: DirEntryKind::File,
                            size: target_meta.len(),
                            mtime_secs: metadata_mtime_secs(&target_meta),
                            mode: metadata_mode(&target_meta),
                            symlink_target: None,
                            quick_sig,
                        });
                    }
                } else {
                    let link_target = fs::read_link(&full_path)
                        .with_context(|| format!("read_link {}", full_path.display()))?;
                    let target_str = link_target
                        .to_str()
                        .ok_or_else(|| {
                            anyhow!(
                                "non-UTF-8 symlink target at {}",
                                full_path.display()
                            )
                        })?
                        .to_owned();
                    entries.push(DirTreeEntry {
                        rel_path: rel_posix,
                        kind: DirEntryKind::Symlink,
                        size: 0,
                        mtime_secs: metadata_mtime_secs(&sym_meta),
                        mode: metadata_mode(&sym_meta),
                        symlink_target: Some(target_str),
                        quick_sig: None,
                    });
                }
            } else if sym_meta.is_dir() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    visited_dirs.insert((sym_meta.dev(), sym_meta.ino()));
                }
                entries.push(DirTreeEntry {
                    rel_path: rel_posix.clone(),
                    kind: DirEntryKind::Dir,
                    size: 0,
                    mtime_secs: metadata_mtime_secs(&sym_meta),
                    mode: metadata_mode(&sym_meta),
                    symlink_target: None,
                    quick_sig: None,
                });
                stack.push((full_path, rel_posix));
            } else if sym_meta.is_file() {
                let quick_sig = if req.compute_sigs {
                    let f = File::open(&full_path).with_context(|| {
                        format!("open file {} for quick_sig", full_path.display())
                    })?;
                    let (_, sig) = compute_dir_quick_sig(&f)?;
                    Some(sig)
                } else {
                    None
                };
                entries.push(DirTreeEntry {
                    rel_path: rel_posix,
                    kind: DirEntryKind::File,
                    size: sym_meta.len(),
                    mtime_secs: metadata_mtime_secs(&sym_meta),
                    mode: metadata_mode(&sym_meta),
                    symlink_target: None,
                    quick_sig,
                });
            }
            // Special filesystem entries (FIFOs, sockets, device nodes) are skipped cleanly.
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(DirListResp {
        exists: true,
        is_dir: true,
        entries,
    })
}

/// Decode, BLAKE3-verify, and atomically apply a Zstd mini-bundle under `req.root`.
pub async fn handle_dir_apply_bundle(req: DirApplyBundleReq) -> Result<DirApplyBundleResp> {
    tokio::task::spawn_blocking(move || -> Result<DirApplyBundleResp> {
        let compressed = B64_STANDARD
            .decode(&req.compressed_zstd_b64)
            .context("base64 decode compressed_zstd_b64 failed")?;
        let entries = decode_mini_bundle(&compressed, &req.bundle_blake3_hex)?;
        let root = PathBuf::from(&req.root);
        let (resp, _) = apply_bundle_entries_blocking(&root, &entries, req.preserve, false)?;
        Ok(resp)
    })
    .await
    .map_err(|e| anyhow!("handle_dir_apply_bundle worker panicked: {e}"))?
}

/// Pack a requested set of relative paths under `req.root` into a BLAKE3-verified Zstd mini-bundle.
pub async fn handle_dir_fetch_bundle(req: DirFetchBundleReq) -> Result<DirFetchBundleResp> {
    tokio::task::spawn_blocking(move || -> Result<DirFetchBundleResp> {
        if req.rel_paths.len() > MAX_BUNDLE_FILES * 4 {
            bail!(
                "fetch bundle requested {} paths (max {})",
                req.rel_paths.len(),
                MAX_BUNDLE_FILES * 4
            );
        }
        let root = PathBuf::from(&req.root);
        let mut entries = Vec::with_capacity(req.rel_paths.len());
        let mut file_count: u64 = 0;
        let mut accumulated_raw: usize = MINI_BUNDLE_MAGIC.len() + 4;

        for rel in &req.rel_paths {
            let rel_pb = validate_rel_path(rel)?;
            ensure_no_symlink_ancestors(&root, &rel_pb)?;
            let full_path = root.join(&rel_pb);
            let sym_meta = fs::symlink_metadata(&full_path)
                .with_context(|| format!("stat {} for fetch bundle", full_path.display()))?;

            let (kind, mode, mtime_secs, payload) = if sym_meta.file_type().is_symlink() {
                let target = fs::read_link(&full_path)
                    .with_context(|| format!("read_link {}", full_path.display()))?;
                let target_str = target
                    .to_str()
                    .ok_or_else(|| anyhow!("non-UTF-8 symlink target at {}", full_path.display()))?;
                (
                    DirEntryKind::Symlink,
                    metadata_mode(&sym_meta),
                    metadata_mtime_secs(&sym_meta),
                    target_str.as_bytes().to_vec(),
                )
            } else if sym_meta.is_dir() {
                (
                    DirEntryKind::Dir,
                    metadata_mode(&sym_meta),
                    metadata_mtime_secs(&sym_meta),
                    Vec::new(),
                )
            } else if sym_meta.is_file() {
                let expected_size = sym_meta.len() as usize;
                let projected = accumulated_raw
                    .saturating_add(MINI_BUNDLE_ENTRY_FIXED_HEADER)
                    .saturating_add(rel.len())
                    .saturating_add(expected_size);
                if projected > MAX_BUNDLE_DECOMPRESSED_BYTES {
                    bail!(
                        "fetch bundle exceeds maximum raw size of {} bytes",
                        MAX_BUNDLE_DECOMPRESSED_BYTES
                    );
                }
                let data = fs::read(&full_path)
                    .with_context(|| format!("read {} for fetch bundle", full_path.display()))?;
                file_count += 1;
                (
                    DirEntryKind::File,
                    metadata_mode(&sym_meta),
                    metadata_mtime_secs(&sym_meta),
                    data,
                )
            } else {
                bail!("unsupported entry type at {}", full_path.display());
            };

            accumulated_raw = accumulated_raw
                .saturating_add(MINI_BUNDLE_ENTRY_FIXED_HEADER)
                .saturating_add(rel.len())
                .saturating_add(payload.len());
            if accumulated_raw > MAX_BUNDLE_DECOMPRESSED_BYTES {
                bail!(
                    "fetch bundle exceeds maximum raw size of {} bytes",
                    MAX_BUNDLE_DECOMPRESSED_BYTES
                );
            }

            entries.push(MiniBundleEntry {
                rel_path: rel.clone(),
                kind,
                mode,
                mtime_secs,
                payload,
            });
        }

        let encoded = encode_mini_bundle(&entries)?;
        let compressed_zstd_b64 = B64_STANDARD.encode(&encoded.compressed_zstd);
        Ok(DirFetchBundleResp {
            bundle_blake3_hex: encoded.blake3_hex,
            compressed_zstd_b64,
            file_count,
            raw_bytes: encoded.raw_bytes,
        })
    })
    .await
    .map_err(|e| anyhow!("handle_dir_fetch_bundle worker panicked: {e}"))?
}

/// Safely delete files/symlinks first and then deepest-first directories strictly inside `req.root`.
pub async fn handle_dir_delete(req: DirDeleteReq) -> Result<DirDeleteResp> {
    tokio::task::spawn_blocking(move || -> Result<DirDeleteResp> {
        let root = PathBuf::from(&req.root);

        // Validate EVERY path up front before mutating anything on disk.
        let mut validated: Vec<(String, PathBuf)> = Vec::with_capacity(req.rel_paths.len());
        for rel in &req.rel_paths {
            let rel_pb = validate_rel_path(rel)?;
            validated.push((rel.clone(), rel_pb));
        }

        let mut non_dirs: Vec<PathBuf> = Vec::new();
        let mut dirs: Vec<(usize, String, PathBuf)> = Vec::new();

        for (rel_str, rel_pb) in validated {
            ensure_no_symlink_ancestors(&root, &rel_pb)?;
            let full_path = root.join(&rel_pb);
            match fs::symlink_metadata(&full_path) {
                Ok(meta) => {
                    if meta.file_type().is_dir() {
                        dirs.push((path_depth(&rel_str), rel_str, full_path));
                    } else {
                        non_dirs.push(full_path);
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        || e.kind() == io::ErrorKind::NotADirectory =>
                {
                    // Already deleted or parent was replaced by a non-dir.
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("stat {} for delete", full_path.display()));
                }
            }
        }

        let mut deleted: u64 = 0;

        for path in non_dirs {
            match fs::remove_file(&path) {
                Ok(()) => deleted += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("delete file {}", path.display()));
                }
            }
        }

        // Remove directories deepest-first so children are removed before parents.
        dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (_, _, dir_path) in dirs {
            match fs::remove_dir(&dir_path) {
                Ok(()) => deleted += 1,
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        || e.kind() == io::ErrorKind::DirectoryNotEmpty =>
                {
                    // Missing or still holds excluded/preserved files: leave intact safely.
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("delete directory {}", dir_path.display()));
                }
            }
        }

        Ok(DirDeleteResp { deleted })
    })
    .await
    .map_err(|e| anyhow!("handle_dir_delete worker panicked: {e}"))?
}

// ============================================================================
// Diff Planner & Mini-Bundle Batching
// ============================================================================

/// Execution plan produced by [`plan_dir_sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirSyncPlan {
    pub dirs_to_create: Vec<DirTreeEntry>,
    pub symlinks_to_sync: Vec<DirTreeEntry>,
    pub tiny_files: Vec<DirTreeEntry>,
    pub large_files: Vec<DirTreeEntry>,
    pub skipped_files: u64,
    pub paths_to_delete: Vec<String>,
}

/// Compute a deterministic diff plan between `src_entries` and `dst_entries`.
///
/// - Skips any file where destination has `kind == File`, identical `size`, and matching
///   `quick_sig` (when both sides computed `quick_sig`).
/// - Partitions remaining files into `tiny_files` (`< TINY_FILE_THRESHOLD`) and
///   `large_files` (`>= TINY_FILE_THRESHOLD`), sorted deterministically.
/// - Populates `paths_to_delete` (files/symlinks first, then deepest-first directories)
///   only when `delete == true`.
pub fn plan_dir_sync(
    src_entries: &[DirTreeEntry],
    dst_entries: &[DirTreeEntry],
    delete: bool,
) -> DirSyncPlan {
    let dst_map: HashMap<&str, &DirTreeEntry> = dst_entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();
    let src_paths: HashSet<&str> = src_entries.iter().map(|e| e.rel_path.as_str()).collect();

    let mut plan = DirSyncPlan::default();

    for src in src_entries {
        match src.kind {
            DirEntryKind::Dir => {
                let already_dir = dst_map
                    .get(src.rel_path.as_str())
                    .is_some_and(|d| d.kind == DirEntryKind::Dir);
                if !already_dir {
                    plan.dirs_to_create.push(src.clone());
                }
            }
            DirEntryKind::Symlink => {
                let same_symlink = dst_map.get(src.rel_path.as_str()).is_some_and(|d| {
                    d.kind == DirEntryKind::Symlink && d.symlink_target == src.symlink_target
                });
                if !same_symlink {
                    plan.symlinks_to_sync.push(src.clone());
                }
            }
            DirEntryKind::File => {
                let unchanged = dst_map.get(src.rel_path.as_str()).is_some_and(|d| {
                    d.kind == DirEntryKind::File
                        && d.size == src.size
                        && src.quick_sig.is_some()
                        && d.quick_sig == src.quick_sig
                });
                if unchanged {
                    plan.skipped_files += 1;
                } else if src.size < TINY_FILE_THRESHOLD {
                    plan.tiny_files.push(src.clone());
                } else {
                    plan.large_files.push(src.clone());
                }
            }
        }
    }

    plan.dirs_to_create.sort_by(|a, b| {
        path_depth(&a.rel_path)
            .cmp(&path_depth(&b.rel_path))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    plan.symlinks_to_sync
        .sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    plan.tiny_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    plan.large_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    if delete {
        let mut del_non_dirs: Vec<&str> = Vec::new();
        let mut del_dirs: Vec<&str> = Vec::new();
        for dst in dst_entries {
            if !src_paths.contains(dst.rel_path.as_str()) {
                if dst.kind == DirEntryKind::Dir {
                    del_dirs.push(dst.rel_path.as_str());
                } else {
                    del_non_dirs.push(dst.rel_path.as_str());
                }
            }
        }
        del_non_dirs.sort_unstable();
        del_dirs.sort_by(|a, b| path_depth(b).cmp(&path_depth(a)).then_with(|| b.cmp(a)));
        plan.paths_to_delete = del_non_dirs
            .into_iter()
            .chain(del_dirs)
            .map(str::to_owned)
            .collect();
    }

    plan
}

/// Group `tiny_files` deterministically into batches respecting [`MAX_BUNDLE_FILES`] and
/// [`MAX_BUNDLE_RAW_BYTES`].
pub fn batch_tiny_files(tiny_files: &[DirTreeEntry]) -> Vec<Vec<DirTreeEntry>> {
    let mut sorted = tiny_files.to_vec();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    batch_tree_entries(sorted)
}

fn estimated_entry_bundle_bytes(entry: &DirTreeEntry) -> usize {
    let payload_len = match entry.kind {
        DirEntryKind::File => entry.size as usize,
        DirEntryKind::Dir => 0,
        DirEntryKind::Symlink => entry.symlink_target.as_ref().map_or(0, String::len),
    };
    MINI_BUNDLE_ENTRY_FIXED_HEADER
        .saturating_add(entry.rel_path.len())
        .saturating_add(payload_len)
}

fn batch_tree_entries(entries: Vec<DirTreeEntry>) -> Vec<Vec<DirTreeEntry>> {
    let mut batches: Vec<Vec<DirTreeEntry>> = Vec::new();
    let mut cur_batch: Vec<DirTreeEntry> = Vec::new();
    let mut cur_bytes: usize = MINI_BUNDLE_MAGIC.len() + 4;

    for entry in entries {
        let entry_bytes = estimated_entry_bundle_bytes(&entry);
        let would_exceed_count = cur_batch.len() >= MAX_BUNDLE_FILES;
        let would_exceed_bytes =
            !cur_batch.is_empty() && cur_bytes.saturating_add(entry_bytes) > MAX_BUNDLE_RAW_BYTES;

        if would_exceed_count || would_exceed_bytes {
            batches.push(std::mem::take(&mut cur_batch));
            cur_bytes = MINI_BUNDLE_MAGIC.len() + 4;
        }
        cur_bytes = cur_bytes.saturating_add(entry_bytes);
        cur_batch.push(entry);
    }

    if !cur_batch.is_empty() {
        batches.push(cur_batch);
    }

    batches
}

// ============================================================================
// Transport-Agnostic Client Trait & Orchestrators
// ============================================================================

/// Boxed `Send` future alias so [`DirSyncRpcClient`] is object-safe without `async_trait`.
pub type DirBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Byte accounting returned by [`DirSyncRpcClient::upload_large_file`] and
/// [`DirSyncRpcClient::download_large_file`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LargeFileTransferOutcome {
    pub total_bytes: u64,
    pub wire_bytes: u64,
}

/// Transport-agnostic client interface for recursive directory synchronization.
///
/// Implement this on `ClientSessionMux` (calling `AgentRpcRequest::Dir*` and
/// `file_sync::run_file_copy_with_options`) for production sessions, or on an in-memory
/// loopback adapter for testing.
pub trait DirSyncRpcClient: Send + Sync {
    fn dir_list(&self, req: DirListReq) -> DirBoxFuture<'_, Result<DirListResp>>;

    fn dir_apply_bundle(
        &self,
        req: DirApplyBundleReq,
    ) -> DirBoxFuture<'_, Result<DirApplyBundleResp>>;

    fn dir_fetch_bundle(
        &self,
        req: DirFetchBundleReq,
    ) -> DirBoxFuture<'_, Result<DirFetchBundleResp>>;

    fn dir_delete(&self, req: DirDeleteReq) -> DirBoxFuture<'_, Result<DirDeleteResp>>;

    fn upload_large_file<'a>(
        &'a self,
        local_src: &'a Path,
        remote_dst: &'a str,
        opts: FileCopyOptions,
    ) -> DirBoxFuture<'a, Result<LargeFileTransferOutcome>>;

    fn download_large_file<'a>(
        &'a self,
        remote_src: &'a str,
        local_dst: &'a Path,
        opts: FileCopyOptions,
    ) -> DirBoxFuture<'a, Result<LargeFileTransferOutcome>>;
}

/// Recursively upload `local_root` to `remote_root` via `client`.
pub async fn sync_dir_upload<C: DirSyncRpcClient + ?Sized + 'static>(
    client: Arc<C>,
    local_root: &Path,
    remote_root: &str,
    opts: &DirSyncOptions,
) -> Result<DirSyncStats> {
    let t0 = Instant::now();
    let local_root_str = local_root
        .to_str()
        .ok_or_else(|| anyhow!("local_root is not valid UTF-8: {}", local_root.display()))?
        .to_owned();

    let local_list_req = DirListReq {
        root: local_root_str,
        excludes: opts.excludes.clone(),
        follow_symlinks: opts.follow_symlinks,
        compute_sigs: true,
    };
    let remote_list_req = DirListReq {
        root: remote_root.to_owned(),
        excludes: opts.excludes.clone(),
        follow_symlinks: false,
        compute_sigs: true,
    };

    let (local_resp, remote_resp) = tokio::try_join!(
        handle_dir_list(local_list_req),
        client.dir_list(remote_list_req)
    )?;

    if !local_resp.exists || !local_resp.is_dir {
        bail!(
            "local source {} does not exist or is not a directory",
            local_root.display()
        );
    }
    if remote_resp.exists && !remote_resp.is_dir {
        bail!(
            "remote destination {:?} exists and is not a directory",
            remote_root
        );
    }

    let plan = plan_dir_sync(&local_resp.entries, &remote_resp.entries, opts.delete);
    let mut stats = DirSyncStats {
        files_skipped: plan.skipped_files,
        ..Default::default()
    };

    // Phase 1: Batch dirs first (so parent dirs exist before large-file uploads), then symlinks & tiny files.
    let mut bundle_items: Vec<DirTreeEntry> = Vec::with_capacity(
        plan.dirs_to_create.len() + plan.symlinks_to_sync.len() + plan.tiny_files.len(),
    );
    bundle_items.extend(plan.dirs_to_create);
    bundle_items.extend(plan.symlinks_to_sync);
    bundle_items.extend(plan.tiny_files);

    let batches = batch_tree_entries(bundle_items);

    if batches.is_empty() && !remote_resp.exists {
        // Ensure empty source directory still creates the remote root directory.
        let encoded = encode_mini_bundle(&[])?;
        let compressed_zstd_b64 = B64_STANDARD.encode(&encoded.compressed_zstd);
        stats.wire_bytes += encoded.compressed_zstd.len() as u64;
        let _ = client
            .dir_apply_bundle(DirApplyBundleReq {
                root: remote_root.to_owned(),
                preserve: opts.preserve,
                bundle_blake3_hex: encoded.blake3_hex,
                compressed_zstd_b64,
            })
            .await?;
        stats.bundles_sent += 1;
    } else {
        for batch in batches {
            let local_root_owned = local_root.to_path_buf();
            let (encoded, compressed_len) = tokio::task::spawn_blocking(move || -> Result<_> {
                let mut entries = Vec::with_capacity(batch.len());
                for item in batch {
                    let rel_pb = validate_rel_path(&item.rel_path)?;
                    let payload = match item.kind {
                        DirEntryKind::Dir => Vec::new(),
                        DirEntryKind::Symlink => item
                            .symlink_target
                            .ok_or_else(|| {
                                anyhow!("missing symlink_target for {:?}", item.rel_path)
                            })?
                            .into_bytes(),
                        DirEntryKind::File => {
                            let full_path = local_root_owned.join(&rel_pb);
                            fs::read(&full_path).with_context(|| {
                                format!("read local tiny file {}", full_path.display())
                            })?
                        }
                    };
                    entries.push(MiniBundleEntry {
                        rel_path: item.rel_path,
                        kind: item.kind,
                        mode: item.mode,
                        mtime_secs: item.mtime_secs,
                        payload,
                    });
                }
                let enc = encode_mini_bundle(&entries)?;
                let clen = enc.compressed_zstd.len() as u64;
                Ok((enc, clen))
            })
            .await
            .map_err(|e| anyhow!("pack upload bundle worker panicked: {e}"))??;

            let compressed_zstd_b64 = B64_STANDARD.encode(&encoded.compressed_zstd);
            let resp = client
                .dir_apply_bundle(DirApplyBundleReq {
                    root: remote_root.to_owned(),
                    preserve: opts.preserve,
                    bundle_blake3_hex: encoded.blake3_hex,
                    compressed_zstd_b64,
                })
                .await?;

            stats.bundles_sent += 1;
            stats.wire_bytes += compressed_len;
            stats.dirs_created += resp.dirs_created;
            stats.symlinks_created += resp.symlinks_created;
            stats.tiny_bundled_files += resp.files_written;
            stats.files_transferred += resp.files_written;
            stats.total_bytes += resp.bytes_written;
        }
    }

    // Phase 2: Parallel medium/large file uploads.
    if !plan.large_files.is_empty() {
        let concurrency = opts.concurrency.max(1);
        let sem = Arc::new(Semaphore::new(concurrency));
        let mut join_set: JoinSet<Result<LargeFileTransferOutcome>> = JoinSet::new();

        for entry in plan.large_files {
            let rel_pb = validate_rel_path(&entry.rel_path)?;
            let local_src = local_root.join(&rel_pb);
            let remote_dst = join_remote_posix(remote_root, &entry.rel_path)?;
            let client_cloned = Arc::clone(&client);
            let sem_cloned = Arc::clone(&sem);
            let copy_opts = opts.file_copy_opts;

            join_set.spawn(async move {
                let _permit = sem_cloned
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow!("upload concurrency semaphore closed"))?;
                client_cloned
                    .upload_large_file(&local_src, &remote_dst, copy_opts)
                    .await
            });
        }

        while let Some(res) = join_set.join_next().await {
            let outcome = res.map_err(|e| anyhow!("large upload task panicked: {e}"))??;
            stats.files_transferred += 1;
            stats.total_bytes += outcome.total_bytes;
            stats.wire_bytes += outcome.wire_bytes;
        }
    }

    // Phase 3: Delete extraneous remote files & directories when requested.
    if opts.delete && !plan.paths_to_delete.is_empty() {
        let del_resp = client
            .dir_delete(DirDeleteReq {
                root: remote_root.to_owned(),
                rel_paths: plan.paths_to_delete,
            })
            .await?;
        stats.files_deleted += del_resp.deleted;
    }

    stats.elapsed_ms = t0.elapsed().as_millis() as u64;
    Ok(stats)
}

/// Recursively download `remote_root` into `local_root` via `client`.
pub async fn sync_dir_download<C: DirSyncRpcClient + ?Sized + 'static>(
    client: Arc<C>,
    remote_root: &str,
    local_root: &Path,
    opts: &DirSyncOptions,
) -> Result<DirSyncStats> {
    let t0 = Instant::now();
    let local_root_str = local_root
        .to_str()
        .ok_or_else(|| anyhow!("local_root is not valid UTF-8: {}", local_root.display()))?
        .to_owned();

    let remote_list_req = DirListReq {
        root: remote_root.to_owned(),
        excludes: opts.excludes.clone(),
        follow_symlinks: opts.follow_symlinks,
        compute_sigs: true,
    };
    let local_list_req = DirListReq {
        root: local_root_str.clone(),
        excludes: opts.excludes.clone(),
        follow_symlinks: false,
        compute_sigs: true,
    };

    let (remote_resp, local_resp) = tokio::try_join!(
        client.dir_list(remote_list_req),
        handle_dir_list(local_list_req)
    )?;

    if !remote_resp.exists || !remote_resp.is_dir {
        bail!(
            "remote source {:?} does not exist or is not a directory",
            remote_root
        );
    }
    if local_resp.exists && !local_resp.is_dir {
        bail!(
            "local destination {} exists and is not a directory",
            local_root.display()
        );
    }

    let plan = plan_dir_sync(&remote_resp.entries, &local_resp.entries, opts.delete);
    let mut stats = DirSyncStats {
        files_skipped: plan.skipped_files,
        ..Default::default()
    };

    // Phase 1: Create local root, missing directories, and symlinks (defer restrictive dir modes).
    let mut meta_entries: Vec<MiniBundleEntry> =
        Vec::with_capacity(plan.dirs_to_create.len() + plan.symlinks_to_sync.len());
    for d in plan.dirs_to_create {
        meta_entries.push(MiniBundleEntry {
            rel_path: d.rel_path,
            kind: DirEntryKind::Dir,
            mode: d.mode,
            mtime_secs: d.mtime_secs,
            payload: Vec::new(),
        });
    }
    for s in plan.symlinks_to_sync {
        let target = s
            .symlink_target
            .ok_or_else(|| anyhow!("missing symlink_target for {:?}", s.rel_path))?;
        meta_entries.push(MiniBundleEntry {
            rel_path: s.rel_path,
            kind: DirEntryKind::Symlink,
            mode: s.mode,
            mtime_secs: s.mtime_secs,
            payload: target.into_bytes(),
        });
    }

    let local_root_for_meta = local_root.to_path_buf();
    let preserve = opts.preserve;
    let (meta_apply, mut deferred_dir_modes) = tokio::task::spawn_blocking(move || {
        apply_bundle_entries_blocking(&local_root_for_meta, &meta_entries, preserve, true)
    })
    .await
    .map_err(|e| anyhow!("local dir/symlink apply worker panicked: {e}"))??;

    stats.dirs_created += meta_apply.dirs_created;
    stats.symlinks_created += meta_apply.symlinks_created;

    // Phase 2: Fetch tiny files in Zstd mini-bundles and apply atomically locally.
    let tiny_batches = batch_tiny_files(&plan.tiny_files);
    for batch in tiny_batches {
        let rel_paths: Vec<String> = batch.iter().map(|e| e.rel_path.clone()).collect();
        let expected_set: HashSet<String> = rel_paths.iter().cloned().collect();

        let fetch_resp = client
            .dir_fetch_bundle(DirFetchBundleReq {
                root: remote_root.to_owned(),
                rel_paths,
            })
            .await?;

        let local_root_owned = local_root.to_path_buf();
        let (apply_resp, wire_len) = tokio::task::spawn_blocking(move || -> Result<_> {
            let compressed = B64_STANDARD
                .decode(&fetch_resp.compressed_zstd_b64)
                .context("base64 decode fetched mini-bundle failed")?;
            let wire_len = compressed.len() as u64;
            let entries = decode_mini_bundle(&compressed, &fetch_resp.bundle_blake3_hex)?;

            // Defense-in-depth: ensure the remote peer only returned paths we explicitly requested.
            for entry in &entries {
                if !expected_set.contains(&entry.rel_path) {
                    bail!(
                        "remote peer returned unrequested path {:?} in fetched mini-bundle",
                        entry.rel_path
                    );
                }
            }

            let (resp, _) =
                apply_bundle_entries_blocking(&local_root_owned, &entries, preserve, false)?;
            Ok((resp, wire_len))
        })
        .await
        .map_err(|e| anyhow!("apply fetched mini-bundle worker panicked: {e}"))??;

        stats.bundles_sent += 1;
        stats.wire_bytes += wire_len;
        stats.tiny_bundled_files += apply_resp.files_written;
        stats.files_transferred += apply_resp.files_written;
        stats.total_bytes += apply_resp.bytes_written;
    }

    // Phase 3: Parallel medium/large file downloads.
    if !plan.large_files.is_empty() {
        let concurrency = opts.concurrency.max(1);
        let sem = Arc::new(Semaphore::new(concurrency));
        let mut join_set: JoinSet<Result<LargeFileTransferOutcome>> = JoinSet::new();

        for entry in plan.large_files {
            let rel_pb = validate_rel_path(&entry.rel_path)?;
            let remote_src = join_remote_posix(remote_root, &entry.rel_path)?;
            let local_dst = local_root.join(&rel_pb);
            let local_root_cloned = local_root.to_path_buf();
            let client_cloned = Arc::clone(&client);
            let sem_cloned = Arc::clone(&sem);
            let copy_opts = opts.file_copy_opts;
            let mode = entry.mode;
            let mtime_secs = entry.mtime_secs;

            join_set.spawn(async move {
                let _permit = sem_cloned
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow!("download concurrency semaphore closed"))?;

                let dst_prep = local_dst.clone();
                let root_prep = local_root_cloned;
                let rel_prep = rel_pb;
                tokio::task::spawn_blocking(move || -> Result<()> {
                    ensure_no_symlink_ancestors(&root_prep, &rel_prep)?;
                    if let Some(parent) = dst_prep.parent()
                        && !parent.exists()
                    {
                        fs::create_dir_all(parent).with_context(|| {
                            format!("create local parent {}", parent.display())
                        })?;
                    }
                    Ok(())
                })
                .await
                .map_err(|e| anyhow!("prepare local download path panicked: {e}"))??;

                let outcome = client_cloned
                    .download_large_file(&remote_src, &local_dst, copy_opts)
                    .await?;

                if preserve {
                    let dst_meta = local_dst.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = apply_path_preserve(&dst_meta, mode, mtime_secs);
                    })
                    .await
                    .map_err(|e| anyhow!("preserve large file metadata panicked: {e}"))?;
                }

                Ok(outcome)
            });
        }

        while let Some(res) = join_set.join_next().await {
            let outcome = res.map_err(|e| anyhow!("large download task panicked: {e}"))??;
            stats.files_transferred += 1;
            stats.total_bytes += outcome.total_bytes;
            stats.wire_bytes += outcome.wire_bytes;
        }
    }

    // Apply any deferred directory permission modes deepest-first now that all writes completed.
    if preserve && !deferred_dir_modes.is_empty() {
        tokio::task::spawn_blocking(move || {
            deferred_dir_modes.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));
            for (dir_path, mode) in deferred_dir_modes {
                let _ = apply_file_mode(&dir_path, mode);
            }
        })
        .await
        .map_err(|e| anyhow!("apply deferred dir modes panicked: {e}"))?;
    }

    // Phase 4: Delete extraneous local files & directories when requested.
    if opts.delete && !plan.paths_to_delete.is_empty() {
        let del_resp = handle_dir_delete(DirDeleteReq {
            root: local_root_str,
            rel_paths: plan.paths_to_delete,
        })
        .await?;
        stats.files_deleted += del_resp.deleted;
    }

    stats.elapsed_ms = t0.elapsed().as_millis() as u64;
    Ok(stats)
}

// ============================================================================
// Comprehensive Unit & Loopback End-to-End Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "nsh-dir-sync-test-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create test tempdir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// In-memory loopback client backed directly by the real `handle_dir_*` server handlers.
    struct LocalLoopbackDirClient;

    impl DirSyncRpcClient for LocalLoopbackDirClient {
        fn dir_list(&self, req: DirListReq) -> DirBoxFuture<'_, Result<DirListResp>> {
            Box::pin(handle_dir_list(req))
        }

        fn dir_apply_bundle(
            &self,
            req: DirApplyBundleReq,
        ) -> DirBoxFuture<'_, Result<DirApplyBundleResp>> {
            Box::pin(handle_dir_apply_bundle(req))
        }

        fn dir_fetch_bundle(
            &self,
            req: DirFetchBundleReq,
        ) -> DirBoxFuture<'_, Result<DirFetchBundleResp>> {
            Box::pin(handle_dir_fetch_bundle(req))
        }

        fn dir_delete(&self, req: DirDeleteReq) -> DirBoxFuture<'_, Result<DirDeleteResp>> {
            Box::pin(handle_dir_delete(req))
        }

        fn upload_large_file<'a>(
            &'a self,
            local_src: &'a Path,
            remote_dst: &'a str,
            _opts: FileCopyOptions,
        ) -> DirBoxFuture<'a, Result<LargeFileTransferOutcome>> {
            let src = local_src.to_path_buf();
            let dst = PathBuf::from(remote_dst);
            Box::pin(async move {
                tokio::task::spawn_blocking(move || -> Result<LargeFileTransferOutcome> {
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let n = fs::copy(&src, &dst)?;
                    Ok(LargeFileTransferOutcome {
                        total_bytes: n,
                        wire_bytes: n,
                    })
                })
                .await
                .map_err(|e| anyhow!("loopback upload panicked: {e}"))?
            })
        }

        fn download_large_file<'a>(
            &'a self,
            remote_src: &'a str,
            local_dst: &'a Path,
            _opts: FileCopyOptions,
        ) -> DirBoxFuture<'a, Result<LargeFileTransferOutcome>> {
            let src = PathBuf::from(remote_src);
            let dst = local_dst.to_path_buf();
            Box::pin(async move {
                tokio::task::spawn_blocking(move || -> Result<LargeFileTransferOutcome> {
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let n = fs::copy(&src, &dst)?;
                    Ok(LargeFileTransferOutcome {
                        total_bytes: n,
                        wire_bytes: n,
                    })
                })
                .await
                .map_err(|e| anyhow!("loopback download panicked: {e}"))?
            })
        }
    }

    #[test]
    fn validate_rel_path_rejects_traversal_and_unsafe_paths() {
        let invalid = [
            "",
            "../etc/passwd",
            "/abs/path",
            "a/../b",
            "./foo",
            "a/./b",
            ".",
            "..",
            "a//b",
            "dir/",
            "foo\0bar",
            "C:/Windows/System32",
            "C:secret.txt",
            "a\\b\\c",
        ];
        for bad in invalid {
            assert!(
                validate_rel_path(bad).is_err(),
                "expected validate_rel_path({bad:?}) to fail"
            );
        }

        assert_eq!(
            validate_rel_path("src/main.rs").unwrap(),
            PathBuf::from("src/main.rs")
        );
        assert_eq!(
            validate_rel_path(".gitignore").unwrap(),
            PathBuf::from(".gitignore")
        );
        assert_eq!(
            validate_rel_path("a/b/..hidden").unwrap(),
            PathBuf::from("a/b/..hidden")
        );
    }

    #[test]
    fn matches_exclude_handles_components_globs_and_prefixes() {
        let patterns = vec![
            "target".to_owned(),
            ".git".to_owned(),
            "*.tmp".to_owned(),
            "sub/*.log".to_owned(),
            "build/*".to_owned(),
        ];

        assert!(matches_exclude("target", &patterns));
        assert!(matches_exclude("target/debug/nsh", &patterns));
        assert!(matches_exclude("crates/a/target/foo.o", &patterns));
        assert!(matches_exclude(".git", &patterns));
        assert!(matches_exclude(".git/HEAD", &patterns));
        assert!(matches_exclude("nested/.git/config", &patterns));
        assert!(matches_exclude("scratch.tmp", &patterns));
        assert!(matches_exclude("a/b/c.tmp", &patterns));
        assert!(matches_exclude("sub/app.log", &patterns));
        assert!(matches_exclude("build/out.bin", &patterns));
        assert!(matches_exclude("build/nested/out.bin", &patterns));

        assert!(!matches_exclude("src/main.rs", &patterns));
        assert!(!matches_exclude("target_utils/mod.rs", &patterns));
        assert!(!matches_exclude("other/app.log", &patterns));
        assert!(!matches_exclude("sub/deep/app.log", &patterns));
        assert!(!matches_exclude("build", &patterns));

        let question = vec!["file?.txt".to_owned(), "logs/**/*.gz".to_owned()];
        assert!(matches_exclude("dir/file1.txt", &question));
        assert!(!matches_exclude("dir/file12.txt", &question));
        assert!(matches_exclude("logs/app.gz", &question));
        assert!(matches_exclude("logs/2026/12/app.gz", &question));
    }

    #[test]
    fn mini_bundle_roundtrip_zstd_and_blake3_tamper_rejection() {
        let entries = vec![
            MiniBundleEntry {
                rel_path: "z_last.txt".to_owned(),
                kind: DirEntryKind::File,
                mode: 0o644,
                mtime_secs: 1_700_000_000,
                payload: vec![b'A'; 16 * 1024],
            },
            MiniBundleEntry {
                rel_path: "a_dir".to_owned(),
                kind: DirEntryKind::Dir,
                mode: 0o755,
                mtime_secs: 1_700_000_001,
                payload: Vec::new(),
            },
            MiniBundleEntry {
                rel_path: "a_dir/run.sh".to_owned(),
                kind: DirEntryKind::File,
                mode: 0o755,
                mtime_secs: 1_700_000_002,
                payload: b"#!/bin/sh\necho hi\n".to_vec(),
            },
            MiniBundleEntry {
                rel_path: "link.txt".to_owned(),
                kind: DirEntryKind::Symlink,
                mode: 0o777,
                mtime_secs: 1_700_000_003,
                payload: b"z_last.txt".to_vec(),
            },
        ];

        let encoded = encode_mini_bundle(&entries).expect("encode mini-bundle");
        // Repetitive 16 KiB payload should compress dramatically with Zstd.
        assert!(
            (encoded.compressed_zstd.len() as u64) < encoded.raw_bytes / 10,
            "expected strong zstd compression: compressed={} raw={}",
            encoded.compressed_zstd.len(),
            encoded.raw_bytes
        );

        // Determinism: reversed input order produces byte-identical bundle & hash.
        let mut reversed = entries.clone();
        reversed.reverse();
        let encoded_rev = encode_mini_bundle(&reversed).expect("encode reversed");
        assert_eq!(encoded.blake3_hex, encoded_rev.blake3_hex);
        assert_eq!(encoded.compressed_zstd, encoded_rev.compressed_zstd);

        // Valid roundtrip decode.
        let decoded =
            decode_mini_bundle(&encoded.compressed_zstd, &encoded.blake3_hex).expect("decode");
        assert_eq!(decoded.len(), 4);
        assert_eq!(decoded[0].rel_path, "a_dir");
        assert_eq!(decoded[1].rel_path, "a_dir/run.sh");
        assert_eq!(decoded[2].rel_path, "link.txt");
        assert_eq!(decoded[3].rel_path, "z_last.txt");
        assert_eq!(decoded[3].payload, vec![b'A'; 16 * 1024]);

        // Tampered BLAKE3 hash must be rejected.
        let bad_hash = "0".repeat(64);
        assert!(decode_mini_bundle(&encoded.compressed_zstd, &bad_hash).is_err());

        // Tampered compressed bytes must be rejected.
        let mut tampered = encoded.compressed_zstd.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(decode_mini_bundle(&tampered, &encoded.blake3_hex).is_err());
    }

    fn populate_fixture_tree(root: &Path) {
        fs::create_dir_all(root.join("nested/deep/dir")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();
        fs::create_dir_all(root.join("logs")).unwrap();

        // 119 tiny regular files spread across root and nested subdirs.
        for i in 0..119u32 {
            let path = if i % 3 == 0 {
                root.join(format!("nested/deep/dir/tiny_{i:03}.txt"))
            } else if i % 3 == 1 {
                root.join(format!("nested/tiny_{i:03}.txt"))
            } else {
                root.join(format!("tiny_{i:03}.txt"))
            };
            let content = format!("tiny-file-payload-{i:03}-{}", "x".repeat((i as usize % 64) + 16));
            fs::write(&path, content).unwrap();
        }

        // 120th tiny file: executable script with mode 0o755.
        let exec_path = root.join("bin/deploy.sh");
        fs::write(&exec_path, "#!/bin/sh\necho nsh-v1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // 3 medium/large files (>= 128 KiB, above TINY_FILE_THRESHOLD).
        for idx in 0..3u8 {
            let size = 128 * 1024 + (idx as usize) * 32 * 1024;
            let mut data = vec![0u8; size];
            for (pos, byte) in data.iter_mut().enumerate() {
                *byte = ((pos.wrapping_mul(31) + idx as usize * 17) & 0xFF) as u8;
            }
            let p = if idx == 2 {
                root.join(format!("nested/deep/large_{idx}.bin"))
            } else {
                root.join(format!("large_{idx}.bin"))
            };
            fs::write(&p, &data).unwrap();
        }

        // Relative symlink.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("tiny_002.txt", root.join("latest_link")).unwrap();
        }

        // Excluded files/dirs that must NOT be synced.
        fs::write(root.join("target/debug/artifact.o"), b"ignored-target").unwrap();
        fs::write(root.join("scratch.tmp"), b"ignored-tmp").unwrap();
        fs::write(root.join("nested/cache.tmp"), b"ignored-nested-tmp").unwrap();
        fs::write(root.join("logs/debug.log"), b"ignored-log").unwrap();
    }

    fn verify_synced_tree(src: &Path, dst: &Path) {
        // Check all 119 tiny files.
        for i in 0..119u32 {
            let rel = if i % 3 == 0 {
                format!("nested/deep/dir/tiny_{i:03}.txt")
            } else if i % 3 == 1 {
                format!("nested/tiny_{i:03}.txt")
            } else {
                format!("tiny_{i:03}.txt")
            };
            assert_eq!(
                fs::read(src.join(&rel)).unwrap(),
                fs::read(dst.join(&rel)).unwrap(),
                "mismatch on {rel}"
            );
        }

        // Check executable mode 0o755 preservation.
        let dst_exec = dst.join("bin/deploy.sh");
        assert_eq!(
            fs::read(src.join("bin/deploy.sh")).unwrap(),
            fs::read(&dst_exec).unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dst_exec).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "expected executable mode 0o755 preserved");
        }

        // Check 3 large files byte-for-byte.
        for idx in 0..3u8 {
            let rel = if idx == 2 {
                format!("nested/deep/large_{idx}.bin")
            } else {
                format!("large_{idx}.bin")
            };
            assert_eq!(
                fs::read(src.join(&rel)).unwrap(),
                fs::read(dst.join(&rel)).unwrap(),
                "mismatch on {rel}"
            );
        }

        // Check symlink preserved as symlink.
        #[cfg(unix)]
        {
            let link_meta = fs::symlink_metadata(dst.join("latest_link")).unwrap();
            assert!(link_meta.file_type().is_symlink());
            assert_eq!(
                fs::read_link(dst.join("latest_link")).unwrap(),
                PathBuf::from("tiny_002.txt")
            );
        }

        // Check excluded paths were NOT transferred.
        assert!(!dst.join("target").exists());
        assert!(!dst.join("scratch.tmp").exists());
        assert!(!dst.join("nested/cache.tmp").exists());
        assert!(!dst.join("logs/debug.log").exists());
    }

    #[tokio::test]
    async fn end_to_end_upload_incremental_skip_and_delete() {
        let src_guard = TempDirGuard::new("upload-src");
        let dst_guard = TempDirGuard::new("upload-dst");
        populate_fixture_tree(src_guard.path());

        let client = Arc::new(LocalLoopbackDirClient);
        let opts = DirSyncOptions {
            preserve: true,
            delete: false,
            excludes: vec![
                "target".to_owned(),
                "*.tmp".to_owned(),
                "logs/*.log".to_owned(),
            ],
            follow_symlinks: false,
            file_copy_opts: FileCopyOptions::default(),
            concurrency: 4,
        };

        // Run 1: Initial upload (120 tiny bundled + 3 large files).
        let remote_root = dst_guard.path().to_str().unwrap();
        let stats1 = sync_dir_upload(Arc::clone(&client), src_guard.path(), remote_root, &opts)
            .await
            .expect("initial upload");

        assert_eq!(stats1.tiny_bundled_files, 120);
        assert_eq!(stats1.files_transferred, 123);
        assert_eq!(stats1.files_skipped, 0);
        assert!(stats1.bundles_sent >= 1);
        assert!(stats1.dirs_created >= 4);
        #[cfg(unix)]
        assert_eq!(stats1.symlinks_created, 1);

        verify_synced_tree(src_guard.path(), dst_guard.path());

        // Run 2: Incremental skip (0 transferred, all 123 skipped).
        let stats2 = sync_dir_upload(Arc::clone(&client), src_guard.path(), remote_root, &opts)
            .await
            .expect("incremental upload");
        assert_eq!(stats2.files_transferred, 0);
        assert_eq!(stats2.files_skipped, 123);
        assert_eq!(stats2.tiny_bundled_files, 0);
        assert_eq!(stats2.bundles_sent, 0);

        // Run 3: Plant extraneous files & subdir in destination and sync with `--delete`.
        fs::create_dir_all(dst_guard.path().join("stale_dir/inner")).unwrap();
        fs::write(dst_guard.path().join("stale_dir/inner/old.txt"), b"stale").unwrap();
        fs::write(dst_guard.path().join("orphan.txt"), b"orphan").unwrap();

        let mut delete_opts = opts.clone();
        delete_opts.delete = true;
        let stats3 = sync_dir_upload(
            Arc::clone(&client),
            src_guard.path(),
            remote_root,
            &delete_opts,
        )
        .await
        .expect("delete upload");

        assert_eq!(stats3.files_transferred, 0);
        assert_eq!(stats3.files_skipped, 123);
        assert_eq!(stats3.files_deleted, 4); // orphan.txt, old.txt, stale_dir/inner, stale_dir
        assert!(!dst_guard.path().join("orphan.txt").exists());
        assert!(!dst_guard.path().join("stale_dir").exists());
    }

    #[tokio::test]
    async fn end_to_end_download_incremental_skip_and_delete() {
        let remote_guard = TempDirGuard::new("download-remote");
        let local_guard = TempDirGuard::new("download-local");
        populate_fixture_tree(remote_guard.path());

        let client = Arc::new(LocalLoopbackDirClient);
        let opts = DirSyncOptions {
            preserve: true,
            delete: false,
            excludes: vec![
                "target".to_owned(),
                "*.tmp".to_owned(),
                "logs/*.log".to_owned(),
            ],
            follow_symlinks: false,
            file_copy_opts: FileCopyOptions::default(),
            concurrency: 4,
        };

        let remote_root = remote_guard.path().to_str().unwrap();

        // Run 1: Initial download.
        let stats1 = sync_dir_download(Arc::clone(&client), remote_root, local_guard.path(), &opts)
            .await
            .expect("initial download");

        assert_eq!(stats1.tiny_bundled_files, 120);
        assert_eq!(stats1.files_transferred, 123);
        assert_eq!(stats1.files_skipped, 0);
        assert!(stats1.bundles_sent >= 1);
        assert!(stats1.dirs_created >= 4);
        #[cfg(unix)]
        assert_eq!(stats1.symlinks_created, 1);

        verify_synced_tree(remote_guard.path(), local_guard.path());

        // Run 2: Incremental skip.
        let stats2 = sync_dir_download(Arc::clone(&client), remote_root, local_guard.path(), &opts)
            .await
            .expect("incremental download");
        assert_eq!(stats2.files_transferred, 0);
        assert_eq!(stats2.files_skipped, 123);
        assert_eq!(stats2.tiny_bundled_files, 0);
        assert_eq!(stats2.bundles_sent, 0);

        // Run 3: Extraneous local files removed with `--delete`.
        fs::create_dir_all(local_guard.path().join("extra/sub")).unwrap();
        fs::write(local_guard.path().join("extra/sub/junk.dat"), b"junk").unwrap();
        fs::write(local_guard.path().join("junk_root.dat"), b"junk").unwrap();

        let mut delete_opts = opts.clone();
        delete_opts.delete = true;
        let stats3 = sync_dir_download(
            Arc::clone(&client),
            remote_root,
            local_guard.path(),
            &delete_opts,
        )
        .await
        .expect("delete download");

        assert_eq!(stats3.files_transferred, 0);
        assert_eq!(stats3.files_skipped, 123);
        assert_eq!(stats3.files_deleted, 4);
        assert!(!local_guard.path().join("extra").exists());
        assert!(!local_guard.path().join("junk_root.dat").exists());
    }

    #[tokio::test]
    async fn handle_dir_delete_rejects_traversal_atomically() {
        let dir = TempDirGuard::new("delete-safety");
        let keep = dir.path().join("keep.txt");
        fs::write(&keep, b"important").unwrap();

        let res = handle_dir_delete(DirDeleteReq {
            root: dir.path().to_str().unwrap().to_owned(),
            rel_paths: vec!["keep.txt".to_owned(), "../escape.txt".to_owned()],
        })
        .await;
        assert!(res.is_err());
        // Fail-fast validation ensures `keep.txt` was NOT deleted before rejecting traversal.
        assert!(keep.exists());
    }

    #[test]
    fn decode_mini_bundle_rejects_zstd_decompression_bomb() {
        let bomb_raw = vec![0u8; MAX_BUNDLE_DECOMPRESSED_BYTES + 4096];
        let bomb_hash = blake3::hash(&bomb_raw).to_hex().to_string();
        let bomb_zstd = zstd::bulk::compress(&bomb_raw, 3).expect("compress bomb");
        assert!(bomb_zstd.len() < 4096, "zeros should compress tiny");

        let err = decode_mini_bundle(&bomb_zstd, &bomb_hash)
            .expect_err("must reject decompression bomb");
        assert!(
            err.to_string().contains("decompression bomb")
                || err.to_string().contains("exceeds cap"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn batch_tiny_files_respects_count_and_byte_caps() {
        let entries: Vec<DirTreeEntry> = (0..300u32)
            .map(|i| DirTreeEntry {
                rel_path: format!("f_{i:03}.txt"),
                kind: DirEntryKind::File,
                size: 1024,
                mtime_secs: 0,
                mode: 0o644,
                symlink_target: None,
                quick_sig: None,
            })
            .collect();
        let batches = batch_tiny_files(&entries);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), MAX_BUNDLE_FILES);
        assert_eq!(batches[1].len(), 300 - MAX_BUNDLE_FILES);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn handle_dir_apply_bundle_blocks_symlink_ancestor_escape() {
        let dst = TempDirGuard::new("symlink-escape-dst");
        let outside = TempDirGuard::new("symlink-escape-outside");
        std::os::unix::fs::symlink(outside.path(), dst.path().join("escape_dir")).unwrap();

        let bundle = encode_mini_bundle(&[MiniBundleEntry {
            rel_path: "escape_dir/pwned.txt".to_owned(),
            kind: DirEntryKind::File,
            mode: 0o644,
            mtime_secs: 0,
            payload: b"nope".to_vec(),
        }])
        .unwrap();

        let res = handle_dir_apply_bundle(DirApplyBundleReq {
            root: dst.path().to_str().unwrap().to_owned(),
            preserve: false,
            bundle_blake3_hex: bundle.blake3_hex,
            compressed_zstd_b64: B64_STANDARD.encode(&bundle.compressed_zstd),
        })
        .await;
        assert!(res.is_err());
        assert!(!outside.path().join("pwned.txt").exists());
    }
}
