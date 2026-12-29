//! Typed `ExecRPC` & remote tool schema for zero-PTY-scraping agent execution.
//!
//! Defines structured request/response types, the object-safe [`AgentBackend`] trait
//! (without `#[async_trait]`), and [`LocalProcessBackend`] for real local subprocess,
//! atomic CAS file I/O, directory listing, and clean session snapshots.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::RwLock;

/// Default maximum bytes captured per stdout/stderr stream (1 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// Default maximum bytes returned by `read_file` when unspecified (256 KiB).
pub const DEFAULT_MAX_READ_BYTES: usize = 256 * 1024;
/// Default maximum entries returned by `list_dir` when unspecified.
pub const DEFAULT_MAX_DIR_ENTRIES: usize = 1000;
/// Default execution timeout (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Boxed, `Send` future alias so [`AgentBackend`] is object-safe without `#[async_trait]`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by [`AgentBackend`] implementations and agent helpers.
#[derive(Debug, Error)]
pub enum AgentError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("policy denied: {0}")]
    PolicyDenied(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("CAS hash mismatch for {path}: expected {expected}, actual {actual}")]
    HashMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("execution {id} timed out after {timeout_ms}ms")]
    Timeout { id: String, timeout_ms: u64 },

    #[error("backend error: {0}")]
    Backend(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Structured command execution request (no PTY scraping).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub id: String,
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<usize>,
}

/// Structured command execution result with split stdout/stderr and transport metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResult {
    pub id: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub transport: String,
    pub pq_suite: String,
}

/// Bounded file read request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadReq {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

/// Bounded file read response with full-file BLAKE3 digest for optimistic CAS writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadResp {
    pub path: String,
    pub content: String,
    pub bytes_read: usize,
    pub total_bytes: u64,
    pub truncated: bool,
    /// Hex-encoded BLAKE3 digest of the entire file on disk.
    pub blake3_hash: String,
    pub is_utf8: bool,
}

/// Atomic file write request with optional BLAKE3 compare-and-swap precondition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteReq {
    pub path: String,
    pub content: String,
    /// Optional optimistic lock:
    /// - `Some(hash)` (non-empty): target file must exist and have this exact BLAKE3 hex hash.
    /// - `Some("")`: target file must NOT exist (atomic create-if-absent).
    /// - `None`: unconditional atomic overwrite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<String>,
    #[serde(default)]
    pub create_parents: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

/// Atomic file write response with new and previous BLAKE3 digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteResp {
    pub path: String,
    pub bytes_written: usize,
    pub blake3_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_hash: Option<String>,
    pub created: bool,
}

/// Directory entry type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Structured directory entry metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntryInfo {
    pub name: String,
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub readonly: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_unix: Option<u64>,
}

/// Structured directory listing request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDirReq {
    pub path: String,
    #[serde(default)]
    pub include_hidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<usize>,
}

/// Structured directory listing response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDirResp {
    pub path: String,
    pub entries: Vec<DirEntryInfo>,
    pub total_entries: usize,
    pub truncated: bool,
}

/// OSC 133 semantic shell prompt zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Osc133Zone {
    Prompt,
    Input,
    CommandExecuted,
    Output,
    #[default]
    Unknown,
}

/// Request for a clean plain-text viewport & semantic metadata snapshot of a live PTY session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSnapshotReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lines: Option<usize>,
}

/// Clean plain-text PTY snapshot without raw ANSI escape garbage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSnapshotResp {
    pub session_id: String,
    /// Clean plain-text screen viewport (all ANSI/VT escape sequences stripped).
    pub viewport: String,
    pub rows: u16,
    pub cols: u16,
    pub cursor_row: u16,
    pub cursor_col: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub osc133_zone: Osc133Zone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreground_process: Option<String>,
    pub foreground_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit_code: Option<i32>,
    pub captured_at_unix: u64,
}

/// Diagnostic / health probe request for `nsh_doctor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReq {
    #[serde(default)]
    pub probe_rtt: bool,
}

/// Diagnostic / health probe response for `nsh_doctor`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoctorResp {
    pub healthy: bool,
    pub transport: String,
    pub pq_suite: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    pub target: String,
    pub protocol_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_expires_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_allow_writes: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_allow_port_forward: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Backend abstraction shared across local testing and live remote NSH QUIC/H2 sessions.
pub trait AgentBackend: Send + Sync {
    fn exec(&self, req: ExecRequest) -> BoxFuture<'_, Result<ExecResult, AgentError>>;
    fn read_file(&self, req: FileReadReq) -> BoxFuture<'_, Result<FileReadResp, AgentError>>;
    fn write_file(&self, req: FileWriteReq) -> BoxFuture<'_, Result<FileWriteResp, AgentError>>;
    fn list_dir(&self, req: ListDirReq) -> BoxFuture<'_, Result<ListDirResp, AgentError>>;
    fn session_snapshot(
        &self,
        req: SessionSnapshotReq,
    ) -> BoxFuture<'_, Result<SessionSnapshotResp, AgentError>>;
    fn doctor(&self, req: DoctorReq) -> BoxFuture<'_, Result<DoctorResp, AgentError>>;
}

/// Real local backend executing real OS subprocesses, atomic BLAKE3 CAS file I/O,
/// and directory inspection.
#[derive(Debug, Clone)]
pub struct LocalProcessBackend {
    default_timeout_ms: u64,
    default_max_output_bytes: usize,
    transport: String,
    pq_suite: String,
    target: String,
    snapshot_override: Arc<RwLock<Option<SessionSnapshotResp>>>,
}

impl Default for LocalProcessBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalProcessBackend {
    pub fn new() -> Self {
        Self {
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            default_max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            transport: "local-process".to_string(),
            pq_suite: "none (local)".to_string(),
            target: "localhost".to_string(),
            snapshot_override: Arc::new(RwLock::new(None)),
        }
    }

    pub fn with_default_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.default_timeout_ms = timeout_ms.max(1);
        self
    }

    pub fn with_default_max_output_bytes(mut self, max_bytes: usize) -> Self {
        self.default_max_output_bytes = max_bytes;
        self
    }

    pub fn with_transport_info(
        mut self,
        transport: impl Into<String>,
        pq_suite: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        self.transport = transport.into();
        self.pq_suite = pq_suite.into();
        self.target = target.into();
        self
    }

    /// Injects a session snapshot (e.g., from a live `PassiveVtObserver` or unit test).
    /// Any ANSI escapes present in `snapshot.viewport` are stripped on read.
    pub async fn set_session_snapshot(&self, snapshot: Option<SessionSnapshotResp>) {
        let mut guard = self.snapshot_override.write().await;
        *guard = snapshot;
    }
}

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

async fn read_bounded_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() < max_bytes {
            let remaining = max_bytes - out.len();
            if n <= remaining {
                out.extend_from_slice(&buf[..n]);
            } else {
                out.extend_from_slice(&buf[..remaining]);
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    Ok((out, truncated))
}

async fn hash_file_blake3(path: &Path) -> Result<(String, u64), AgentError> {
    let mut file = tokio::fs::File::open(path).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            AgentError::NotFound(path.display().to_string())
        } else {
            AgentError::Io(e)
        }
    })?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hasher.finalize().to_hex().to_string(), total))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Strips ANSI/VT100/OSC/DCS escape sequences and normalizes `\r\n` to `\n`,
/// producing clean plain text suitable for LLM consumption.
pub fn strip_ansi_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            0x1b => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                match bytes[i] {
                    // CSI: ESC [ ... final byte 0x40..=0x7E
                    b'[' => {
                        i += 1;
                        while i < bytes.len() {
                            let b = bytes[i];
                            i += 1;
                            if (0x40..=0x7e).contains(&b) {
                                break;
                            }
                        }
                    }
                    // OSC: ESC ] ... BEL (0x07) or ST (ESC \)
                    b']' => {
                        i += 1;
                        while i < bytes.len() {
                            if bytes[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                    }
                    // DCS / SOS / PM / APC: ESC P|X|^|_ ... ST (ESC \)
                    b'P' | b'X' | b'^' | b'_' => {
                        i += 1;
                        while i < bytes.len() {
                            if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                    }
                    // Charset designation ESC ( X, ESC ) X, etc.
                    b'(' | b')' | b'*' | b'+' => {
                        i += 2.min(bytes.len() - i);
                    }
                    // 2-byte escape sequence
                    _ => {
                        i += 1;
                    }
                }
            }
            b'\r' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    // Drop CR before LF
                    i += 1;
                } else {
                    i += 1;
                }
            }
            // Keep printable ASCII, UTF-8 multibyte bytes, newline, tab
            b'\n' | b'\t' | 0x20..=0x7e | 0x80..=0xff => {
                out.push(bytes[i]);
                i += 1;
            }
            // Drop other control characters (BEL, BS, etc.)
            _ => {
                i += 1;
            }
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn truncate_lines(text: &str, max_lines: Option<usize>) -> String {
    let Some(limit) = max_lines else {
        return text.to_string();
    };
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= limit {
        return text.to_string();
    }
    // Keep the most recent `limit` lines (bottom of viewport).
    lines[lines.len() - limit..].join("\n")
}

impl AgentBackend for LocalProcessBackend {
    fn exec(&self, req: ExecRequest) -> BoxFuture<'_, Result<ExecResult, AgentError>> {
        Box::pin(async move {
            if req.argv.is_empty() {
                return Err(AgentError::InvalidRequest(
                    "argv must contain at least one element".to_string(),
                ));
            }
            if req.argv[0].is_empty() {
                return Err(AgentError::InvalidRequest(
                    "argv[0] must not be empty".to_string(),
                ));
            }

            let timeout_ms = req.timeout_ms.unwrap_or(self.default_timeout_ms).max(1);
            let max_output_bytes = req
                .max_output_bytes
                .unwrap_or(self.default_max_output_bytes);

            let mut cmd = Command::new(&req.argv[0]);
            cmd.args(&req.argv[1..])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .stdin(if req.stdin.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .kill_on_drop(true);

            if let Some(ref cwd) = req.cwd {
                cmd.current_dir(cwd);
            }
            if !req.env.is_empty() {
                cmd.envs(&req.env);
            }

            let started = Instant::now();
            let mut child = cmd.spawn().map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    AgentError::NotFound(format!("executable not found: {}", req.argv[0]))
                } else {
                    AgentError::Io(e)
                }
            })?;

            if let (Some(mut child_stdin), Some(input_bytes)) = (child.stdin.take(), req.stdin) {
                tokio::spawn(async move {
                    let _ = child_stdin.write_all(&input_bytes).await;
                    let _ = child_stdin.shutdown().await;
                });
            }

            let stdout_pipe = child
                .stdout
                .take()
                .ok_or_else(|| AgentError::Backend("failed to capture child stdout".into()))?;
            let stderr_pipe = child
                .stderr
                .take()
                .ok_or_else(|| AgentError::Backend("failed to capture child stderr".into()))?;

            let stdout_task = tokio::spawn(read_bounded_stream(stdout_pipe, max_output_bytes));
            let stderr_task = tokio::spawn(read_bounded_stream(stderr_pipe, max_output_bytes));

            let (exit_code, timed_out) =
                match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
                    Ok(Ok(status)) => (status.code().unwrap_or(-1), false),
                    Ok(Err(e)) => {
                        let _ = child.kill().await;
                        return Err(AgentError::Io(e));
                    }
                    Err(_) => {
                        // Timeout expired: enforce SIGKILL cleanup.
                        let _ = child.kill().await;
                        (-1, true)
                    }
                };

            let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;

            let drain_grace = if timed_out {
                Duration::from_millis(250)
            } else {
                Duration::from_secs(5)
            };

            let (stdout_bytes, stdout_truncated) =
                match tokio::time::timeout(drain_grace, stdout_task).await {
                    Ok(Ok(Ok(pair))) => pair,
                    _ => (Vec::new(), false),
                };
            let (stderr_bytes, stderr_truncated) =
                match tokio::time::timeout(drain_grace, stderr_task).await {
                    Ok(Ok(Ok(pair))) => pair,
                    _ => (Vec::new(), false),
                };

            Ok(ExecResult {
                id: req.id,
                exit_code,
                stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
                stdout_truncated,
                stderr_truncated,
                duration_ms,
                timed_out,
                transport: self.transport.clone(),
                pq_suite: self.pq_suite.clone(),
            })
        })
    }

    fn read_file(&self, req: FileReadReq) -> BoxFuture<'_, Result<FileReadResp, AgentError>> {
        Box::pin(async move {
            if req.path.is_empty() {
                return Err(AgentError::InvalidRequest("path must not be empty".into()));
            }
            let path = Path::new(&req.path);
            let mut file = tokio::fs::File::open(path).await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    AgentError::NotFound(req.path.clone())
                } else {
                    AgentError::Io(e)
                }
            })?;

            let offset = req.offset.unwrap_or(0);
            let max_bytes = req.max_bytes.unwrap_or(DEFAULT_MAX_READ_BYTES);
            let end_offset = offset.saturating_add(max_bytes as u64);

            let mut hasher = blake3::Hasher::new();
            let mut chunk = vec![0u8; 64 * 1024];
            let mut captured = Vec::with_capacity(max_bytes.min(64 * 1024));
            let mut pos = 0u64;

            loop {
                let n = file.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                let slice = &chunk[..n];
                hasher.update(slice);

                let chunk_start = pos;
                let chunk_end = pos.saturating_add(n as u64);
                if chunk_end > offset && chunk_start < end_offset {
                    let take_start = offset.saturating_sub(chunk_start) as usize;
                    let take_end = (end_offset.min(chunk_end) - chunk_start) as usize;
                    captured.extend_from_slice(&slice[take_start..take_end]);
                }
                pos = chunk_end;
            }

            let total_bytes = pos;
            let bytes_read = captured.len();
            let truncated = total_bytes > offset.saturating_add(bytes_read as u64);
            let blake3_hash = hasher.finalize().to_hex().to_string();

            let (content, is_utf8) = match String::from_utf8(captured) {
                Ok(s) => (s, true),
                Err(err) => (
                    String::from_utf8_lossy(err.as_bytes()).into_owned(),
                    false,
                ),
            };

            Ok(FileReadResp {
                path: req.path,
                content,
                bytes_read,
                total_bytes,
                truncated,
                blake3_hash,
                is_utf8,
            })
        })
    }

    fn write_file(&self, req: FileWriteReq) -> BoxFuture<'_, Result<FileWriteResp, AgentError>> {
        Box::pin(async move {
            if req.path.is_empty() {
                return Err(AgentError::InvalidRequest("path must not be empty".into()));
            }
            let target = PathBuf::from(&req.path);
            let parent = target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));

            if req.create_parents && !parent.exists() {
                tokio::fs::create_dir_all(&parent).await?;
            }

            let previous_hash = match hash_file_blake3(&target).await {
                Ok((h, _)) => Some(h),
                Err(AgentError::NotFound(_)) => None,
                Err(e) => return Err(e),
            };

            if let Some(ref expected) = req.expected_hash {
                if expected.is_empty() {
                    if let Some(ref actual) = previous_hash {
                        return Err(AgentError::HashMismatch {
                            path: req.path,
                            expected: "<absent>".to_string(),
                            actual: actual.clone(),
                        });
                    }
                } else {
                    match previous_hash {
                        Some(ref actual) if actual.eq_ignore_ascii_case(expected) => {}
                        Some(ref actual) => {
                            return Err(AgentError::HashMismatch {
                                path: req.path,
                                expected: expected.clone(),
                                actual: actual.clone(),
                            });
                        }
                        None => {
                            return Err(AgentError::HashMismatch {
                                path: req.path,
                                expected: expected.clone(),
                                actual: "<missing>".to_string(),
                            });
                        }
                    }
                }
            }

            let bytes = req.content.as_bytes();
            let new_hash = blake3::hash(bytes).to_hex().to_string();

            let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let tmp_name = format!(".nsh-cas-{pid}-{seq}-{}.tmp", &new_hash[..8]);
            let tmp_path = parent.join(tmp_name);

            let write_res: Result<(), AgentError> = async {
                let mut tmp_file = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
                    .await?;
                tmp_file.write_all(bytes).await?;
                tmp_file.flush().await?;
                tmp_file.sync_all().await?;
                drop(tmp_file);

                #[cfg(unix)]
                if let Some(mode) = req.mode {
                    use std::os::unix::fs::PermissionsExt;
                    let perms = std::fs::Permissions::from_mode(mode);
                    tokio::fs::set_permissions(&tmp_path, perms).await?;
                }

                tokio::fs::rename(&tmp_path, &target).await?;
                Ok(())
            }
            .await;

            if let Err(err) = write_res {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(err);
            }

            Ok(FileWriteResp {
                path: req.path,
                bytes_written: bytes.len(),
                blake3_hash: new_hash,
                created: previous_hash.is_none(),
                previous_hash,
            })
        })
    }

    fn list_dir(&self, req: ListDirReq) -> BoxFuture<'_, Result<ListDirResp, AgentError>> {
        Box::pin(async move {
            if req.path.is_empty() {
                return Err(AgentError::InvalidRequest("path must not be empty".into()));
            }
            let max_entries = req.max_entries.unwrap_or(DEFAULT_MAX_DIR_ENTRIES);
            let mut rd = tokio::fs::read_dir(&req.path).await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    AgentError::NotFound(req.path.clone())
                } else {
                    AgentError::Io(e)
                }
            })?;

            let mut entries = Vec::new();
            while let Some(entry) = rd.next_entry().await? {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !req.include_hidden && name.starts_with('.') {
                    continue;
                }
                let entry_path = entry.path();
                let meta = tokio::fs::symlink_metadata(&entry_path).await?;
                let ft = meta.file_type();
                let kind = if ft.is_symlink() {
                    EntryKind::Symlink
                } else if ft.is_dir() {
                    EntryKind::Dir
                } else if ft.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Other
                };
                let modified_unix = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());

                entries.push(DirEntryInfo {
                    name,
                    path: entry_path.to_string_lossy().into_owned(),
                    kind,
                    size: meta.len(),
                    readonly: meta.permissions().readonly(),
                    modified_unix,
                });
            }

            entries.sort_by(|a, b| a.name.cmp(&b.name));
            let total_entries = entries.len();
            let truncated = total_entries > max_entries;
            if truncated {
                entries.truncate(max_entries);
            }

            Ok(ListDirResp {
                path: req.path,
                entries,
                total_entries,
                truncated,
            })
        })
    }

    fn session_snapshot(
        &self,
        req: SessionSnapshotReq,
    ) -> BoxFuture<'_, Result<SessionSnapshotResp, AgentError>> {
        Box::pin(async move {
            let guard = self.snapshot_override.read().await;
            if let Some(ref snap) = *guard {
                let mut clean = snap.clone();
                clean.viewport = truncate_lines(&strip_ansi_escapes(&clean.viewport), req.max_lines);
                return Ok(clean);
            }

            let cwd = std::env::current_dir()
                .ok()
                .map(|p| p.to_string_lossy().into_owned());

            Ok(SessionSnapshotResp {
                session_id: req.session_id.unwrap_or_else(|| "local-default".to_string()),
                viewport: String::new(),
                rows: 24,
                cols: 80,
                cursor_row: 0,
                cursor_col: 0,
                cwd,
                osc133_zone: Osc133Zone::Prompt,
                foreground_process: None,
                foreground_running: false,
                last_exit_code: Some(0),
                captured_at_unix: now_unix_secs(),
            })
        })
    }

    fn doctor(&self, req: DoctorReq) -> BoxFuture<'_, Result<DoctorResp, AgentError>> {
        Box::pin(async move {
            Ok(DoctorResp {
                healthy: true,
                transport: self.transport.clone(),
                pq_suite: self.pq_suite.clone(),
                rtt_ms: if req.probe_rtt { Some(0.0) } else { None },
                target: self.target.clone(),
                protocol_version: "nsh-exec-rpc/1".to_string(),
                policy_agent_id: None,
                policy_expires_at_unix: None,
                policy_allow_writes: None,
                policy_allow_port_forward: None,
                notes: vec!["local process backend active".to_string()],
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-agent-exec-rpc-{}-{}-{seq}",
            tag,
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[tokio::test]
    async fn local_exec_splits_stdout_stderr_and_stdin() {
        let backend = LocalProcessBackend::new();
        let req = ExecRequest {
            id: "req-1".into(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "read line; echo \"out:$line\"; echo \"err:$line\" >&2; exit 7".into(),
            ],
            cwd: None,
            env: BTreeMap::new(),
            stdin: Some(b"hello-agent\n".to_vec()),
            timeout_ms: Some(5000),
            max_output_bytes: Some(4096),
        };
        let res = backend.exec(req).await.expect("exec succeeds");
        assert_eq!(res.id, "req-1");
        assert_eq!(res.exit_code, 7);
        assert_eq!(res.stdout, "out:hello-agent\n");
        assert_eq!(res.stderr, "err:hello-agent\n");
        assert!(!res.timed_out);
        assert!(!res.stdout_truncated);
        assert!(!res.stderr_truncated);
    }

    #[tokio::test]
    async fn local_exec_enforces_timeout_and_truncation() {
        let backend = LocalProcessBackend::new();

        // Timeout test
        let timeout_req = ExecRequest {
            id: "req-timeout".into(),
            argv: vec!["/bin/sleep".into(), "10".into()],
            cwd: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: Some(120),
            max_output_bytes: Some(1024),
        };
        let res = backend.exec(timeout_req).await.expect("timeout returns result");
        assert!(res.timed_out);
        assert_eq!(res.exit_code, -1);

        // Truncation test
        let trunc_req = ExecRequest {
            id: "req-trunc".into(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf '0123456789abcdef0123456789abcdef'".into(),
            ],
            cwd: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: Some(5000),
            max_output_bytes: Some(10),
        };
        let res2 = backend.exec(trunc_req).await.expect("trunc exec");
        assert_eq!(res2.stdout, "0123456789");
        assert!(res2.stdout_truncated);
        assert!(!res2.stderr_truncated);
    }

    #[tokio::test]
    async fn atomic_cas_file_read_write_and_list_dir() {
        let dir = unique_test_dir("cas");
        let file_path = dir.join("config.toml");
        let backend = LocalProcessBackend::new();

        // Create-if-absent using expected_hash = Some("")
        let w1 = backend
            .write_file(FileWriteReq {
                path: file_path.to_string_lossy().into_owned(),
                content: "version = 1\n".into(),
                expected_hash: Some(String::new()),
                create_parents: false,
                mode: None,
            })
            .await
            .expect("create-if-absent");
        assert!(w1.created);
        assert!(w1.previous_hash.is_none());

        // Second create-if-absent must fail with HashMismatch
        let err = backend
            .write_file(FileWriteReq {
                path: file_path.to_string_lossy().into_owned(),
                content: "version = 2\n".into(),
                expected_hash: Some(String::new()),
                create_parents: false,
                mode: None,
            })
            .await
            .expect_err("must reject existing file");
        assert!(matches!(err, AgentError::HashMismatch { .. }));

        // Bounded read still returns full-file BLAKE3 hash
        let r1 = backend
            .read_file(FileReadReq {
                path: file_path.to_string_lossy().into_owned(),
                offset: Some(0),
                max_bytes: Some(7),
            })
            .await
            .expect("bounded read");
        assert_eq!(r1.content, "version");
        assert!(r1.truncated);
        assert_eq!(r1.blake3_hash, w1.blake3_hash);

        // CAS update with matching hash succeeds
        let w2 = backend
            .write_file(FileWriteReq {
                path: file_path.to_string_lossy().into_owned(),
                content: "version = 2\n".into(),
                expected_hash: Some(r1.blake3_hash.clone()),
                create_parents: false,
                mode: None,
            })
            .await
            .expect("cas write succeeds");
        assert!(!w2.created);
        assert_eq!(w2.previous_hash.as_deref(), Some(w1.blake3_hash.as_str()));

        // Stale hash fails
        let stale = backend
            .write_file(FileWriteReq {
                path: file_path.to_string_lossy().into_owned(),
                content: "version = 3\n".into(),
                expected_hash: Some(w1.blake3_hash),
                create_parents: false,
                mode: None,
            })
            .await
            .expect_err("stale CAS hash must fail");
        assert!(matches!(stale, AgentError::HashMismatch { .. }));

        // List dir
        std::fs::write(dir.join(".hidden"), "secret").unwrap();
        let list_no_hidden = backend
            .list_dir(ListDirReq {
                path: dir.to_string_lossy().into_owned(),
                include_hidden: false,
                max_entries: None,
            })
            .await
            .expect("list dir");
        assert_eq!(list_no_hidden.entries.len(), 1);
        assert_eq!(list_no_hidden.entries[0].name, "config.toml");
        assert_eq!(list_no_hidden.entries[0].kind, EntryKind::File);

        let list_with_hidden = backend
            .list_dir(ListDirReq {
                path: dir.to_string_lossy().into_owned(),
                include_hidden: true,
                max_entries: None,
            })
            .await
            .expect("list dir hidden");
        assert_eq!(list_with_hidden.entries.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn strip_ansi_produces_clean_viewport() {
        let dirty = "\x1b]133;A\x07\x1b[1;32muser@host\x1b[0m:~$ ls\r\nfile.rs\r\n";
        assert_eq!(strip_ansi_escapes(dirty), "user@host:~$ ls\nfile.rs\n");

        let backend = LocalProcessBackend::new();
        backend
            .set_session_snapshot(Some(SessionSnapshotResp {
                session_id: "sess-42".into(),
                viewport: "\x1b[31mline1\x1b[0m\n\x1b[32mline2\x1b[0m\n\x1b[33mline3\x1b[0m".into(),
                rows: 24,
                cols: 80,
                cursor_row: 2,
                cursor_col: 5,
                cwd: Some("/workspace".into()),
                osc133_zone: Osc133Zone::Output,
                foreground_process: Some("cargo".into()),
                foreground_running: true,
                last_exit_code: None,
                captured_at_unix: 1_700_000_000,
            }))
            .await;

        let snap = backend
            .session_snapshot(SessionSnapshotReq {
                session_id: None,
                max_lines: Some(2),
            })
            .await
            .expect("snapshot");
        assert_eq!(snap.viewport, "line2\nline3");
        assert_eq!(snap.osc133_zone, Osc133Zone::Output);
        assert!(snap.foreground_running);
    }
}
