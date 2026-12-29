//! 1-Line Local Self-Update & Parallel Remote Fleet Rollout (`nsh update`).
//!
//! Manages persistent state in `~/.nsh/`:
//! - `~/.nsh/source_dir` — path to the local NSH source checkout (written by `install.sh`)
//! - `~/.nsh/servers` — JSONL registry of servers installed via `nsh install-server` / `nsh update`
//!
//! Provides:
//! - Atomic, running-binary-safe local binary replacement (`atomic_install_binary`)
//! - Local self-update from `--from-url` / `NSH_UPDATE_URL` (with strict `BLAKE3SUMS`
//!   fail-closed verification) or from a local git/cargo source checkout
//! - Fast, SHA-256-checked remote server and parallel `--all` fleet rollouts with
//!   zero-byte skip when already up to date and `KillMode=process` `nshd.service` restarts.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::{Mutex, OnceCell, Semaphore};

use crate::auto_connect::{
    build_ssh_base_args, default_known_hosts_path, locate_local_nshd, normalize_arch, normalize_os,
};
use crate::client::{TargetOverrides, TargetSpec};

/// Default parallelism for `nsh update --all` / multi-host rollouts.
pub const DEFAULT_FLEET_CONCURRENCY: usize = 4;

// ============================================================================
// 1. Hashing & State File Helpers (`~/.nsh/source_dir`, `~/.nsh/servers`)
// ============================================================================

/// Compute lowercase hex BLAKE3 digest of `bytes`.
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Compute lowercase hex SHA-256 digest of `bytes` using `aws_lc_rs`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

/// Return a compact 12-character hex prefix suitable for terminal summaries.
pub fn short_hash(hex_str: &str) -> &str {
    &hex_str[..hex_str.len().min(12)]
}

/// Default NSH user state directory (`~/.nsh`).
pub fn default_nsh_state_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(".nsh")
}

/// Default path for the saved NSH source checkout pointer (`~/.nsh/source_dir`).
pub fn default_source_dir_path() -> PathBuf {
    default_nsh_state_dir().join("source_dir")
}

/// Default path for the persistent managed-servers registry (`~/.nsh/servers`).
pub fn default_servers_path() -> PathBuf {
    default_nsh_state_dir().join("servers")
}

/// Default local release cache directory (`~/.nsh/release-cache`).
pub fn default_release_cache_dir() -> PathBuf {
    default_nsh_state_dir().join("release-cache")
}

/// Load the saved NSH source checkout path from `~/.nsh/source_dir`.
pub fn load_source_dir() -> Option<PathBuf> {
    load_source_dir_from(&default_source_dir_path())
}

/// Load the saved NSH source checkout path from an explicit file path.
pub fn load_source_dir_from(path: &Path) -> Option<PathBuf> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        return Some(PathBuf::from(trimmed));
    }
    None
}

/// Save the NSH source checkout path to `~/.nsh/source_dir` atomically.
pub fn save_source_dir(dir: &Path) -> Result<()> {
    save_source_dir_to(&default_source_dir_path(), dir)
}

/// Save the NSH source checkout path to an explicit file path atomically.
pub fn save_source_dir_to(path: &Path, dir: &Path) -> Result<()> {
    let raw = dir.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("source_dir path must not be empty");
    }
    let content = format!("{trimmed}\n");
    write_private_file_atomic(path, content.as_bytes())
        .with_context(|| format!("save source_dir to {}", path.display()))
}

/// Persistent managed server entry stored in `~/.nsh/servers` (JSONL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedServer {
    /// Target host string (`host`, `user@host`, or `~/.ssh/config` alias).
    pub host: String,
    /// Whether `nshd` was installed system-wide in `/usr/local/bin`.
    #[serde(default)]
    pub system: bool,
    /// Optional explicit `-F` OpenSSH config path used when managing this host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_config: Option<PathBuf>,
    /// Unix timestamp (seconds) of the last successful install or update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_unix: Option<u64>,
}

impl ManagedServer {
    /// Construct a new [`ManagedServer`] record stamped with the current Unix timestamp.
    pub fn new(host: impl Into<String>, system: bool, ssh_config: Option<PathBuf>) -> Self {
        Self {
            host: host.into(),
            system,
            ssh_config,
            last_updated_unix: Some(now_unix_secs()),
        }
    }
}

/// Record or update a managed server in `~/.nsh/servers` atomically.
pub fn record_managed_server(entry: &ManagedServer) -> Result<()> {
    record_managed_server_to(&default_servers_path(), entry)
}

/// Record or update a managed server in an explicit registry file atomically.
pub fn record_managed_server_to(path: &Path, entry: &ManagedServer) -> Result<()> {
    let trimmed_host = entry.host.trim();
    if trimmed_host.is_empty() {
        bail!("managed server host must not be empty");
    }
    let mut normalized_entry = entry.clone();
    normalized_entry.host = trimmed_host.to_owned();
    let target_key = normalize_server_key(&normalized_entry.host);

    let mut existing = load_managed_servers_from(path)?;
    let mut replaced = false;
    for item in &mut existing {
        if normalize_server_key(&item.host) == target_key {
            *item = normalized_entry.clone();
            replaced = true;
            break;
        }
    }
    if !replaced {
        existing.push(normalized_entry);
    }

    let mut out = String::new();
    for item in &existing {
        let line = serde_json::to_string(item).context("serialize ManagedServer entry")?;
        out.push_str(&line);
        out.push('\n');
    }

    write_private_file_atomic(path, out.as_bytes())
        .with_context(|| format!("write managed servers registry {}", path.display()))
}

/// Load managed servers from `~/.nsh/servers`.
pub fn load_managed_servers() -> Result<Vec<ManagedServer>> {
    load_managed_servers_from(&default_servers_path())
}

/// Load and deduplicate managed servers from an explicit registry file.
///
/// Accepts JSONL records (the canonical write format) as well as simple
/// `host [system=true|false] [ssh_config=PATH]` lines for manual editing.
pub fn load_managed_servers_from(path: &Path) -> Result<Vec<ManagedServer>> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("read managed servers registry {}", path.display()));
        }
    };

    let mut entries: Vec<ManagedServer> = Vec::new();
    let mut index_by_key: HashMap<String, usize> = HashMap::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(parsed) = parse_managed_server_line(trimmed) else {
            continue;
        };
        let key = normalize_server_key(&parsed.host);
        if key.is_empty() {
            continue;
        }
        if let Some(&idx) = index_by_key.get(&key) {
            entries[idx] = parsed;
        } else {
            index_by_key.insert(key, entries.len());
            entries.push(parsed);
        }
    }

    Ok(entries)
}

/// Load all fleet targets by merging `~/.nsh/servers` with any additional hosts discovered
/// in `~/.nsh/known_hosts`.
pub fn load_fleet_servers() -> Result<Vec<ManagedServer>> {
    load_fleet_servers_from(&default_servers_path(), &default_known_hosts_path())
}

/// Load and merge managed servers from explicit `servers` and `known_hosts` file paths.
///
/// Entries in `servers_path` take precedence (preserving `user@`, `system`, and `ssh_config`
/// metadata). Any additional host present in `known_hosts_path` whose hostname is not already
/// covered by an entry in `servers_path` is appended as a default user-mode target.
pub fn load_fleet_servers_from(
    servers_path: &Path,
    known_hosts_path: &Path,
) -> Result<Vec<ManagedServer>> {
    let mut fleet = load_managed_servers_from(servers_path)?;
    let mut covered_keys: HashSet<String> = HashSet::new();
    let mut covered_hosts: HashSet<String> = HashSet::new();

    for entry in &fleet {
        covered_keys.insert(normalize_server_key(&entry.host));
        covered_hosts.insert(extract_hostname_lower(&entry.host));
    }

    if let Ok(kh_content) = fs::read_to_string(known_hosts_path) {
        for line in kh_content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some(host_token) = trimmed.split_whitespace().next() else {
                continue;
            };
            let key = normalize_server_key(host_token);
            let hostname = extract_hostname_lower(host_token);
            if key.is_empty() || covered_keys.contains(&key) || covered_hosts.contains(&hostname) {
                continue;
            }
            covered_keys.insert(key);
            covered_hosts.insert(hostname);
            fleet.push(ManagedServer {
                host: host_token.to_owned(),
                system: false,
                ssh_config: None,
                last_updated_unix: None,
            });
        }
    }

    Ok(fleet)
}

fn parse_managed_server_line(trimmed: &str) -> Option<ManagedServer> {
    if trimmed.starts_with('{') {
        let mut parsed: ManagedServer = serde_json::from_str(trimmed).ok()?;
        parsed.host = parsed.host.trim().to_owned();
        if parsed.host.is_empty() {
            return None;
        }
        return Some(parsed);
    }

    // Fallback line-based parser: `<host> [system=true|false] [ssh_config=<path>]`
    let mut parts = trimmed.split_whitespace();
    let host = parts.next()?.trim().to_owned();
    if host.is_empty() {
        return None;
    }
    let mut system = false;
    let mut ssh_config = None;
    for token in parts {
        if let Some(val) = token.strip_prefix("system=") {
            system = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
        } else if let Some(val) = token.strip_prefix("ssh_config=")
            && !val.is_empty()
            && val != "none"
            && val != "-"
        {
            ssh_config = Some(PathBuf::from(val));
        }
    }
    Some(ManagedServer {
        host,
        system,
        ssh_config,
        last_updated_unix: None,
    })
}

fn normalize_server_key(host: &str) -> String {
    let trimmed = host.trim();
    if let Some((user, hostname)) = trimmed.rsplit_once('@') {
        format!("{user}@{}", hostname.to_ascii_lowercase())
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn extract_hostname_lower(host: &str) -> String {
    let trimmed = host.trim();
    let hostname = trimmed.rsplit_once('@').map(|(_, h)| h).unwrap_or(trimmed);
    hostname.to_ascii_lowercase()
}

fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(
        ".{file_name}.nsh-tmp-{}-{}",
        std::process::id(),
        random_hex_8()
    ));

    let write_res = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("create temp file {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(bytes)
            .with_context(|| format!("write temp file {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("sync temp file {}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("atomically rename into {}", path.display()));
    }

    Ok(())
}

fn random_hex_8() -> String {
    let mut buf = [0u8; 4];
    if aws_lc_rs::rand::fill(&mut buf).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        buf = nanos.to_be_bytes();
    }
    hex::encode(buf)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// 2. Atomic Binary Swap (`atomic_install_binary`)
// ============================================================================

/// Outcome of an atomic local binary installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// Existing destination binary already matched `src_bytes` (no filesystem write occurred).
    AlreadyUpToDate { blake3_hex: String },
    /// Destination binary was atomically installed or replaced.
    Updated {
        old_hash: Option<String>,
        new_hash: String,
    },
}

/// Atomically install `src_bytes` to `dst_path` with `0755` permissions on Unix.
///
/// - If `dst_path` already exists with an identical BLAKE3 digest, returns
///   [`InstallOutcome::AlreadyUpToDate`] without modifying the filesystem.
/// - Otherwise writes to a sibling temporary file `.dst_name.nsh-update-<pid>-<rand>`,
///   applies `0755`, calls `sync_all`, and atomically `rename(2)`s over `dst_path`
///   (safe even while an older `nsh`/`nshd` binary is currently executing).
pub fn atomic_install_binary(src_bytes: &[u8], dst_path: &Path) -> Result<InstallOutcome> {
    let new_hash = blake3_hex(src_bytes);

    let old_hash = match fs::read(dst_path) {
        Ok(existing_bytes) => {
            let existing_hash = blake3_hex(&existing_bytes);
            if existing_hash == new_hash {
                return Ok(InstallOutcome::AlreadyUpToDate {
                    blake3_hex: new_hash,
                });
            }
            Some(existing_hash)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(err)
                .with_context(|| format!("read existing binary at {}", dst_path.display()));
        }
    };

    let parent = dst_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("create install directory {}", parent.display()))?;

    let dst_name = dst_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid destination binary path '{}'", dst_path.display()))?;

    let tmp_path = parent.join(format!(
        ".{dst_name}.nsh-update-{}-{}",
        std::process::id(),
        random_hex_8()
    ));

    let write_result = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("create staging binary {}", tmp_path.display()))?;
        f.write_all(src_bytes)
            .with_context(|| format!("write staging binary {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o755))
                .with_context(|| format!("chmod 0755 {}", tmp_path.display()))?;
        }
        f.sync_all()
            .with_context(|| format!("fsync staging binary {}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, dst_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "atomically replace {} with {}",
                dst_path.display(),
                tmp_path.display()
            )
        });
    }

    Ok(InstallOutcome::Updated { old_hash, new_hash })
}

// ============================================================================
// 3. BLAKE3SUMS Manifest Parsing & Fail-Closed Verification
// ============================================================================

/// Parse a `BLAKE3SUMS` manifest into a map of `artifact_name -> lowercase_blake3_hex`.
pub fn parse_blake3sums(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        if hash_raw.len() != 64 || !hash_raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let name = name_raw
            .trim()
            .trim_start_matches('*')
            .trim_start_matches("./");
        if name.is_empty() {
            continue;
        }
        map.insert(name.to_owned(), hash_raw.to_ascii_lowercase());
    }
    map
}

/// Verify `bytes` against the expected BLAKE3 entry for `artifact_name` in `sums_content`.
///
/// Fails closed if `artifact_name` is absent from `BLAKE3SUMS` or if the digest mismatches.
pub fn verify_blake3_against_sums(
    sums_content: &str,
    artifact_name: &str,
    bytes: &[u8],
) -> Result<String> {
    let sums = parse_blake3sums(sums_content);
    let expected = sums.get(artifact_name).ok_or_else(|| {
        anyhow!("BLAKE3SUMS does not contain an entry for '{artifact_name}' (refusing unverified binary)")
    })?;
    let actual = blake3_hex(bytes);
    if actual != *expected {
        bail!(
            "BLAKE3 checksum mismatch for '{artifact_name}': expected {expected}, got {actual}"
        );
    }
    Ok(actual)
}

// ============================================================================
// 4. Local Self-Update (`update_local`)
// ============================================================================

/// Options controlling local self-update (`nsh update`).
#[derive(Debug, Clone, Default)]
pub struct LocalUpdateOpts {
    /// Override target installation directory (default: writable `current_exe().parent()`, else `~/.local/bin`).
    pub prefix: Option<PathBuf>,
    /// Override local NSH source checkout directory (default: `~/.nsh/source_dir` or current dir).
    pub source_dir: Option<PathBuf>,
    /// Base URL serving `nsh-<os>-<arch>`, `nshd-<os>-<arch>`, and `BLAKE3SUMS` (overrides `NSH_UPDATE_URL`).
    pub from_url: Option<String>,
    /// Skip `git pull --ff-only` before building from source.
    pub no_pull: bool,
    /// Preview actions without building, downloading, or writing files.
    pub dry_run: bool,
}

/// Summary report returned by [`update_local`].
#[derive(Debug, Clone)]
pub struct LocalUpdateReport {
    pub install_dir: PathBuf,
    pub source_description: String,
    pub nsh_outcome: Option<InstallOutcome>,
    pub nshd_outcome: Option<InstallOutcome>,
    pub service_restarted: bool,
    pub dry_run: bool,
}

/// Determine the local binary installation directory:
/// 1. `prefix` if explicitly provided,
/// 2. Parent directory of `std::env::current_exe()` if writable,
/// 3. `~/.local/bin`.
pub fn resolve_local_install_dir(prefix: Option<&Path>) -> PathBuf {
    if let Some(p) = prefix {
        return p.to_path_buf();
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
        && is_dir_writable(parent)
    {
        return parent.to_path_buf();
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(".local")
        .join("bin")
}

fn is_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        nix::unistd::access(dir, nix::unistd::AccessFlags::W_OK).is_ok()
    }
    #[cfg(not(unix))]
    {
        fs::metadata(dir)
            .map(|m| !m.permissions().readonly())
            .unwrap_or(false)
    }
}

fn is_nsh_source_checkout(dir: &Path) -> bool {
    let cargo_toml = dir.join("Cargo.toml");
    fs::read_to_string(cargo_toml)
        .map(|s| s.contains("crates/nsh-cli"))
        .unwrap_or(false)
}

fn resolve_source_checkout(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        if !dir.is_dir() {
            bail!("specified --source '{}' does not exist or is not a directory", dir.display());
        }
        if !dir.join("Cargo.toml").is_file() {
            bail!("specified --source '{}' does not contain Cargo.toml", dir.display());
        }
        return Ok(dir.to_path_buf());
    }

    if let Some(saved) = load_source_dir()
        && saved.join("Cargo.toml").is_file()
    {
        return Ok(saved);
    }

    if let Ok(cwd) = std::env::current_dir()
        && is_nsh_source_checkout(&cwd)
    {
        return Ok(cwd);
    }

    bail!(
        "could not locate NSH source checkout (checked ~/.nsh/source_dir and current directory); \
         re-run ./install.sh, pass --source <DIR>, or use --from-url <URL> / NSH_UPDATE_URL"
    )
}

/// Default GitHub Releases base URL used when no local source checkout or custom URL is set.
pub const DEFAULT_RELEASE_URL: &str = "https://github.com/CIYAhq/nsh/releases/latest/download";

/// Prebuilt release platform suffixes published in `BLAKE3SUMS` and GitHub Releases.
pub const SUPPORTED_RELEASE_PLATFORMS: &[&str] = &[
    "linux-x86_64",
    "linux-aarch64",
    "macos-aarch64",
    "macos-x86_64",
];

/// Compute the normalized release artifact platform suffix (e.g. `"linux-x86_64"`,
/// `"linux-aarch64"`, `"macos-aarch64"`, `"macos-x86_64"`) from raw OS and arch names.
pub fn platform_artifact_suffix(raw_os: &str, raw_arch: &str) -> Result<String> {
    let os = normalize_os(raw_os);
    let arch = normalize_arch(raw_arch);
    if !is_safe_platform_token(&os) || !is_safe_platform_token(&arch) {
        bail!("invalid target platform '{raw_os}/{raw_arch}'");
    }
    Ok(format!("{os}-{arch}"))
}

/// Perform a local self-update of `nsh` and `nshd`.
pub async fn update_local(opts: &LocalUpdateOpts) -> Result<LocalUpdateReport> {
    let install_dir = resolve_local_install_dir(opts.prefix.as_deref());

    let effective_url = opts
        .from_url
        .clone()
        .or_else(|| {
            std::env::var("NSH_UPDATE_URL")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        });

    if let Some(base_url) = effective_url {
        return update_local_from_url(&base_url, &install_dir, opts.dry_run).await;
    }

    if let Some(explicit_source) = opts.source_dir.as_deref() {
        let source_dir = resolve_source_checkout(Some(explicit_source))?;
        return update_local_from_source(&source_dir, &install_dir, opts.no_pull, opts.dry_run)
            .await;
    }

    if let Ok(source_dir) = resolve_source_checkout(None) {
        return update_local_from_source(&source_dir, &install_dir, opts.no_pull, opts.dry_run)
            .await;
    }

    update_local_from_url(DEFAULT_RELEASE_URL, &install_dir, opts.dry_run).await
}

async fn update_local_from_url(
    base_url: &str,
    install_dir: &Path,
    dry_run: bool,
) -> Result<LocalUpdateReport> {
    let trimmed = base_url.trim_end_matches('/');
    let os = normalize_os(std::env::consts::OS);
    let arch = normalize_arch(std::env::consts::ARCH);
    let suffix = platform_artifact_suffix(&os, &arch)?;
    let nsh_artifact = format!("nsh-{suffix}");
    let nshd_artifact = format!("nshd-{suffix}");
    let source_description = format!("release URL {trimmed} ({os}/{arch})");

    if dry_run {
        println!(
            "[dry-run] Would fetch BLAKE3SUMS, {nsh_artifact}, and {nshd_artifact} from {trimmed}"
        );
        println!(
            "[dry-run] Would verify exact BLAKE3 digests and atomically install into {}",
            install_dir.display()
        );
        return Ok(LocalUpdateReport {
            install_dir: install_dir.to_path_buf(),
            source_description,
            nsh_outcome: None,
            nshd_outcome: None,
            service_restarted: false,
            dry_run: true,
        });
    }

    let sums_url = format!("{trimmed}/BLAKE3SUMS");
    let sums_bytes = curl_fetch_bytes(&sums_url)
        .await
        .with_context(|| format!("fetch BLAKE3SUMS from {sums_url}"))?;
    let sums_str = String::from_utf8(sums_bytes).context("BLAKE3SUMS is not valid UTF-8")?;

    let nsh_url = format!("{trimmed}/{nsh_artifact}");
    let nshd_url = format!("{trimmed}/{nshd_artifact}");
    let nsh_bytes = curl_fetch_bytes(&nsh_url)
        .await
        .with_context(|| format!("fetch {nsh_artifact} from {nsh_url}"))?;
    let nshd_bytes = curl_fetch_bytes(&nshd_url)
        .await
        .with_context(|| format!("fetch {nshd_artifact} from {nshd_url}"))?;

    // Fail-closed BLAKE3 verification BEFORE installing either binary.
    verify_blake3_against_sums(&sums_str, &nsh_artifact, &nsh_bytes)?;
    verify_blake3_against_sums(&sums_str, &nshd_artifact, &nshd_bytes)?;

    let nsh_outcome = atomic_install_binary(&nsh_bytes, &install_dir.join("nsh"))?;
    let nshd_outcome = atomic_install_binary(&nshd_bytes, &install_dir.join("nshd"))?;

    let service_restarted = if matches!(nshd_outcome, InstallOutcome::Updated { .. }) {
        restart_local_nshd_if_active().await
    } else {
        false
    };

    Ok(LocalUpdateReport {
        install_dir: install_dir.to_path_buf(),
        source_description,
        nsh_outcome: Some(nsh_outcome),
        nshd_outcome: Some(nshd_outcome),
        service_restarted,
        dry_run: false,
    })
}

async fn update_local_from_source(
    source_dir: &Path,
    install_dir: &Path,
    no_pull: bool,
    dry_run: bool,
) -> Result<LocalUpdateReport> {
    let source_description = format!("source checkout {}", source_dir.display());
    let has_git = source_dir.join(".git").exists();

    if dry_run {
        if has_git && !no_pull {
            println!(
                "[dry-run] Would run: git -C {} pull --ff-only",
                source_dir.display()
            );
        }
        println!(
            "[dry-run] Would run: cargo build --release --workspace (in {})",
            source_dir.display()
        );
        println!(
            "[dry-run] Would atomically install nsh and nshd into {}",
            install_dir.display()
        );
        return Ok(LocalUpdateReport {
            install_dir: install_dir.to_path_buf(),
            source_description,
            nsh_outcome: None,
            nshd_outcome: None,
            service_restarted: false,
            dry_run: true,
        });
    }

    if has_git && !no_pull {
        match Command::new("git")
            .arg("-C")
            .arg(source_dir)
            .args(["pull", "--ff-only"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
        {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let reason = stderr.lines().next().unwrap_or("pull failed").trim();
                eprintln!(
                    "nsh update: warning: git pull --ff-only skipped ({reason}); building local working tree"
                );
            }
            Err(err) => {
                eprintln!(
                    "nsh update: warning: could not invoke git ({err}); building local working tree"
                );
            }
        }
    }

    let build_status = Command::new("cargo")
        .args(["build", "--release", "--workspace"])
        .current_dir(source_dir)
        .stdin(Stdio::null())
        .status()
        .await
        .context("execute cargo build --release --workspace")?;

    if !build_status.success() {
        bail!(
            "cargo build --release --workspace failed in {} (status={:?})",
            source_dir.display(),
            build_status.code()
        );
    }

    let built_nsh = source_dir.join("target").join("release").join("nsh");
    let built_nshd = source_dir.join("target").join("release").join("nshd");
    let nsh_bytes = fs::read(&built_nsh)
        .with_context(|| format!("read built nsh binary at {}", built_nsh.display()))?;
    let nshd_bytes = fs::read(&built_nshd)
        .with_context(|| format!("read built nshd binary at {}", built_nshd.display()))?;

    let nsh_outcome = atomic_install_binary(&nsh_bytes, &install_dir.join("nsh"))?;
    let nshd_outcome = atomic_install_binary(&nshd_bytes, &install_dir.join("nshd"))?;

    let service_restarted = if matches!(nshd_outcome, InstallOutcome::Updated { .. }) {
        restart_local_nshd_if_active().await
    } else {
        false
    };

    Ok(LocalUpdateReport {
        install_dir: install_dir.to_path_buf(),
        source_description,
        nsh_outcome: Some(nsh_outcome),
        nshd_outcome: Some(nshd_outcome),
        service_restarted,
        dry_run: false,
    })
}

async fn curl_fetch_bytes(url: &str) -> Result<Vec<u8>> {
    let out = Command::new("curl")
        .args(["-fsSL", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("spawn curl for {url}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "curl failed for {url} (status={:?}): {}",
            out.status.code(),
            stderr.trim()
        );
    }
    Ok(out.stdout)
}

async fn restart_local_nshd_if_active() -> bool {
    let active = Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "nshd.service"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);

    if !active {
        return false;
    }

    match Command::new("systemctl")
        .args(["--user", "restart", "nshd.service"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            eprintln!(
                "nsh update: warning: failed to restart local nshd.service: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            false
        }
        Err(err) => {
            eprintln!("nsh update: warning: could not restart local nshd.service: {err}");
            false
        }
    }
}

// ============================================================================
// 4b. Cross-Platform Binary Resolver (`resolve_binaries_for_platform`)
// ============================================================================

/// Platform-matched `nshd` (and optional `nsh`) binaries with verified BLAKE3 and SHA-256 digests.
#[derive(Debug, Clone)]
pub struct ResolvedPlatformBinaries {
    pub os: String,
    pub arch: String,
    pub nshd_bytes: Vec<u8>,
    pub nshd_blake3: String,
    pub nshd_sha256: String,
    pub nsh_bytes: Option<Vec<u8>>,
    pub nsh_blake3: Option<String>,
    pub nsh_sha256: Option<String>,
    pub source_description: String,
}

fn is_safe_platform_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Resolve verified `nshd` (and optional `nsh`) binaries matching `(target_os, target_arch)`:
/// - If `explicit_local_nshd` is `Some(path)`, loads it directly (plus sibling `nsh` if present),
///   warning if `(target_os, target_arch) != (local_os, local_arch)`.
/// - Else if `(target_os, target_arch) == (local_os, local_arch)` and `release_base_url` is `None`,
///   loads the local `nshd` (+ sibling `nsh`) directly with zero network access.
/// - Else (cross-platform deployment or explicit `release_base_url`), fetches `BLAKE3SUMS` from
///   `release_base_url` -> `NSH_UPDATE_URL` -> [`DEFAULT_RELEASE_URL`], reuses matching binaries
///   from `~/.nsh/release-cache/{os}-{arch}/`, or downloads, strictly verifies BLAKE3 (fail closed),
///   and atomically caches them.
pub async fn resolve_binaries_for_platform(
    target_os: &str,
    target_arch: &str,
    explicit_local_nshd: Option<&Path>,
    release_base_url: Option<&str>,
) -> Result<ResolvedPlatformBinaries> {
    resolve_binaries_for_platform_with_options(
        target_os,
        target_arch,
        explicit_local_nshd,
        None,
        release_base_url,
        &default_release_cache_dir(),
    )
    .await
}

/// Configurable core of [`resolve_binaries_for_platform`] accepting an optional preferred local
/// binary directory (e.g., from a fresh `nsh update` build) and explicit release cache root.
pub async fn resolve_binaries_for_platform_with_options(
    target_os: &str,
    target_arch: &str,
    explicit_local_nshd: Option<&Path>,
    preferred_local_dir: Option<&Path>,
    release_base_url: Option<&str>,
    cache_root: &Path,
) -> Result<ResolvedPlatformBinaries> {
    let os = normalize_os(target_os);
    let arch = normalize_arch(target_arch);
    if !is_safe_platform_token(&os) || !is_safe_platform_token(&arch) {
        bail!("invalid target platform '{target_os}/{target_arch}'");
    }

    let local_os = normalize_os(std::env::consts::OS);
    let local_arch = normalize_arch(std::env::consts::ARCH);
    let effective_explicit_url = release_base_url.map(str::trim).filter(|s| !s.is_empty());

    // 1. Explicit `--binary /path/to/nshd` override.
    if let Some(path) = explicit_local_nshd {
        if !path.is_file() {
            bail!("specified --binary '{}' does not exist", path.display());
        }
        if os != local_os || arch != local_arch {
            eprintln!(
                "nsh: warning: --binary '{}' overrides platform check (local {local_os}/{local_arch}, target {os}/{arch})",
                path.display()
            );
        }
        return load_resolved_from_local_paths(
            &os,
            &arch,
            path,
            path.parent()
                .map(|d| d.join("nsh"))
                .filter(|p| p.is_file())
                .as_deref(),
            format!("local --binary {} ({os}/{arch})", path.display()),
        );
    }

    // 2. Same platform and no explicit release URL -> fast local load, zero internet needed.
    if os == local_os && arch == local_arch && effective_explicit_url.is_none() {
        let nshd_path = preferred_local_dir
            .map(|d| d.join("nshd"))
            .filter(|p| p.is_file())
            .or_else(locate_local_nshd)
            .ok_or_else(|| {
                anyhow!(
                    "could not locate local nshd binary for {os}/{arch}; \
                     run ./install.sh, pass --binary /path/to/nshd, or pass --from-url <URL>"
                )
            })?;

        let nsh_path = preferred_local_dir
            .map(|d| d.join("nsh"))
            .filter(|p| p.is_file())
            .or_else(|| {
                nshd_path
                    .parent()
                    .map(|d| d.join("nsh"))
                    .filter(|p| p.is_file())
            });

        let desc = format!("local {} ({os}/{arch})", nshd_path.display());
        return load_resolved_from_local_paths(&os, &arch, &nshd_path, nsh_path.as_deref(), desc);
    }

    // 3. Cross-platform deployment OR explicit release URL.
    let base_url = effective_explicit_url
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("NSH_UPDATE_URL")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_RELEASE_URL.to_owned());
    let trimmed = base_url.trim_end_matches('/');

    let sums_url = format!("{trimmed}/BLAKE3SUMS");
    let sums_bytes = curl_fetch_bytes(&sums_url)
        .await
        .with_context(|| format!("fetch BLAKE3SUMS from {sums_url}"))?;
    let sums_str = String::from_utf8(sums_bytes).context("BLAKE3SUMS is not valid UTF-8")?;
    let sums = parse_blake3sums(&sums_str);

    let suffix = platform_artifact_suffix(&os, &arch)?;
    let nshd_artifact = format!("nshd-{suffix}");
    let nsh_artifact = format!("nsh-{suffix}");

    let expected_nshd_b3 = sums.get(&nshd_artifact).ok_or_else(|| {
        anyhow!(
            "BLAKE3SUMS at {sums_url} does not contain an entry for '{nshd_artifact}' \
             (platform {os}/{arch} unsupported or unverified)"
        )
    })?;

    let platform_cache_dir = cache_root.join(format!("{os}-{arch}"));
    let (nshd_bytes, nshd_blake3, nshd_from_cache) = fetch_or_load_cached_artifact(
        trimmed,
        &sums_str,
        &nshd_artifact,
        expected_nshd_b3,
        &platform_cache_dir.join("nshd"),
    )
    .await?;
    let nshd_sha256 = sha256_hex(&nshd_bytes);

    let (nsh_bytes, nsh_blake3, nsh_sha256, nsh_from_cache) =
        if let Some(expected_nsh_b3) = sums.get(&nsh_artifact) {
            let (bytes, b3, cached) = fetch_or_load_cached_artifact(
                trimmed,
                &sums_str,
                &nsh_artifact,
                expected_nsh_b3,
                &platform_cache_dir.join("nsh"),
            )
            .await?;
            let s256 = sha256_hex(&bytes);
            (Some(bytes), Some(b3), Some(s256), cached)
        } else {
            (None, None, None, true)
        };

    let source_description = if nshd_from_cache && nsh_from_cache {
        format!("release cache {trimmed} ({os}/{arch})")
    } else {
        format!("release URL {trimmed} ({os}/{arch})")
    };

    Ok(ResolvedPlatformBinaries {
        os,
        arch,
        nshd_bytes,
        nshd_blake3,
        nshd_sha256,
        nsh_bytes,
        nsh_blake3,
        nsh_sha256,
        source_description,
    })
}

fn load_resolved_from_local_paths(
    os: &str,
    arch: &str,
    nshd_path: &Path,
    nsh_path: Option<&Path>,
    source_description: String,
) -> Result<ResolvedPlatformBinaries> {
    let nshd_bytes = fs::read(nshd_path)
        .with_context(|| format!("read local nshd binary {}", nshd_path.display()))?;
    let nshd_blake3 = blake3_hex(&nshd_bytes);
    let nshd_sha256 = sha256_hex(&nshd_bytes);

    let (nsh_bytes, nsh_blake3, nsh_sha256) = match nsh_path {
        Some(path) => {
            let bytes = fs::read(path)
                .with_context(|| format!("read local nsh binary {}", path.display()))?;
            let b3 = blake3_hex(&bytes);
            let s256 = sha256_hex(&bytes);
            (Some(bytes), Some(b3), Some(s256))
        }
        None => (None, None, None),
    };

    Ok(ResolvedPlatformBinaries {
        os: os.to_owned(),
        arch: arch.to_owned(),
        nshd_bytes,
        nshd_blake3,
        nshd_sha256,
        nsh_bytes,
        nsh_blake3,
        nsh_sha256,
        source_description,
    })
}

async fn fetch_or_load_cached_artifact(
    base_url_trimmed: &str,
    sums_str: &str,
    artifact_name: &str,
    expected_blake3: &str,
    cache_path: &Path,
) -> Result<(Vec<u8>, String, bool)> {
    if cache_path.is_file()
        && let Ok(cached_bytes) = fs::read(cache_path)
        && blake3_hex(&cached_bytes) == expected_blake3
    {
        return Ok((cached_bytes, expected_blake3.to_owned(), true));
    }

    let url = format!("{base_url_trimmed}/{artifact_name}");
    let bytes = curl_fetch_bytes(&url)
        .await
        .with_context(|| format!("fetch {artifact_name} from {url}"))?;

    // Fail closed on missing entry or BLAKE3 mismatch before caching or using bytes.
    let verified_b3 = verify_blake3_against_sums(sums_str, artifact_name, &bytes)?;

    atomic_install_binary(&bytes, cache_path).with_context(|| {
        format!(
            "cache verified {artifact_name} at {}",
            cache_path.display()
        )
    })?;

    Ok((bytes, verified_b3, false))
}

// ============================================================================
// 5. Remote Server & Parallel Fleet Rollout (`update_remote_server`, `update_fleet`)
// ============================================================================

/// Options controlling remote server and `--all` fleet rollouts.
#[derive(Debug, Clone)]
pub struct RemoteUpdateOpts {
    /// Alternate `-F` OpenSSH configuration file.
    pub ssh_config: Option<PathBuf>,
    /// Install remote binaries into `/usr/local/bin` via `sudo`.
    pub system: bool,
    /// Check remote status and print planned changes without uploading or restarting.
    pub dry_run: bool,
    /// Maximum number of hosts to roll out concurrently (defaults to 4).
    pub concurrency: usize,
    /// Optional directory containing freshly installed local `nshd` / `nsh` binaries.
    pub binary_dir: Option<PathBuf>,
    /// Optional base URL serving release binaries + `BLAKE3SUMS` (overrides `NSH_UPDATE_URL`).
    pub from_url: Option<String>,
}

impl Default for RemoteUpdateOpts {
    fn default() -> Self {
        Self {
            ssh_config: None,
            system: false,
            dry_run: false,
            concurrency: DEFAULT_FLEET_CONCURRENCY,
            binary_dir: None,
            from_url: None,
        }
    }
}

/// Pre-loaded local binary payload with precomputed BLAKE3 and SHA-256 digests.
#[derive(Debug, Clone)]
pub struct BinaryPayload {
    pub path: PathBuf,
    pub bytes: Arc<Vec<u8>>,
    pub blake3_hex: String,
    pub sha256_hex: String,
}

impl BinaryPayload {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)
            .with_context(|| format!("read local binary {}", path.display()))?;
        let b3 = blake3_hex(&bytes);
        let s256 = sha256_hex(&bytes);
        Ok(Self {
            path: path.to_path_buf(),
            bytes: Arc::new(bytes),
            blake3_hex: b3,
            sha256_hex: s256,
        })
    }
}

/// Bundle of local `nshd` (required) and `nsh` (optional sibling) prepared once for fleet rollout.
#[derive(Debug, Clone)]
pub struct LocalBinaryBundle {
    pub os: String,
    pub arch: String,
    pub nshd: BinaryPayload,
    pub nsh: Option<BinaryPayload>,
}

impl LocalBinaryBundle {
    /// Locate and hash fresh local `nshd` (and sibling `nsh` if present) once.
    pub fn load(preferred_dir: Option<&Path>) -> Result<Self> {
        let nshd_path = preferred_dir
            .map(|d| d.join("nshd"))
            .filter(|p| p.is_file())
            .or_else(locate_local_nshd)
            .ok_or_else(|| {
                anyhow!("could not locate local nshd binary (run ./install.sh or nsh update first)")
            })?;

        let nsh_path = preferred_dir
            .map(|d| d.join("nsh"))
            .filter(|p| p.is_file())
            .or_else(|| {
                nshd_path
                    .parent()
                    .map(|d| d.join("nsh"))
                    .filter(|p| p.is_file())
            });

        let nshd = BinaryPayload::load(&nshd_path)?;
        let nsh = match nsh_path {
            Some(ref p) => Some(BinaryPayload::load(p)?),
            None => None,
        };

        Ok(Self {
            os: normalize_os(std::env::consts::OS),
            arch: normalize_arch(std::env::consts::ARCH),
            nshd,
            nsh,
        })
    }
}

/// Parsed output of the fast remote OS/arch + SHA-256 probe command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteHashProbe {
    pub os: String,
    pub arch: String,
    pub nshd_sha256: Option<String>,
    pub nsh_sha256: Option<String>,
}

/// Decision produced by comparing [`RemoteHashProbe`] against local binary digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteCheckDecision {
    /// Remote `nshd` (and `nsh` when bundled) already match local SHA-256 digests.
    AlreadyUpToDate,
    /// One or both remote binaries are missing or outdated.
    NeedsUpload {
        upload_nshd: bool,
        upload_nsh: bool,
    },
}

/// Parse stdout from the fast remote SHA-256 probe command.
pub fn parse_remote_hash_probe(stdout: &str) -> Result<RemoteHashProbe> {
    let mut os = None;
    let mut arch = None;
    let mut nshd_sha256 = None;
    let mut nsh_sha256 = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("OS=") {
            os = Some(normalize_os(v));
        } else if let Some(v) = trimmed.strip_prefix("ARCH=") {
            arch = Some(normalize_arch(v));
        } else if let Some(v) = trimmed.strip_prefix("NSHD_SHA256=") {
            nshd_sha256 = parse_optional_sha256(v);
        } else if let Some(v) = trimmed.strip_prefix("NSH_SHA256=") {
            nsh_sha256 = parse_optional_sha256(v);
        }
    }

    let os = os.filter(|s| !s.is_empty()).ok_or_else(|| {
        anyhow!("remote probe output missing OS= line")
    })?;
    let arch = arch.filter(|s| !s.is_empty()).ok_or_else(|| {
        anyhow!("remote probe output missing ARCH= line")
    })?;

    Ok(RemoteHashProbe {
        os,
        arch,
        nshd_sha256,
        nsh_sha256,
    })
}

fn parse_optional_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed)
    } else {
        None
    }
}

/// Decide whether a remote host can be skipped with zero upload bytes or requires upload.
pub fn evaluate_remote_check(
    probe: &RemoteHashProbe,
    local_os: &str,
    local_arch: &str,
    local_nshd_sha256: &str,
    local_nsh_sha256: Option<&str>,
) -> Result<RemoteCheckDecision> {
    if probe.os != local_os || probe.arch != local_arch {
        bail!(
            "remote platform {}/{} differs from local {}/{}",
            probe.os,
            probe.arch,
            local_os,
            local_arch
        );
    }

    let nshd_matches = probe
        .nshd_sha256
        .as_deref()
        .is_some_and(|h| h.eq_ignore_ascii_case(local_nshd_sha256));
    let nsh_matches = match local_nsh_sha256 {
        Some(expected) => probe
            .nsh_sha256
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(expected)),
        None => true,
    };

    if nshd_matches && nsh_matches {
        Ok(RemoteCheckDecision::AlreadyUpToDate)
    } else {
        Ok(RemoteCheckDecision::NeedsUpload {
            upload_nshd: !nshd_matches,
            upload_nsh: !nsh_matches && local_nsh_sha256.is_some(),
        })
    }
}

/// Outcome of rolling out an update to a single remote server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteHostOutcome {
    /// Remote binaries already matched local SHA-256 digests (0 bytes uploaded).
    AlreadyUpToDate { blake3_short: String },
    /// Remote binaries were uploaded, SHA-256 verified, and atomically installed.
    Updated {
        old_short: String,
        new_short: String,
        service_restarted: bool,
    },
    /// `--dry-run`: remote binaries differ and would be uploaded.
    DryRunWouldUpdate {
        old_short: String,
        new_short: String,
    },
}

/// Per-host result emitted by [`update_remote_server`] and [`update_fleet`].
#[derive(Debug, Clone)]
pub struct RemoteHostReport {
    pub host: String,
    pub outcome: std::result::Result<RemoteHostOutcome, String>,
}

impl RemoteHostReport {
    /// Format a crisp single-line status message for terminal output.
    pub fn format_line(&self) -> String {
        match &self.outcome {
            Ok(RemoteHostOutcome::AlreadyUpToDate { blake3_short }) => {
                format!("✓ {}: already up to date ({blake3_short})", self.host)
            }
            Ok(RemoteHostOutcome::Updated {
                old_short,
                new_short,
                service_restarted,
            }) => {
                let svc = if *service_restarted {
                    " [nshd.service restarted]"
                } else {
                    ""
                };
                format!("✓ {}: updated ({old_short} -> {new_short}){svc}", self.host)
            }
            Ok(RemoteHostOutcome::DryRunWouldUpdate {
                old_short,
                new_short,
            }) => {
                format!(
                    "• {}: [dry-run] would update ({old_short} -> {new_short})",
                    self.host
                )
            }
            Err(err) => format!("✗ {}: {err}", self.host),
        }
    }
}

type PlatformCacheKey = (String, String);
type SharedPlatformCache = Arc<
    Mutex<HashMap<PlatformCacheKey, Arc<OnceCell<Arc<ResolvedPlatformBinaries>>>>>,
>;

async fn get_or_resolve_platform_binaries(
    cache: &SharedPlatformCache,
    os: &str,
    arch: &str,
    opts: &RemoteUpdateOpts,
    cache_root: &Path,
) -> Result<Arc<ResolvedPlatformBinaries>> {
    let key = (normalize_os(os), normalize_arch(arch));
    let cell = {
        let mut map = cache.lock().await;
        Arc::clone(
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(OnceCell::new())),
        )
    };
    let resolved = cell
        .get_or_try_init(|| async {
            let bins = resolve_binaries_for_platform_with_options(
                &key.0,
                &key.1,
                None,
                opts.binary_dir.as_deref(),
                opts.from_url.as_deref(),
                cache_root,
            )
            .await?;
            Ok::<Arc<ResolvedPlatformBinaries>, anyhow::Error>(Arc::new(bins))
        })
        .await?;
    Ok(Arc::clone(resolved))
}

/// Update a single remote server, probing its remote `(os, arch)` first and resolving matching
/// platform binaries (local for same-platform, or verified release cache/download for cross-platform).
pub async fn update_remote_server(
    host: &str,
    opts: &RemoteUpdateOpts,
) -> Result<RemoteHostReport> {
    let platform_cache: SharedPlatformCache = Arc::new(Mutex::new(HashMap::new()));
    let target = ManagedServer {
        host: host.to_owned(),
        system: opts.system,
        ssh_config: opts.ssh_config.clone(),
        last_updated_unix: None,
    };
    Ok(update_remote_target_with_cache(&target, &platform_cache, opts).await)
}

/// Roll out updates across a fleet of servers in parallel (bounded by `opts.concurrency`, default 4).
///
/// Shares a per-platform `(os, arch)` in-memory cache across hosts so updating e.g. 20 Linux
/// servers from a Mac downloads `linux-x86_64` ONCE.
pub async fn update_fleet(
    targets: &[ManagedServer],
    opts: &RemoteUpdateOpts,
) -> Result<Vec<RemoteHostReport>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let platform_cache: SharedPlatformCache = Arc::new(Mutex::new(HashMap::new()));
    let concurrency = opts.concurrency.max(1);
    let semaphore = Arc::new(Semaphore::new(concurrency));

    let mut handles = Vec::with_capacity(targets.len());
    for target in targets {
        let sem = Arc::clone(&semaphore);
        let cache = Arc::clone(&platform_cache);
        let target_owned = target.clone();
        let opts_owned = opts.clone();

        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            let report =
                update_remote_target_with_cache(&target_owned, &cache, &opts_owned).await;
            println!("{}", report.format_line());
            report
        }));
    }

    let mut reports = Vec::with_capacity(handles.len());
    for handle in handles {
        match handle.await {
            Ok(report) => reports.push(report),
            Err(join_err) => reports.push(RemoteHostReport {
                host: "<task>".into(),
                outcome: Err(format!("update task panicked: {join_err}")),
            }),
        }
    }

    Ok(reports)
}

async fn update_remote_target_with_cache(
    target: &ManagedServer,
    platform_cache: &SharedPlatformCache,
    opts: &RemoteUpdateOpts,
) -> RemoteHostReport {
    match update_remote_target_inner(target, platform_cache, opts).await {
        Ok(outcome) => RemoteHostReport {
            host: target.host.clone(),
            outcome: Ok(outcome),
        },
        Err(err) => RemoteHostReport {
            host: target.host.clone(),
            outcome: Err(format!("{err:#}")),
        },
    }
}

async fn update_remote_target_inner(
    target: &ManagedServer,
    platform_cache: &SharedPlatformCache,
    opts: &RemoteUpdateOpts,
) -> Result<RemoteHostOutcome> {
    let effective_ssh_config = opts
        .ssh_config
        .clone()
        .or_else(|| target.ssh_config.clone());
    let use_system = opts.system || target.system;

    let overrides = TargetOverrides {
        ssh_config_path: effective_ssh_config.clone(),
        ..Default::default()
    };
    let spec = TargetSpec::parse(&target.host, &overrides)?;
    let base_args = build_ssh_base_args(&spec);
    let dest_dir = if use_system {
        "/usr/local/bin"
    } else {
        "$HOME/.local/bin"
    };

    // Step 1: Single fast SSH platform + SHA-256 hash probe (~200 ms, 0 uploaded bytes).
    let probe_cmd = build_remote_hash_probe_cmd(dest_dir);
    let probe_out = Command::new("ssh")
        .args(&base_args)
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--"])
        .arg(&spec.host)
        .arg(&probe_cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("ssh probe to {}", target.host))?;

    if !probe_out.status.success() {
        let stderr = String::from_utf8_lossy(&probe_out.stderr);
        let reason = stderr.lines().next().unwrap_or("ssh probe failed").trim();
        bail!("ssh probe failed ({reason})");
    }

    let probe = parse_remote_hash_probe(&String::from_utf8_lossy(&probe_out.stdout))?;

    // Step 2: Resolve platform-matched binaries for this host's (os, arch), sharing the
    // per-platform cache across concurrent hosts in `update_fleet`.
    let resolved = get_or_resolve_platform_binaries(
        platform_cache,
        &probe.os,
        &probe.arch,
        opts,
        &default_release_cache_dir(),
    )
    .await
    .with_context(|| {
        format!(
            "resolve binaries for remote platform {}/{}",
            probe.os, probe.arch
        )
    })?;

    let decision = evaluate_remote_check(
        &probe,
        &resolved.os,
        &resolved.arch,
        &resolved.nshd_sha256,
        resolved.nsh_sha256.as_deref(),
    )?;

    let new_short = short_hash(&resolved.nshd_blake3).to_owned();
    let old_short = probe
        .nshd_sha256
        .as_deref()
        .map(|h| short_hash(h).to_owned())
        .unwrap_or_else(|| "missing".to_owned());

    let (upload_nshd, upload_nsh) = match decision {
        RemoteCheckDecision::AlreadyUpToDate => {
            return Ok(RemoteHostOutcome::AlreadyUpToDate {
                blake3_short: new_short,
            });
        }
        RemoteCheckDecision::NeedsUpload {
            upload_nshd,
            upload_nsh,
        } => (upload_nshd, upload_nsh),
    };

    if opts.dry_run {
        return Ok(RemoteHostOutcome::DryRunWouldUpdate {
            old_short,
            new_short,
        });
    }

    // Step 3: Upload outdated binaries with exact byte-length + SHA-256 verification before atomic swap.
    if upload_nshd {
        upload_sha256_verified_binary_over_ssh(
            &base_args,
            &spec.host,
            &resolved.nshd_bytes,
            &resolved.nshd_sha256,
            dest_dir,
            "nshd",
            use_system,
        )
        .await
        .context("upload verified nshd binary")?;
    }

    if upload_nsh
        && let (Some(nsh_bytes), Some(nsh_sha256)) =
            (resolved.nsh_bytes.as_deref(), resolved.nsh_sha256.as_deref())
    {
        upload_sha256_verified_binary_over_ssh(
            &base_args,
            &spec.host,
            nsh_bytes,
            nsh_sha256,
            dest_dir,
            "nsh",
            use_system,
        )
        .await
        .context("upload verified nsh binary")?;
    }

    // Step 4: Restart remote systemd --user nshd.service if active (KillMode=process).
    let service_restarted = if upload_nshd {
        restart_remote_nshd_if_active(&base_args, &spec.host).await
    } else {
        false
    };

    // Step 5: Persist/refresh server record in ~/.nsh/servers.
    let _ = record_managed_server(&ManagedServer::new(
        target.host.clone(),
        use_system,
        effective_ssh_config,
    ));

    Ok(RemoteHostOutcome::Updated {
        old_short,
        new_short,
        service_restarted,
    })
}

fn build_remote_hash_probe_cmd(dest_dir: &str) -> String {
    format!(
        "sh -c '\
        printf \"OS=%s\\nARCH=%s\\n\" \"$(uname -s)\" \"$(uname -m)\"; \
        hash_file() {{ \
            if [ ! -f \"$1\" ]; then echo MISSING; return; fi; \
            if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$1\" | awk \"{{print \\$1}}\"; \
            elif command -v shasum >/dev/null 2>&1; then shasum -a 256 \"$1\" | awk \"{{print \\$1}}\"; \
            elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 \"$1\" | awk \"{{print \\$NF}}\"; \
            else echo UNKNOWN; fi; \
        }}; \
        printf \"NSHD_SHA256=%s\\n\" \"$(hash_file \"{dest_dir}/nshd\")\"; \
        printf \"NSH_SHA256=%s\\n\" \"$(hash_file \"{dest_dir}/nsh\")\"\
        '"
    )
}

#[allow(clippy::too_many_arguments)]
async fn upload_sha256_verified_binary_over_ssh(
    base_args: &[String],
    host: &str,
    bytes: &[u8],
    expected_sha256_hex: &str,
    dest_dir: &str,
    binary_name: &str,
    use_sudo: bool,
) -> Result<()> {
    let expected_size = bytes.len() as u64;
    let expected_sha256 = expected_sha256_hex.to_ascii_lowercase();

    let install_cmd = if use_sudo {
        format!(
            "sh -c '\
            set -e; \
            TMP=\"/tmp/.{binary_name}.nsh-update.$$\"; \
            trap \"rm -f \\\"$TMP\\\"\" EXIT INT TERM; \
            head -c {expected_size} > \"$TMP\"; \
            ACTUAL_SZ=$(wc -c < \"$TMP\" | tr -d \" \\t\\r\\n\"); \
            if [ \"$ACTUAL_SZ\" != \"{expected_size}\" ]; then exit 21; fi; \
            if command -v sha256sum >/dev/null 2>&1; then \
                ACTUAL_SHA=$(sha256sum \"$TMP\" | awk \"{{print \\$1}}\" | tr \"A-Z\" \"a-z\"); \
            elif command -v shasum >/dev/null 2>&1; then \
                ACTUAL_SHA=$(shasum -a 256 \"$TMP\" | awk \"{{print \\$1}}\" | tr \"A-Z\" \"a-z\"); \
            elif command -v openssl >/dev/null 2>&1; then \
                ACTUAL_SHA=$(openssl dgst -sha256 \"$TMP\" | awk \"{{print \\$NF}}\" | tr \"A-Z\" \"a-z\"); \
            else \
                exit 23; \
            fi; \
            if [ \"$ACTUAL_SHA\" != \"{expected_sha256}\" ]; then exit 22; fi; \
            STAGE=\"{dest_dir}/.{binary_name}.nsh-update.$$\"; \
            sudo mkdir -p \"{dest_dir}\"; \
            sudo install -m 0755 \"$TMP\" \"$STAGE\"; \
            sudo mv -f \"$STAGE\" \"{dest_dir}/{binary_name}\"; \
            rm -f \"$TMP\"; \
            trap - EXIT INT TERM\
            '"
        )
    } else {
        format!(
            "sh -c '\
            set -e; \
            mkdir -p \"{dest_dir}\"; \
            TMP=\"{dest_dir}/.{binary_name}.nsh-update.$$\"; \
            trap \"rm -f \\\"$TMP\\\"\" EXIT INT TERM; \
            head -c {expected_size} > \"$TMP\"; \
            ACTUAL_SZ=$(wc -c < \"$TMP\" | tr -d \" \\t\\r\\n\"); \
            if [ \"$ACTUAL_SZ\" != \"{expected_size}\" ]; then exit 21; fi; \
            if command -v sha256sum >/dev/null 2>&1; then \
                ACTUAL_SHA=$(sha256sum \"$TMP\" | awk \"{{print \\$1}}\" | tr \"A-Z\" \"a-z\"); \
            elif command -v shasum >/dev/null 2>&1; then \
                ACTUAL_SHA=$(shasum -a 256 \"$TMP\" | awk \"{{print \\$1}}\" | tr \"A-Z\" \"a-z\"); \
            elif command -v openssl >/dev/null 2>&1; then \
                ACTUAL_SHA=$(openssl dgst -sha256 \"$TMP\" | awk \"{{print \\$NF}}\" | tr \"A-Z\" \"a-z\"); \
            else \
                exit 23; \
            fi; \
            if [ \"$ACTUAL_SHA\" != \"{expected_sha256}\" ]; then exit 22; fi; \
            chmod 755 \"$TMP\"; \
            mv -f \"$TMP\" \"{dest_dir}/{binary_name}\"; \
            trap - EXIT INT TERM\
            '"
        )
    };

    let mut child = Command::new("ssh")
        .args(base_args)
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--"])
        .arg(host)
        .arg(&install_cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn ssh upload for {binary_name}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(bytes)
            .await
            .with_context(|| format!("stream {binary_name} bytes over ssh"))?;
        let _ = stdin.shutdown().await;
    }

    let out = child
        .wait_with_output()
        .await
        .with_context(|| format!("wait for {binary_name} upload"))?;
    if !out.status.success() {
        let code = out.status.code();
        let detail = match code {
            Some(21) => "remote byte-length mismatch after upload".to_owned(),
            Some(22) => "remote SHA-256 verification failed after upload".to_owned(),
            Some(23) => "remote host lacks sha256sum/shasum/openssl for verification".to_owned(),
            _ => String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        };
        bail!("remote upload of {binary_name} failed (status={code:?}): {detail}");
    }

    Ok(())
}

async fn restart_remote_nshd_if_active(base_args: &[String], host: &str) -> bool {
    let restart_cmd = "sh -c '\
        if command -v systemctl >/dev/null 2>&1 && systemctl --user is-active --quiet nshd.service 2>/dev/null; then \
            systemctl --user restart nshd.service && echo RESTARTED=1; \
        else \
            echo RESTARTED=0; \
        fi\
    '";

    let out = Command::new("ssh")
        .args(base_args)
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--"])
        .arg(host)
        .arg(restart_cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await;

    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .any(|l| l.trim() == "RESTARTED=1"),
        _ => false,
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-updater-test-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn source_dir_save_and_load_roundtrip() {
        let dir = temp_dir("source-dir");
        let state_file = dir.join("nested").join("source_dir");

        assert_eq!(load_source_dir_from(&state_file), None);

        let checkout1 = PathBuf::from("/opt/src/nsh");
        save_source_dir_to(&state_file, &checkout1).unwrap();
        assert_eq!(load_source_dir_from(&state_file), Some(checkout1));

        let checkout2 = PathBuf::from("/home/dev/repos/nsh-next");
        save_source_dir_to(&state_file, &checkout2).unwrap();
        assert_eq!(load_source_dir_from(&state_file), Some(checkout2));

        // Blank lines and comments are skipped cleanly.
        fs::write(&state_file, "\n# comment\n  /srv/nsh-repo  \n").unwrap();
        assert_eq!(
            load_source_dir_from(&state_file),
            Some(PathBuf::from("/srv/nsh-repo"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn servers_registry_dedup_and_known_hosts_merge() {
        let dir = temp_dir("servers-merge");
        let servers_path = dir.join("servers");
        let known_hosts_path = dir.join("known_hosts");

        assert!(load_managed_servers_from(&servers_path).unwrap().is_empty());

        record_managed_server_to(
            &servers_path,
            &ManagedServer {
                host: "alice@Prod.Example.COM".into(),
                system: false,
                ssh_config: None,
                last_updated_unix: Some(100),
            },
        )
        .unwrap();

        record_managed_server_to(
            &servers_path,
            &ManagedServer {
                host: "db-1.internal".into(),
                system: true,
                ssh_config: Some(PathBuf::from("/etc/ssh/custom_cfg")),
                last_updated_unix: Some(101),
            },
        )
        .unwrap();

        // Recording the same host with updated metadata deduplicates in place.
        record_managed_server_to(
            &servers_path,
            &ManagedServer {
                host: "alice@prod.example.com".into(),
                system: true,
                ssh_config: Some(PathBuf::from("/home/alice/.ssh/prod_cfg")),
                last_updated_unix: Some(200),
            },
        )
        .unwrap();

        let managed = load_managed_servers_from(&servers_path).unwrap();
        assert_eq!(managed.len(), 2);
        assert_eq!(managed[0].host, "alice@prod.example.com");
        assert!(managed[0].system);
        assert_eq!(
            managed[0].ssh_config.as_deref(),
            Some(Path::new("/home/alice/.ssh/prod_cfg"))
        );
        assert_eq!(managed[1].host, "db-1.internal");
        assert!(managed[1].system);

        // Merge with known_hosts:
        // - prod.example.com is already covered by alice@prod.example.com (must NOT duplicate!)
        // - db-1.internal is already covered (must NOT duplicate!)
        // - staging.example.com & worker-2.internal are new and MUST be included!
        fs::write(
            &known_hosts_path,
            "\
# NSH continuity pins
prod.example.com nsh-fp:11111111111111111111111111111111
db-1.internal nsh-fp:22222222222222222222222222222222
staging.example.com nsh-fp:33333333333333333333333333333333
worker-2.internal nsh-fp:44444444444444444444444444444444
staging.example.com nsh-fp:55555555555555555555555555555555
",
        )
        .unwrap();

        let fleet = load_fleet_servers_from(&servers_path, &known_hosts_path).unwrap();
        let hosts: Vec<&str> = fleet.iter().map(|s| s.host.as_str()).collect();
        assert_eq!(
            hosts,
            vec![
                "alice@prod.example.com",
                "db-1.internal",
                "staging.example.com",
                "worker-2.internal",
            ]
        );
        assert!(fleet[0].system);
        assert!(!fleet[2].system);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_install_binary_fresh_noop_swap_and_mode_0755() {
        let dir = temp_dir("atomic-bin");
        let dst = dir.join("bin").join("nshd");

        let v1 = b"#!/bin/sh\necho nshd-v1\n";
        let v1_hash = blake3_hex(v1);

        // 1. Fresh install
        let res1 = atomic_install_binary(v1, &dst).unwrap();
        assert_eq!(
            res1,
            InstallOutcome::Updated {
                old_hash: None,
                new_hash: v1_hash.clone(),
            }
        );
        assert_eq!(fs::read(&dst).unwrap(), v1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let meta = fs::metadata(&dst).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o755);
            let ino_before = meta.ino();

            // 2. Identical bytes -> AlreadyUpToDate without replacing inode
            let res2 = atomic_install_binary(v1, &dst).unwrap();
            assert_eq!(
                res2,
                InstallOutcome::AlreadyUpToDate {
                    blake3_hex: v1_hash.clone(),
                }
            );
            assert_eq!(fs::metadata(&dst).unwrap().ino(), ino_before);
        }

        // 3. New bytes -> atomic swap with old -> new hash
        let v2 = b"#!/bin/sh\necho nshd-v2-upgraded\n";
        let v2_hash = blake3_hex(v2);
        let res3 = atomic_install_binary(v2, &dst).unwrap();
        assert_eq!(
            res3,
            InstallOutcome::Updated {
                old_hash: Some(v1_hash),
                new_hash: v2_hash,
            }
        );
        assert_eq!(fs::read(&dst).unwrap(), v2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        // Verify zero leftover staging temp files.
        let leftovers: Vec<_> = fs::read_dir(dst.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".nsh-update-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_blake3sums_valid_and_tampered_rejection() {
        let nsh_bytes = b"fake-nsh-binary-v1";
        let nshd_bytes = b"fake-nshd-binary-v1";
        let nsh_h = blake3_hex(nsh_bytes);
        let nshd_h = blake3_hex(nshd_bytes);

        let sums = format!(
            "# Release checksums\n\
             {nsh_h}  nsh-linux-x86_64\n\
             {} *./nshd-linux-x86_64\n\
             not-a-valid-hash  ignored-artifact\n",
            nshd_h.to_ascii_uppercase()
        );

        let parsed = parse_blake3sums(&sums);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.get("nsh-linux-x86_64"), Some(&nsh_h));
        assert_eq!(parsed.get("nshd-linux-x86_64"), Some(&nshd_h));

        // Valid verification succeeds.
        assert_eq!(
            verify_blake3_against_sums(&sums, "nsh-linux-x86_64", nsh_bytes).unwrap(),
            nsh_h
        );
        assert_eq!(
            verify_blake3_against_sums(&sums, "nshd-linux-x86_64", nshd_bytes).unwrap(),
            nshd_h
        );

        // Tampered payload fails closed.
        let tampered_err = verify_blake3_against_sums(&sums, "nsh-linux-x86_64", b"tampered!")
            .expect_err("tampered binary must be rejected");
        assert!(format!("{tampered_err:#}").contains("checksum mismatch"));

        // Missing artifact fails closed.
        let missing_err = verify_blake3_against_sums(&sums, "nsh-macos-aarch64", nsh_bytes)
            .expect_err("missing manifest entry must fail closed");
        assert!(format!("{missing_err:#}").contains("does not contain an entry"));
    }

    #[test]
    fn remote_sha256_probe_and_skip_check_logic() {
        let local_nshd_sha = sha256_hex(b"nshd-release-binary");
        let local_nsh_sha = sha256_hex(b"nsh-release-binary");
        let stale_sha = sha256_hex(b"older-nshd-binary");

        // 1. Both nshd & nsh match -> zero-byte skip!
        let stdout_same = format!(
            "OS=Linux\nARCH=x86_64\nNSHD_SHA256={local_nshd_sha}\nNSH_SHA256={local_nsh_sha}\n"
        );
        let probe_same = parse_remote_hash_probe(&stdout_same).unwrap();
        assert_eq!(
            evaluate_remote_check(
                &probe_same,
                "linux",
                "x86_64",
                &local_nshd_sha,
                Some(&local_nsh_sha),
            )
            .unwrap(),
            RemoteCheckDecision::AlreadyUpToDate
        );

        // 2. Only nshd is stale -> upload only nshd.
        let stdout_stale_nshd = format!(
            "OS=Linux\nARCH=amd64\nNSHD_SHA256={stale_sha}\nNSH_SHA256={local_nsh_sha}\n"
        );
        let probe_stale_nshd = parse_remote_hash_probe(&stdout_stale_nshd).unwrap();
        assert_eq!(
            evaluate_remote_check(
                &probe_stale_nshd,
                "linux",
                "x86_64",
                &local_nshd_sha,
                Some(&local_nsh_sha),
            )
            .unwrap(),
            RemoteCheckDecision::NeedsUpload {
                upload_nshd: true,
                upload_nsh: false,
            }
        );

        // 3. Remote binaries missing -> upload both.
        let stdout_missing = "OS=Linux\nARCH=x86_64\nNSHD_SHA256=MISSING\nNSH_SHA256=MISSING\n";
        let probe_missing = parse_remote_hash_probe(stdout_missing).unwrap();
        assert_eq!(probe_missing.nshd_sha256, None);
        assert_eq!(
            evaluate_remote_check(
                &probe_missing,
                "linux",
                "x86_64",
                &local_nshd_sha,
                Some(&local_nsh_sha),
            )
            .unwrap(),
            RemoteCheckDecision::NeedsUpload {
                upload_nshd: true,
                upload_nsh: true,
            }
        );

        // 4. Platform mismatch -> hard error (never upload wrong arch binary).
        let stdout_arm = format!(
            "OS=Linux\nARCH=aarch64\nNSHD_SHA256={stale_sha}\nNSH_SHA256=MISSING\n"
        );
        let probe_arm = parse_remote_hash_probe(&stdout_arm).unwrap();
        let err = evaluate_remote_check(
            &probe_arm,
            "linux",
            "x86_64",
            &local_nshd_sha,
            Some(&local_nsh_sha),
        )
        .expect_err("arch mismatch must error");
        assert!(format!("{err:#}").contains("differs from local"));
    }

    #[tokio::test]
    async fn resolve_binaries_cross_platform_file_url_caches_and_rejects_tampered() {
        let dir = temp_dir("cross-platform-resolve");
        let release_dir = dir.join("release");
        let cache_dir = dir.join("cache");
        fs::create_dir_all(&release_dir).unwrap();

        // Always choose a target (os, arch) guaranteed to differ from the local build host.
        let (target_os, target_arch) = if normalize_os(std::env::consts::OS) == "linux" {
            ("macos", "aarch64")
        } else {
            ("linux", "x86_64")
        };

        let nshd_payload = b"\xcf\xfa\xed\xfefake-cross-platform-nshd-binary-v1";
        let nsh_payload = b"\xcf\xfa\xed\xfefake-cross-platform-nsh-binary-v1";
        let nshd_b3 = blake3_hex(nshd_payload);
        let nshd_s256 = sha256_hex(nshd_payload);
        let nsh_b3 = blake3_hex(nsh_payload);
        let nsh_s256 = sha256_hex(nsh_payload);

        let nshd_artifact = format!("nshd-{target_os}-{target_arch}");
        let nsh_artifact = format!("nsh-{target_os}-{target_arch}");

        fs::write(release_dir.join(&nshd_artifact), nshd_payload).unwrap();
        fs::write(release_dir.join(&nsh_artifact), nsh_payload).unwrap();
        fs::write(
            release_dir.join("BLAKE3SUMS"),
            format!("{nshd_b3}  {nshd_artifact}\n{nsh_b3}  {nsh_artifact}\n"),
        )
        .unwrap();

        let file_url = format!("file://{}", release_dir.display());

        // 1. First cross-platform resolution downloads, verifies BLAKE3, and caches atomically.
        let resolved1 = resolve_binaries_for_platform_with_options(
            target_os,
            target_arch,
            None,
            None,
            Some(&file_url),
            &cache_dir,
        )
        .await
        .expect("valid cross-platform file:// release must succeed");

        assert_eq!(resolved1.os, target_os);
        assert_eq!(resolved1.arch, target_arch);
        assert_eq!(resolved1.nshd_bytes, nshd_payload);
        assert_eq!(resolved1.nshd_blake3, nshd_b3);
        assert_eq!(resolved1.nshd_sha256, nshd_s256);
        assert_eq!(resolved1.nsh_bytes.as_deref(), Some(nsh_payload.as_slice()));
        assert_eq!(resolved1.nsh_blake3.as_deref(), Some(nsh_b3.as_str()));
        assert_eq!(resolved1.nsh_sha256.as_deref(), Some(nsh_s256.as_str()));
        assert!(resolved1.source_description.contains("release URL"));

        let cached_nshd = cache_dir.join(format!("{target_os}-{target_arch}")).join("nshd");
        let cached_nsh = cache_dir.join(format!("{target_os}-{target_arch}")).join("nsh");
        assert_eq!(fs::read(&cached_nshd).unwrap(), nshd_payload);
        assert_eq!(fs::read(&cached_nsh).unwrap(), nsh_payload);

        // 2. Remove downloadable binaries from release dir (keep BLAKE3SUMS only):
        //    second call MUST reuse the verified local cache with 0 download!
        fs::remove_file(release_dir.join(&nshd_artifact)).unwrap();
        fs::remove_file(release_dir.join(&nsh_artifact)).unwrap();

        let resolved2 = resolve_binaries_for_platform_with_options(
            target_os,
            target_arch,
            None,
            None,
            Some(&file_url),
            &cache_dir,
        )
        .await
        .expect("cached cross-platform release must succeed without re-downloading");
        assert_eq!(resolved2.nshd_bytes, nshd_payload);
        assert_eq!(resolved2.nshd_sha256, nshd_s256);
        assert!(resolved2.source_description.contains("release cache"));

        // 3. Tampered binary against BLAKE3SUMS -> MUST fail closed and NOT cache!
        let tampered_cache = dir.join("cache-tampered");
        let mut tampered_bytes = nshd_payload.to_vec();
        tampered_bytes[0] ^= 0xFF;
        fs::write(release_dir.join(&nshd_artifact), &tampered_bytes).unwrap();
        fs::write(release_dir.join(&nsh_artifact), nsh_payload).unwrap();

        let err = resolve_binaries_for_platform_with_options(
            target_os,
            target_arch,
            None,
            None,
            Some(&file_url),
            &tampered_cache,
        )
        .await
        .expect_err("tampered binary must fail closed");
        assert!(
            format!("{err:#}").contains("checksum mismatch"),
            "unexpected error: {err:#}"
        );
        assert!(
            !tampered_cache
                .join(format!("{target_os}-{target_arch}"))
                .join("nshd")
                .exists(),
            "tampered binary must never be cached"
        );

        // 4. Missing target platform entry in BLAKE3SUMS -> MUST fail closed!
        let missing_err = resolve_binaries_for_platform_with_options(
            "freebsd",
            "x86_64",
            None,
            None,
            Some(&file_url),
            &tampered_cache,
        )
        .await
        .expect_err("missing platform entry must fail closed");
        assert!(
            format!("{missing_err:#}").contains("does not contain an entry"),
            "unexpected error: {missing_err:#}"
        );

        // 5. Explicit `--binary` override works across platforms and hashes both nshd + sibling nsh.
        let explicit_dir = dir.join("explicit");
        fs::create_dir_all(&explicit_dir).unwrap();
        let explicit_nshd = explicit_dir.join("nshd");
        let explicit_nsh = explicit_dir.join("nsh");
        fs::write(&explicit_nshd, nshd_payload).unwrap();
        fs::write(&explicit_nsh, nsh_payload).unwrap();

        let resolved_explicit = resolve_binaries_for_platform(
            target_os,
            target_arch,
            Some(&explicit_nshd),
            None,
        )
        .await
        .expect("explicit --binary override must succeed");
        assert_eq!(resolved_explicit.nshd_sha256, nshd_s256);
        assert_eq!(resolved_explicit.nsh_sha256.as_deref(), Some(nsh_s256.as_str()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fleet_platform_cache_deduplicates_concurrent_resolution() {
        let dir = temp_dir("fleet-platform-cache");
        let release_dir = dir.join("release");
        let cache_dir = dir.join("cache");
        fs::create_dir_all(&release_dir).unwrap();

        let (target_os, target_arch) = if normalize_os(std::env::consts::OS) == "linux" {
            ("macos", "aarch64")
        } else {
            ("linux", "x86_64")
        };

        let nshd_payload = b"fleet-shared-cross-platform-nshd";
        let nshd_b3 = blake3_hex(nshd_payload);
        let nshd_artifact = format!("nshd-{target_os}-{target_arch}");
        fs::write(release_dir.join(&nshd_artifact), nshd_payload).unwrap();
        fs::write(
            release_dir.join("BLAKE3SUMS"),
            format!("{nshd_b3}  {nshd_artifact}\n"),
        )
        .unwrap();

        let opts = RemoteUpdateOpts {
            from_url: Some(format!("file://{}", release_dir.display())),
            ..Default::default()
        };
        let shared_cache: SharedPlatformCache = Arc::new(Mutex::new(HashMap::new()));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = Arc::clone(&shared_cache);
            let o = opts.clone();
            let cd = cache_dir.clone();
            handles.push(tokio::spawn(async move {
                get_or_resolve_platform_binaries(&c, target_os, target_arch, &o, &cd)
                    .await
                    .unwrap()
            }));
        }

        let mut results = Vec::new();
        for h in handles {
            results.push(h.await.unwrap());
        }
        for r in &results[1..] {
            assert!(
                Arc::ptr_eq(&results[0], r),
                "concurrent fleet tasks for same platform must share one resolved Arc"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn macos_x86_64_intel_platform_probe_and_release_resolution() {
        assert!(SUPPORTED_RELEASE_PLATFORMS.contains(&"macos-x86_64"));
        assert_eq!(
            platform_artifact_suffix("Darwin", "x86_64").unwrap(),
            "macos-x86_64"
        );
        assert_eq!(
            platform_artifact_suffix("macos", "amd64").unwrap(),
            "macos-x86_64"
        );

        let dir = temp_dir("macos-intel");
        let release_dir = dir.join("release");
        let cache_dir = dir.join("cache");
        fs::create_dir_all(&release_dir).unwrap();

        let nshd_payload = b"\xcf\xfa\xed\xfefake-macos-x86_64-nshd";
        let nsh_payload = b"\xcf\xfa\xed\xfefake-macos-x86_64-nsh";
        let nshd_b3 = blake3_hex(nshd_payload);
        let nsh_b3 = blake3_hex(nsh_payload);
        let nshd_s256 = sha256_hex(nshd_payload);
        let nsh_s256 = sha256_hex(nsh_payload);

        fs::write(release_dir.join("nshd-macos-x86_64"), nshd_payload).unwrap();
        fs::write(release_dir.join("nsh-macos-x86_64"), nsh_payload).unwrap();
        fs::write(
            release_dir.join("BLAKE3SUMS"),
            format!("{nshd_b3}  nshd-macos-x86_64\n{nsh_b3}  nsh-macos-x86_64\n"),
        )
        .unwrap();

        let probe_stdout = format!(
            "OS=Darwin\nARCH=x86_64\nNSHD_SHA256={nshd_s256}\nNSH_SHA256={nsh_s256}\n"
        );
        let probe = parse_remote_hash_probe(&probe_stdout).unwrap();
        assert_eq!(probe.os, "macos");
        assert_eq!(probe.arch, "x86_64");

        let file_url = format!("file://{}", release_dir.display());
        let resolved = resolve_binaries_for_platform_with_options(
            &probe.os,
            &probe.arch,
            None,
            None,
            Some(&file_url),
            &cache_dir,
        )
        .await
        .expect("macos-x86_64 release resolution must succeed");
        assert_eq!(resolved.os, "macos");
        assert_eq!(resolved.arch, "x86_64");
        assert_eq!(resolved.nshd_bytes, nshd_payload);
        assert_eq!(resolved.nsh_bytes.as_deref(), Some(nsh_payload.as_slice()));

        assert_eq!(
            evaluate_remote_check(
                &probe,
                &resolved.os,
                &resolved.arch,
                &resolved.nshd_sha256,
                resolved.nsh_sha256.as_deref(),
            )
            .unwrap(),
            RemoteCheckDecision::AlreadyUpToDate
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
