//! 1-Command Zero-Setup `nsh user@host` Auto-Bootstrap, Local `~/.nsh/known_hosts`
//! Continuity Pinning, Fast Direct `nshd` Probe, Automatic Ed25519 Auth, and
//! `nsh install-server <host>`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use nsh_crypto::{FINGERPRINT_PREFIX, NSH_ALPN, build_client_tls_config, cert_fingerprint, verify_connection_pq};
use nsh_proto::Frame;
use nsh_transfer::bootstrap::{BootstrapSpec, parse_probe_output};
use nsh_transport::{AgileConfig, AgileSessionClient, QuicClient};
use rustls_pki_types::{CertificateDer, ServerName};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Notify;
use tracing::debug;

use crate::auth::{encode_term_with_token, generate_ephemeral_token_hex};
use crate::client::{
    DEFAULT_H2_PORT, DEFAULT_QUIC_PORT, TargetOverrides, TargetSpec,
    connect_agile_with_spec_auth, connect_target, resolve_host_ip,
};
use crate::rpc_wire::ClientSessionMux;

/// Default timeout for the fast direct permanent-`nshd` probe on ports 4433/4434.
pub const DIRECT_PROBE_TIMEOUT: Duration = Duration::from_millis(300);

/// Timeout for connecting to an auto-bootstrapped ephemeral `nshd`.
const EPHEMERAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Result of [`connect_smart`] or [`bootstrap_ephemeral_session`].
pub enum AutoConnectOutcome {
    /// Connected to a live post-quantum NSH session.
    Connected(Arc<ClientSessionMux>),
    /// Could not establish an NSH session; caller may transparently fall back to `/usr/bin/ssh`.
    FallbackLegacySsh(String),
}

/// JSON readiness payload printed by `nshd --ephemeral --daemonize --print-ready`.
#[derive(Debug, Deserialize)]
struct EphemeralReadyLine {
    ready: bool,
    quic_port: u16,
    h2_port: u16,
    fingerprint: String,
}

// ============================================================================
// 1. Local `~/.nsh/known_hosts` Continuity Pinning Cache
// ============================================================================

/// Default path for the local NSH host fingerprint continuity cache (`~/.nsh/known_hosts`).
pub fn default_known_hosts_path() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(".nsh")
        .join("known_hosts")
}

/// Look up a previously pinned `nsh-fp:...` host fingerprint in `~/.nsh/known_hosts`.
pub fn load_known_host_fp(host: &str) -> Option<String> {
    load_known_host_fp_from(&default_known_hosts_path(), host)
}

/// Save or update a `host nsh-fp:...` entry in `~/.nsh/known_hosts` atomically.
pub fn save_known_host_fp(host: &str, fp: &str) -> Result<()> {
    save_known_host_fp_to(&default_known_hosts_path(), host, fp)
}

/// Look up a pinned `nsh-fp:...` host fingerprint in an explicit `known_hosts` file path.
pub fn load_known_host_fp_from(path: &Path, host: &str) -> Option<String> {
    let key = normalize_host_key(host);
    if key.is_empty() {
        return None;
    }
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(entry_host) = parts.next() else {
            continue;
        };
        let Some(entry_fp) = parts.next() else {
            continue;
        };
        if normalize_host_key(entry_host) == key && entry_fp.starts_with(FINGERPRINT_PREFIX) {
            return Some(entry_fp.to_owned());
        }
    }
    None
}

/// Atomically save or update a `host nsh-fp:...` entry in an explicit `known_hosts` file path.
pub fn save_known_host_fp_to(path: &Path, host: &str, fp: &str) -> Result<()> {
    let key = normalize_host_key(host);
    if key.is_empty() {
        bail!("known_hosts host key must not be empty");
    }
    let fp_trimmed = fp.trim();
    if !fp_trimmed.starts_with(FINGERPRINT_PREFIX) {
        bail!("invalid NSH host fingerprint '{fp_trimmed}' (expected '{FINGERPRINT_PREFIX}...')");
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create known_hosts parent dir {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut updated = false;

    if let Ok(existing) = fs::read_to_string(path) {
        for line in existing.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                let mut parts = trimmed.split_whitespace();
                if let Some(entry_host) = parts.next()
                    && normalize_host_key(entry_host) == key
                {
                    if !updated {
                        out_lines.push(format!("{key} {fp_trimmed}"));
                        updated = true;
                    }
                    continue;
                }
            }
            out_lines.push(line.to_owned());
        }
    }

    if !updated {
        out_lines.push(format!("{key} {fp_trimmed}"));
    }

    let mut serialized = out_lines.join("\n");
    serialized.push('\n');

    let tmp_path = path.with_extension(format!("known_hosts.tmp.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp_path)
            .with_context(|| format!("create temp known_hosts {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        f.write_all(serialized.as_bytes())
            .with_context(|| format!("write temp known_hosts {}", tmp_path.display()))?;
        f.sync_all()?;
    }

    fs::rename(&tmp_path, path)
        .with_context(|| format!("atomically update known_hosts {}", path.display()))?;
    Ok(())
}

fn normalize_host_key(host: &str) -> String {
    host.trim().to_ascii_lowercase()
}

// ============================================================================
// 2. Fast Direct Permanent `nshd` Probe (`try_direct_nshd`)
// ============================================================================

/// Attempt a fast 300 ms direct QUIC/H2 connection to a permanent `nshd` listening on
/// ports 4433/4434, verifying against `~/.nsh/known_hosts` (or discovering & pinning on first
/// contact) and automatically authenticating with `~/.ssh/id_ed25519` / `IdentityFile`.
///
/// - Returns `Ok(Some(mux))` if a permanent `nshd` accepted the connection in 1 RTT.
/// - Returns `Ok(None)` if no `nshd` is reachable (or auth requires SSH fallback).
/// - Returns `Err(_)` on a hard pinned fingerprint mismatch (MITM / host identity change).
pub async fn try_direct_nshd(spec: &TargetSpec) -> Result<Option<Arc<ClientSessionMux>>> {
    let ip = match tokio::time::timeout(DIRECT_PROBE_TIMEOUT, resolve_host_ip(&spec.host)).await {
        Ok(Ok(ip)) => ip,
        _ => return Ok(None),
    };
    let quic_addr = SocketAddr::new(ip, DEFAULT_QUIC_PORT);
    let h2_addr = SocketAddr::new(ip, DEFAULT_H2_PORT);
    try_direct_nshd_on(
        spec,
        quic_addr,
        h2_addr,
        &default_known_hosts_path(),
        DIRECT_PROBE_TIMEOUT,
    )
    .await
}

/// Testable core of [`try_direct_nshd`] accepting explicit socket addresses, `known_hosts` path,
/// and timeout budget.
pub async fn try_direct_nshd_on(
    spec: &TargetSpec,
    quic_addr: SocketAddr,
    h2_addr: SocketAddr,
    known_hosts_path: &Path,
    timeout: Duration,
) -> Result<Option<Arc<ClientSessionMux>>> {
    let explicit_or_cached_fp = spec
        .pinned_fp
        .clone()
        .or_else(|| load_known_host_fp_from(known_hosts_path, &spec.host));

    let (server_fp, was_unpinned) = match explicit_or_cached_fp {
        Some(fp) => (fp, false),
        None => {
            let Some(discovered) =
                probe_nshd_fingerprint(quic_addr, h2_addr, &spec.server_name, timeout).await
            else {
                return Ok(None);
            };
            (discovered, true)
        }
    };

    let mut cfg = AgileConfig::new(
        quic_addr,
        h2_addr,
        spec.server_name.clone(),
        Some(server_fp.clone()),
    );
    let timeout_ms = timeout.as_millis().clamp(50, 10_000) as u64;
    cfg.connect_timeout_ms = timeout_ms;
    cfg.hev3_delay_ms = (timeout_ms / 3).clamp(25, 100);
    if let Ok(term) = std::env::var("TERM")
        && !term.is_empty()
    {
        cfg.term = term;
    }

    let connect_res = tokio::time::timeout(
        timeout + Duration::from_millis(150),
        connect_agile_with_spec_auth(cfg, spec),
    )
    .await;

    match connect_res {
        Ok(Ok(mux)) => {
            if was_unpinned {
                let _ = save_known_host_fp_to(known_hosts_path, &spec.host, &server_fp);
            }
            Ok(Some(mux))
        }
        Ok(Err(err)) => {
            if !was_unpinned && is_fingerprint_mismatch_error(&err) {
                bail!(
                    "REMOTE HOST IDENTIFICATION HAS CHANGED for {}! Expected pinned fingerprint '{server_fp}': {err:#}",
                    spec.host
                );
            }
            debug!(
                host = %spec.host,
                error = %err,
                "fast direct nshd probe did not connect; will try SSH auto-bootstrap"
            );
            Ok(None)
        }
        Err(_) => {
            debug!(host = %spec.host, "fast direct nshd probe timed out");
            Ok(None)
        }
    }
}

fn is_fingerprint_mismatch_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("fingerprint mismatch")
        || msg.contains("invalid fingerprint")
        || msg.contains("invalid peer certificate")
        || msg.contains("bad certificate")
        || msg.contains("badcertificate")
        || msg.contains("error 42")
}

/// Discover a running `nshd`'s `nsh-fp:...` certificate fingerprint via fast QUIC `DoctorPing`
/// + peer TLS certificate inspection (with H2/TCP PQ TLS 1.3 fallback).
async fn probe_nshd_fingerprint(
    quic_addr: SocketAddr,
    h2_addr: SocketAddr,
    server_name: &str,
    timeout: Duration,
) -> Option<String> {
    let quic_done = Arc::new(Notify::new());
    let quic_done_q = Arc::clone(&quic_done);
    let sn_q = server_name.to_owned();
    let sn_h2 = server_name.to_owned();
    let h2_delay = Duration::from_millis((timeout.as_millis() as u64 / 3).clamp(25, 90));

    let quic_fut = async move {
        let res = probe_quic_fingerprint(quic_addr, &sn_q, timeout).await;
        if res.is_none() {
            quic_done_q.notify_one();
        }
        res
    };

    let h2_fut = async move {
        tokio::select! {
            _ = tokio::time::sleep(h2_delay) => {}
            _ = quic_done.notified() => {}
        }
        probe_tls_fingerprint_tcp(h2_addr, &sn_h2, timeout).await
    };

    tokio::pin!(quic_fut);
    tokio::pin!(h2_fut);

    let mut quic_finished = false;
    let mut h2_finished = false;

    loop {
        tokio::select! {
            res = &mut quic_fut, if !quic_finished => {
                quic_finished = true;
                if res.is_some() {
                    return res;
                }
                if h2_finished {
                    return None;
                }
            }
            res = &mut h2_fut, if !h2_finished => {
                h2_finished = true;
                if res.is_some() {
                    return res;
                }
                if quic_finished {
                    return None;
                }
            }
        }
    }
}

async fn probe_quic_fingerprint(
    quic_addr: SocketAddr,
    server_name: &str,
    timeout: Duration,
) -> Option<String> {
    let fut = async {
        let carrier = QuicClient::connect_with_timeout(quic_addr, server_name, None, timeout)
            .await
            .ok()?;

        // Send a read-only DoctorPing to verify the endpoint speaks NSH L5.5.
        let nonce = now_unix_us();
        carrier
            .send_frame(Frame::DoctorPing {
                nonce,
                timestamp_us: nonce,
            })
            .await
            .ok()?;

        let mut discovered_fp: Option<String> = None;
        if let Ok(Frame::DoctorPong {
            server_info_json, ..
        }) = carrier.recv_frame().await
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&server_info_json)
            && let Some(fp) = val.get("fingerprint").and_then(|v| v.as_str())
            && fp.starts_with(FINGERPRINT_PREFIX)
        {
            discovered_fp = Some(fp.to_owned());
        }

        if discovered_fp.is_none()
            && let Some(peer_id) = carrier.connection().peer_identity()
            && let Ok(certs) = peer_id.downcast::<Vec<CertificateDer<'static>>>()
            && let Some(leaf) = certs.first()
        {
            discovered_fp = Some(cert_fingerprint(leaf.as_ref()));
        }

        carrier.close();
        discovered_fp
    };

    tokio::time::timeout(timeout, fut).await.ok().flatten()
}

async fn probe_tls_fingerprint_tcp(
    h2_addr: SocketAddr,
    server_name: &str,
    timeout: Duration,
) -> Option<String> {
    let fut = async {
        let mut tcp = tokio::net::TcpStream::connect(h2_addr).await.ok()?;
        let _ = tcp.set_nodelay(true);
        let client_tls =
            build_client_tls_config(None, vec![b"h2".to_vec(), NSH_ALPN.to_vec()]).ok()?;
        let sni = ServerName::try_from(server_name.to_owned()).ok()?;
        let mut conn = rustls::ClientConnection::new(client_tls, sni).ok()?;

        let mut read_buf = [0u8; 4096];
        let mut write_buf = Vec::with_capacity(4096);

        while conn.is_handshaking() {
            while conn.wants_write() {
                write_buf.clear();
                let n = conn.write_tls(&mut write_buf).ok()?;
                if n == 0 {
                    break;
                }
                tcp.write_all(&write_buf[..n]).await.ok()?;
            }
            if conn.wants_read() {
                let n = tcp.read(&mut read_buf).await.ok()?;
                if n == 0 {
                    return None;
                }
                let mut slice = &read_buf[..n];
                while !slice.is_empty() {
                    let consumed = conn.read_tls(&mut slice).ok()?;
                    if consumed == 0 {
                        break;
                    }
                    conn.process_new_packets().ok()?;
                }
            }
        }

        while conn.wants_write() {
            write_buf.clear();
            let n = conn.write_tls(&mut write_buf).ok()?;
            if n == 0 {
                break;
            }
            tcp.write_all(&write_buf[..n]).await.ok()?;
        }

        verify_connection_pq(&conn).ok()?;
        let leaf = conn.peer_certificates()?.first()?;
        Some(cert_fingerprint(leaf.as_ref()))
    };

    tokio::time::timeout(timeout, fut).await.ok().flatten()
}

// ============================================================================
// 3. Day-0 Zero-Setup Auto-Bootstrap (`bootstrap_ephemeral_session`)
// ============================================================================

/// Locate the local `nshd` binary (`current_exe().parent().join("nshd")`, falling back to `$PATH`).
pub fn locate_local_nshd() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("nshd");
        if sibling.is_file() {
            return Some(sibling);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("nshd");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Build the base `ssh` argument list honoring `user`, `port`, `IdentityFile`, `ProxyJump`,
/// `ProxyCommand`, and `-F` without including the trailing `-- <host> <cmd>`.
pub fn build_ssh_base_args(spec: &TargetSpec) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(ref cfg_path) = spec.ssh_config_path {
        args.push("-F".into());
        args.push(cfg_path.to_string_lossy().into_owned());
    }
    if let Some(port) = spec.ssh_port
        && port != 22
    {
        args.push("-p".into());
        args.push(port.to_string());
    }
    if let Some(ref user) = spec.user {
        args.push("-l".into());
        args.push(user.clone());
    }
    for id in &spec.identity_files {
        args.push("-i".into());
        args.push(id.to_string_lossy().into_owned());
    }
    if let Some(ref cfg) = spec.ssh_config {
        if let Some(ref jump) = cfg.proxy_jump {
            args.push("-J".into());
            args.push(jump.clone());
        }
        if let Some(ref proxy_cmd) = cfg.proxy_command {
            args.push("-o".into());
            args.push(format!("ProxyCommand={proxy_cmd}"));
        }
    }
    args
}

/// Build the POSIX remote shell command that launches an ephemeral, daemonized `nshd`
/// receiving its one-time auth token on stdin and printing 1-line JSON readiness to stdout.
pub fn build_ephemeral_launch_command(remote_bin_path: &str) -> String {
    let bin_q = shell_single_quote(remote_bin_path);
    let inner = format!(
        "exec 3<&0; {bin_q} --quic-listen 0.0.0.0:0 --h2-listen 0.0.0.0:0 \
         --auth-token-stdin --ephemeral --daemonize --print-ready <&3 &"
    );
    format!("sh -c {}", shell_single_quote(&inner))
}

/// Normalize OS names (`std::env::consts::OS` and `uname -s`) for platform comparison.
pub fn normalize_os(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "linux" => "linux".into(),
        "darwin" | "macos" => "macos".into(),
        "freebsd" => "freebsd".into(),
        "openbsd" => "openbsd".into(),
        "netbsd" => "netbsd".into(),
        other => other.to_owned(),
    }
}

/// Normalize CPU architecture names (`std::env::consts::ARCH` and `uname -m`).
pub fn normalize_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => "x86_64".into(),
        "aarch64" | "arm64" => "aarch64".into(),
        other => other.to_owned(),
    }
}

/// Day-0 Zero-Setup Auto-Bootstrap over SSH:
/// 1. Probes remote OS/arch and cache dir (`BootstrapSpec::build_probe_command`).
/// 2. Uploads local `nshd` with BLAKE3 verification if not cached yet.
/// 3. Starts an ephemeral daemonized `nshd` with a 256-bit one-time token over stdin.
/// 4. Connects via `AgileSessionClient::connect` to the announced ephemeral QUIC/H2 ports
///    with pinned fingerprint and bearer token.
/// 5. Falls back transparently to legacy SSH if `AutoBootstrap=no`, arch differs, or
///    ephemeral ports are firewalled.
pub async fn bootstrap_ephemeral_session(spec: &TargetSpec) -> Result<AutoConnectOutcome> {
    if spec
        .ssh_config
        .as_ref()
        .is_some_and(|cfg| !cfg.auto_bootstrap_enabled())
    {
        return Ok(AutoConnectOutcome::FallbackLegacySsh(
            "AutoBootstrap=no in ssh config".into(),
        ));
    }

    let Some(local_nshd) = locate_local_nshd() else {
        return Ok(AutoConnectOutcome::FallbackLegacySsh(
            "local nshd binary not found alongside nsh or on $PATH".into(),
        ));
    };

    let local_os = normalize_os(std::env::consts::OS);
    let local_arch = normalize_arch(std::env::consts::ARCH);
    let bootstrap_spec = match BootstrapSpec::from_binary_path(
        &local_nshd,
        format!("{local_os} {local_arch}"),
        env!("CARGO_PKG_VERSION"),
    ) {
        Ok(s) => s,
        Err(err) => {
            return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                "failed to hash local nshd: {err}"
            )));
        }
    };

    let base_args = build_ssh_base_args(spec);

    // Step 1: Probe remote platform & cache status over SSH.
    let probe_cmd = bootstrap_spec.build_probe_command();
    let probe_out = Command::new("ssh")
        .args(&base_args)
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "--"])
        .arg(&spec.host)
        .arg(&probe_cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await;

    let probe_out = match probe_out {
        Ok(out) => out,
        Err(err) => {
            return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                "failed to execute ssh probe: {err}"
            )));
        }
    };

    if !probe_out.status.success() {
        let stderr = String::from_utf8_lossy(&probe_out.stderr);
        let first_line = stderr.lines().next().unwrap_or("ssh probe failed").trim();
        return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
            "ssh probe exited {:?} ({first_line})",
            probe_out.status.code()
        )));
    }

    let probe = match parse_probe_output(&String::from_utf8_lossy(&probe_out.stdout)) {
        Ok(p) => p,
        Err(err) => {
            return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                "unrecognized remote probe output: {err}"
            )));
        }
    };

    // Step 2: Check OS / arch compatibility.
    let remote_os = normalize_os(&probe.os);
    let remote_arch = normalize_arch(&probe.arch);
    if remote_os != local_os || remote_arch != local_arch {
        return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
            "remote platform {}/{} differs from local {}/{}",
            probe.os, probe.arch, local_os, local_arch
        )));
    }

    // Step 3: Stream local nshd into remote cache if not already present.
    if !probe.cached {
        eprintln!(
            "nsh: first-time setup on {} (~6 MB, zero root)...",
            spec.host
        );
        let install_cmd = match bootstrap_spec.build_install_command(&probe.cache_dir) {
            Ok(c) => c,
            Err(err) => {
                return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                    "build remote install command: {err}"
                )));
            }
        };

        let mut child = match Command::new("ssh")
            .args(&base_args)
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--"])
            .arg(&spec.host)
            .arg(&install_cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(err) => {
                return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                    "failed to spawn ssh binary upload: {err}"
                )));
            }
        };

        if let Some(mut stdin) = child.stdin.take() {
            let mut file = match tokio::fs::File::open(&local_nshd).await {
                Ok(f) => f,
                Err(err) => {
                    let _ = child.kill().await;
                    return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                        "open local nshd for upload: {err}"
                    )));
                }
            };
            if let Err(err) = tokio::io::copy(&mut file, &mut stdin).await {
                let _ = child.kill().await;
                return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                    "stream nshd over ssh stdin: {err}"
                )));
            }
            let _ = stdin.shutdown().await;
        }

        let install_out = match child.wait_with_output().await {
            Ok(o) => o,
            Err(err) => {
                return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                    "wait for ssh binary upload: {err}"
                )));
            }
        };

        if !install_out.status.success() {
            let stderr = String::from_utf8_lossy(&install_out.stderr);
            let reason = stderr.lines().next().unwrap_or("upload failed").trim();
            return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                "remote nshd upload failed ({reason})"
            )));
        }
    }

    // Step 4: Start ephemeral daemonized nshd with 256-bit one-time token on stdin.
    let token = generate_ephemeral_token_hex();
    let launch_cmd = build_ephemeral_launch_command(&probe.bin_path);

    let mut launch_child = match Command::new("ssh")
        .args(&base_args)
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--"])
        .arg(&spec.host)
        .arg(&launch_cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                "failed to launch ephemeral nshd over ssh: {err}"
            )));
        }
    };

    if let Some(mut stdin) = launch_child.stdin.take() {
        let token_line = format!("{token}\n");
        if let Err(err) = stdin.write_all(token_line.as_bytes()).await {
            let _ = launch_child.kill().await;
            return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                "write ephemeral token to ssh stdin: {err}"
            )));
        }
        let _ = stdin.shutdown().await;
    }

    let Some(stdout) = launch_child.stdout.take() else {
        let _ = launch_child.kill().await;
        return Ok(AutoConnectOutcome::FallbackLegacySsh(
            "missing stdout pipe from ephemeral nshd launch".into(),
        ));
    };

    let ready = match tokio::time::timeout(
        Duration::from_secs(10),
        read_ephemeral_ready_line(stdout),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            let _ = launch_child.kill().await;
            return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                "ephemeral nshd did not report readiness: {err}"
            )));
        }
        Err(_) => {
            let _ = launch_child.kill().await;
            return Ok(AutoConnectOutcome::FallbackLegacySsh(
                "timed out waiting for ephemeral nshd readiness".into(),
            ));
        }
    };

    // Wait briefly for ssh to finish now that daemonized nshd detached stdio.
    let _ = tokio::time::timeout(Duration::from_secs(2), launch_child.wait()).await;

    // Step 5: Connect via AgileSessionClient to ephemeral QUIC/H2 ports with pinned FP + token.
    let host_ip = match resolve_host_ip(&spec.host).await {
        Ok(ip) => ip,
        Err(err) => {
            return Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
                "resolve host '{}' IP for ephemeral NSH ports: {err}",
                spec.host
            )));
        }
    };

    let quic_addr = SocketAddr::new(host_ip, ready.quic_port);
    let h2_addr = SocketAddr::new(host_ip, ready.h2_port);

    let mut cfg = AgileConfig::new(
        quic_addr,
        h2_addr,
        spec.server_name.clone(),
        Some(ready.fingerprint),
    );
    cfg.connect_timeout_ms = EPHEMERAL_CONNECT_TIMEOUT.as_millis() as u64;
    let base_term = std::env::var("TERM")
        .ok()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "xterm-256color".to_owned());
    cfg.term = encode_term_with_token(&base_term, &token);

    match tokio::time::timeout(
        EPHEMERAL_CONNECT_TIMEOUT + Duration::from_millis(500),
        AgileSessionClient::connect(cfg),
    )
    .await
    {
        Ok(Ok(client)) => Ok(AutoConnectOutcome::Connected(ClientSessionMux::new(client))),
        Ok(Err(err)) => Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
            "ephemeral NSH ports {}/{} unreachable ({err})",
            ready.quic_port, ready.h2_port
        ))),
        Err(_) => Ok(AutoConnectOutcome::FallbackLegacySsh(format!(
            "ephemeral NSH ports {}/{} timed out (possibly firewalled)",
            ready.quic_port, ready.h2_port
        ))),
    }
}

async fn read_ephemeral_ready_line<R: tokio::io::AsyncRead + Unpin>(
    stdout: R,
) -> Result<EphemeralReadyLine> {
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            bail!("EOF before JSON ready line");
        }
        let trimmed = line.trim();
        if trimmed.starts_with('{')
            && let Ok(parsed) = serde_json::from_str::<EphemeralReadyLine>(trimmed)
            && parsed.ready
        {
            return Ok(parsed);
        }
    }
}

// ============================================================================
// 4. Smart Connection Orchestrator (`connect_smart`)
// ============================================================================

/// Connect intelligently to `spec`:
/// - When `spec.explicit_nsh_endpoint` is `true` (`--quic`, `--h2`, or inline `:port`),
///   connects directly via [`connect_target`], preserving 100% of explicit endpoint behavior.
/// - When `spec.explicit_nsh_endpoint` is `false` (plain `user@host` or `~/.ssh/config` alias),
///   tries fast 300 ms direct permanent `nshd` first, then automatic Day-0 SSH auto-bootstrap.
pub async fn connect_smart(
    spec: &TargetSpec,
    allow_ssh_fallback: bool,
) -> Result<AutoConnectOutcome> {
    if spec.explicit_nsh_endpoint {
        let mux = connect_target(spec).await?;
        return Ok(AutoConnectOutcome::Connected(mux));
    }

    // Step 1: Fast direct probe for permanent `nshd` on 4433/4434.
    if let Some(mux) = try_direct_nshd(spec).await? {
        return Ok(AutoConnectOutcome::Connected(mux));
    }

    // Step 2: Day-0 Zero-Setup Auto-Bootstrap over SSH.
    let outcome = bootstrap_ephemeral_session(spec).await?;
    match outcome {
        AutoConnectOutcome::Connected(mux) => Ok(AutoConnectOutcome::Connected(mux)),
        AutoConnectOutcome::FallbackLegacySsh(reason) => {
            if allow_ssh_fallback {
                Ok(AutoConnectOutcome::FallbackLegacySsh(reason))
            } else {
                bail!("could not establish NSH session to {}: {reason}", spec.host);
            }
        }
    }
}

// ============================================================================
// 5. Permanent Remote Server Installer (`nsh install-server <host>`)
// ============================================================================

/// Install `nshd` (and `nsh` if present) on a remote host over SSH with BLAKE3 verification,
/// configure a persistent `nshd.service` unit (`KillMode=process`), start it, save the server's
/// `nsh-fp:...` into local `~/.nsh/known_hosts`, and print a 4-line summary.
pub async fn install_remote_server(
    host: &str,
    ssh_config_opt: Option<&Path>,
    binary_opt: Option<&Path>,
    system_mode: bool,
) -> Result<()> {
    let overrides = TargetOverrides {
        ssh_config_path: ssh_config_opt.map(Path::to_path_buf),
        ..Default::default()
    };
    let spec = TargetSpec::parse(host, &overrides)?;

    let local_nshd = match binary_opt {
        Some(p) => {
            if !p.is_file() {
                bail!("specified --binary '{}' does not exist", p.display());
            }
            p.to_path_buf()
        }
        None => locate_local_nshd().ok_or_else(|| {
            anyhow!("could not locate local nshd binary; pass --binary /path/to/nshd")
        })?,
    };
    let local_nsh = local_nshd
        .parent()
        .map(|d| d.join("nsh"))
        .filter(|p| p.is_file());

    let local_os = normalize_os(std::env::consts::OS);
    let local_arch = normalize_arch(std::env::consts::ARCH);
    let nshd_spec = BootstrapSpec::from_binary_path(
        &local_nshd,
        format!("{local_os} {local_arch}"),
        env!("CARGO_PKG_VERSION"),
    )?;

    let base_args = build_ssh_base_args(&spec);
    let dest_dir = if system_mode {
        "/usr/local/bin"
    } else {
        "$HOME/.local/bin"
    };

    // 1. Upload `nshd` with exact byte-length + BLAKE3 verification.
    upload_verified_binary_over_ssh(
        &base_args,
        &spec.host,
        &local_nshd,
        &nshd_spec.expected_blake3_hex,
        nshd_spec.binary_size,
        dest_dir,
        "nshd",
        system_mode,
    )
    .await
    .context("upload verified nshd binary to remote host")?;

    // 2. Upload sibling `nsh` client binary if present.
    if let Some(ref nsh_path) = local_nsh
        && let Ok(nsh_spec) = BootstrapSpec::from_binary_path(
            nsh_path,
            format!("{local_os} {local_arch}"),
            env!("CARGO_PKG_VERSION"),
        )
    {
        let _ = upload_verified_binary_over_ssh(
            &base_args,
            &spec.host,
            nsh_path,
            &nsh_spec.expected_blake3_hex,
            nsh_spec.binary_size,
            dest_dir,
            "nsh",
            system_mode,
        )
        .await;
    }

    // 3. Configure systemd service (`~/.config/systemd/user/nshd.service`) and start it.
    let bin_exec_path = if system_mode {
        "/usr/local/bin/nshd"
    } else {
        "%h/.local/bin/nshd"
    };
    let service_unit = format!(
        "[Unit]\n\
         Description=NSH Post-Quantum Dual-Stack Server Daemon\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin_exec_path} --quic-listen 0.0.0.0:4433 --h2-listen 0.0.0.0:4434 \
         --authorized-keys %h/.ssh/authorized_keys --audit-log %h/.nsh/audit.jsonl\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         KillMode=process\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    );

    let setup_script = format!(
        "sh -c '\
        set -e; \
        mkdir -p \"$HOME/.config/systemd/user\" \"$HOME/.nsh\"; \
        cat > \"$HOME/.config/systemd/user/nshd.service\" <<\"EOF\"\n\
        {service_unit}\
        EOF\n\
        if command -v loginctl >/dev/null 2>&1; then \
            loginctl enable-linger \"${{USER:-$(id -un)}}\" >/dev/null 2>&1 || true; \
        fi; \
        if command -v systemctl >/dev/null 2>&1 && systemctl --user daemon-reload >/dev/null 2>&1 && systemctl --user enable --now nshd.service >/dev/null 2>&1; then \
            echo SYSTEMD_ACTIVE=1; \
        else \
            echo SYSTEMD_ACTIVE=0; \
        fi; \
        sleep 1; \
        if [ -f \"$HOME/.nsh/identity/fingerprint.txt\" ]; then \
            printf \"HOST_FP=%s\\n\" \"$(cat \"$HOME/.nsh/identity/fingerprint.txt\")\"; \
        fi\
        '"
    );

    let setup_out = Command::new("ssh")
        .args(&base_args)
        .arg("--")
        .arg(&spec.host)
        .arg(&setup_script)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("configure remote systemd nshd.service over ssh")?;

    if !setup_out.status.success() {
        bail!(
            "remote systemd setup failed: {}",
            String::from_utf8_lossy(&setup_out.stderr).trim()
        );
    }

    let setup_stdout = String::from_utf8_lossy(&setup_out.stdout);
    let mut systemd_active = false;
    let mut remote_fp: Option<String> = None;

    for line in setup_stdout.lines() {
        if let Some(v) = line.strip_prefix("SYSTEMD_ACTIVE=") {
            systemd_active = v.trim() == "1";
        } else if let Some(v) = line.strip_prefix("HOST_FP=") {
            let trimmed = v.trim();
            if trimmed.starts_with(FINGERPRINT_PREFIX) {
                remote_fp = Some(trimmed.to_owned());
            }
        }
    }

    // Fallback: probe live nshd over QUIC/H2 to discover fingerprint if file wasn't ready yet.
    if remote_fp.is_none()
        && systemd_active
        && let Ok(ip) = resolve_host_ip(&spec.host).await
    {
        let q = SocketAddr::new(ip, DEFAULT_QUIC_PORT);
        let h = SocketAddr::new(ip, DEFAULT_H2_PORT);
        remote_fp =
            probe_nshd_fingerprint(q, h, &spec.server_name, Duration::from_millis(1500)).await;
    }

    let fp_summary = match remote_fp {
        Some(ref fp) => {
            save_known_host_fp(&spec.host, fp)?;
            format!("{fp} (saved in ~/.nsh/known_hosts)")
        }
        None => "pending (will pin on first connect)".to_owned(),
    };

    if let Err(err) = crate::updater::record_managed_server(&crate::updater::ManagedServer::new(
        host,
        system_mode,
        ssh_config_opt.map(Path::to_path_buf),
    )) {
        eprintln!("nsh: warning: failed to record {host} in ~/.nsh/servers: {err:#}");
    }

    let installed_bin = if system_mode {
        "/usr/local/bin/nshd"
    } else {
        "~/.local/bin/nshd"
    };
    let service_line = if systemd_active {
        "systemd user unit active (~/.config/systemd/user/nshd.service)".to_owned()
    } else {
        format!(
            "systemd user bus inactive — start manually: nohup {installed_bin} \
             --quic-listen 0.0.0.0:4433 --h2-listen 0.0.0.0:4434 \
             --authorized-keys ~/.ssh/authorized_keys --audit-log ~/.nsh/audit.jsonl >/dev/null 2>&1 &"
        )
    };

    println!("Installed nshd on {host} ({installed_bin})");
    println!("Service:  {service_line}");
    println!("Host FP:  {fp_summary}");
    println!("Next time just run: nsh {host}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upload_verified_binary_over_ssh(
    base_args: &[String],
    host: &str,
    local_path: &Path,
    expected_blake3_hex: &str,
    expected_size: u64,
    dest_dir: &str,
    binary_name: &str,
    use_sudo: bool,
) -> Result<()> {
    let expected_hex = expected_blake3_hex.to_ascii_lowercase();
    let sudo_prefix = if use_sudo { "sudo " } else { "" };
    let install_cmd = format!(
        "sh -c '\
        set -e; \
        TMP=\"/tmp/.{binary_name}.upload.$$\"; \
        trap \"rm -f \\\"$TMP\\\"\" EXIT INT TERM; \
        head -c {expected_size} > \"$TMP\"; \
        ACTUAL_SZ=$(wc -c < \"$TMP\" | tr -d \" \"); \
        if [ \"$ACTUAL_SZ\" != \"{expected_size}\" ]; then exit 21; fi; \
        if command -v b3sum >/dev/null 2>&1; then \
            ACTUAL_HASH=$(b3sum --no-names \"$TMP\" 2>/dev/null || b3sum \"$TMP\" | awk \"{{print \\$1}}\"); \
            if [ \"$ACTUAL_HASH\" != \"{expected_hex}\" ]; then exit 22; fi; \
        fi; \
        chmod 755 \"$TMP\"; \
        {sudo_prefix}mkdir -p \"{dest_dir}\"; \
        {sudo_prefix}mv -f \"$TMP\" \"{dest_dir}/{binary_name}\"; \
        trap - EXIT INT TERM\
        '"
    );

    let mut child = Command::new("ssh")
        .args(base_args)
        .arg("--")
        .arg(host)
        .arg(&install_cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn ssh upload for {binary_name}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let mut file = tokio::fs::File::open(local_path)
            .await
            .with_context(|| format!("open {}", local_path.display()))?;
        tokio::io::copy(&mut file, &mut stdin)
            .await
            .with_context(|| format!("stream {binary_name} bytes over ssh"))?;
        let _ = stdin.shutdown().await;
    }

    let out = child
        .wait_with_output()
        .await
        .with_context(|| format!("wait for {binary_name} upload"))?;
    if !out.status.success() {
        bail!(
            "remote upload of {binary_name} failed (status={:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn now_unix_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicU64, Ordering};

    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use nsh_transfer::ssh_config::parse_ssh_config_str;

    use super::*;
    use crate::auth::format_openssh_ed25519_pubkey;
    use crate::server::{NshdAuthOptions, NshdConfig, NshdHandle};

    static AUTO_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = AUTO_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-autoconnect-test-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn localhost_ephemeral() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    fn write_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }

    /// Synthesize a valid unencrypted `openssh-key-v1` Ed25519 keypair for tests.
    fn make_test_ed25519_keypair(comment: &str) -> (String, String) {
        let mut seed = [0u8; 32];
        aws_lc_rs::rand::fill(&mut seed).unwrap();
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut pub_32 = [0u8; 32];
        pub_32.copy_from_slice(kp.public_key().as_ref());

        let mut pub_blob = Vec::new();
        write_ssh_string(&mut pub_blob, b"ssh-ed25519");
        write_ssh_string(&mut pub_blob, &pub_32);

        let mut priv_section = Vec::new();
        let checkint: u32 = 0xCAFE_BABE;
        priv_section.extend_from_slice(&checkint.to_be_bytes());
        priv_section.extend_from_slice(&checkint.to_be_bytes());
        write_ssh_string(&mut priv_section, b"ssh-ed25519");
        write_ssh_string(&mut priv_section, &pub_32);
        let mut sk64 = Vec::with_capacity(64);
        sk64.extend_from_slice(&seed);
        sk64.extend_from_slice(&pub_32);
        write_ssh_string(&mut priv_section, &sk64);
        write_ssh_string(&mut priv_section, comment.as_bytes());
        let pad_len = (8 - (priv_section.len() % 8)) % 8;
        for i in 1..=pad_len {
            priv_section.push(i as u8);
        }

        let mut outer = Vec::new();
        outer.extend_from_slice(b"openssh-key-v1\0");
        write_ssh_string(&mut outer, b"none");
        write_ssh_string(&mut outer, b"none");
        write_ssh_string(&mut outer, b"");
        outer.extend_from_slice(&1u32.to_be_bytes());
        write_ssh_string(&mut outer, &pub_blob);
        write_ssh_string(&mut outer, &priv_section);

        let b64 = BASE64_STANDARD.encode(&outer);
        let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

        let pub_line = format_openssh_ed25519_pubkey(&pub_32, comment);
        (pem, pub_line)
    }

    #[test]
    fn known_hosts_continuity_pinning_save_load_and_update() {
        let dir = temp_dir("known-hosts");
        let kh = dir.join("known_hosts");

        assert_eq!(load_known_host_fp_from(&kh, "prod.example.com"), None);

        let fp1 = "nsh-fp:0123456789abcdef0123456789abcdef";
        let fp2 = "nsh-fp:fedcba9876543210fedcba9876543210";
        let fp3 = "nsh-fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        save_known_host_fp_to(&kh, "Prod.Example.COM", fp1).unwrap();
        save_known_host_fp_to(&kh, "staging.example.com", fp2).unwrap();

        assert_eq!(
            load_known_host_fp_from(&kh, "prod.example.com").as_deref(),
            Some(fp1)
        );
        assert_eq!(
            load_known_host_fp_from(&kh, "STAGING.EXAMPLE.COM").as_deref(),
            Some(fp2)
        );

        // Updating an existing host replaces in-place without leaving duplicate lines.
        save_known_host_fp_to(&kh, "prod.example.com", fp3).unwrap();
        assert_eq!(
            load_known_host_fp_from(&kh, "prod.example.com").as_deref(),
            Some(fp3)
        );
        let raw = fs::read_to_string(&kh).unwrap();
        assert_eq!(
            raw.lines()
                .filter(|l| l.starts_with("prod.example.com "))
                .count(),
            1
        );

        // Reject invalid fingerprint format.
        assert!(save_known_host_fp_to(&kh, "bad.host", "not-a-fp").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_nsh_endpoint_detection_and_ssh_args() {
        // Plain host / user@host / -p 2222 -> explicit_nsh_endpoint == false.
        let plain = TargetSpec::parse("alice@vps.example.com", &TargetOverrides::default()).unwrap();
        assert!(!plain.explicit_nsh_endpoint);
        assert_eq!(plain.user.as_deref(), Some("alice"));
        assert_eq!(plain.host, "vps.example.com");
        assert!(plain.auth_token.is_none());

        let ssh_port_only = TargetSpec::parse(
            "bob@bastion.internal",
            &TargetOverrides {
                port: Some(2222),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!ssh_port_only.explicit_nsh_endpoint);
        assert_eq!(ssh_port_only.ssh_port, Some(2222));

        // Inline :port, :port1,port2, --quic, --h2 -> explicit_nsh_endpoint == true.
        let inline_one = TargetSpec::parse("127.0.0.1:4433", &TargetOverrides::default()).unwrap();
        assert!(inline_one.explicit_nsh_endpoint);

        let inline_two =
            TargetSpec::parse("127.0.0.1:4433,4434", &TargetOverrides::default()).unwrap();
        assert!(inline_two.explicit_nsh_endpoint);

        let v6_inline =
            TargetSpec::parse("alice@[::1]:5000,5001", &TargetOverrides::default()).unwrap();
        assert!(v6_inline.explicit_nsh_endpoint);

        let with_quic = TargetSpec::parse(
            "prod-box",
            &TargetOverrides {
                quic_addr: Some("10.0.0.1:4433".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(with_quic.explicit_nsh_endpoint);

        let with_h2 = TargetSpec::parse(
            "prod-box",
            &TargetOverrides {
                h2_addr: Some("10.0.0.1:4434".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(with_h2.explicit_nsh_endpoint);

        // Verify SSH base args preserve -F, -p, -l, -i, -J.
        let mut custom = TargetSpec::parse(
            "ops@10.20.30.40",
            &TargetOverrides {
                port: Some(2200),
                ssh_config_path: Some(PathBuf::from("/tmp/custom_ssh_cfg")),
                identity_files: vec![PathBuf::from("/tmp/my_id_ed25519")],
                ..Default::default()
            },
        )
        .unwrap();
        custom.ssh_config = Some(
            parse_ssh_config_str(
                "10.20.30.40",
                "Host 10.20.30.40\n  ProxyJump jump.example.com\n",
                None,
                None,
            )
            .unwrap(),
        );
        let args = build_ssh_base_args(&custom);
        assert_eq!(
            args,
            vec![
                "-F",
                "/tmp/custom_ssh_cfg",
                "-p",
                "2200",
                "-l",
                "ops",
                "-i",
                "/tmp/my_id_ed25519",
                "-J",
                "jump.example.com",
            ]
        );

        assert_eq!(normalize_os("Linux"), "linux");
        assert_eq!(normalize_os("Darwin"), "macos");
        assert_eq!(normalize_arch("amd64"), "x86_64");
        assert_eq!(normalize_arch("arm64"), "aarch64");
    }

    #[tokio::test]
    async fn automatic_ed25519_key_auth_and_known_hosts_pinning_against_live_nshd() {
        let dir = temp_dir("ed25519-live");
        let (pem_good, pub_line_good) = make_test_ed25519_keypair("authorized@nsh");
        let (pem_rogue, _pub_line_rogue) = make_test_ed25519_keypair("rogue@nsh");

        let auth_keys_path = dir.join("authorized_keys");
        fs::write(&auth_keys_path, format!("{pub_line_good}\n")).unwrap();
        let good_key_path = dir.join("id_ed25519_good");
        fs::write(&good_key_path, &pem_good).unwrap();
        let rogue_key_path = dir.join("id_ed25519_rogue");
        fs::write(&rogue_key_path, &pem_rogue).unwrap();
        let known_hosts_path = dir.join("known_hosts");

        let cfg = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle = NshdHandle::start_with_auth(
            cfg,
            NshdAuthOptions {
                auth_token: None,
                authorized_keys: Some(auth_keys_path),
                ephemeral: false,
            },
        )
        .await
        .expect("start key-authenticated nshd");

        // 1. Explicit TargetSpec with pinned_fp + authorized IdentityFile connects automatically!
        let explicit_target = format!("127.0.0.1:{},{}", handle.quic_addr.port(), handle.h2_addr.port());
        let good_spec = TargetSpec::parse(
            &explicit_target,
            &TargetOverrides {
                pinned_fp: Some(handle.fingerprint.clone()),
                identity_files: vec![good_key_path.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(good_spec.explicit_nsh_endpoint);
        let mux1 = connect_target(&good_spec)
            .await
            .expect("connect_target with authorized Ed25519 key must succeed");
        assert_eq!(handle.total_accepted_sessions(), 1);
        mux1.close().await;

        // 2. Rogue Ed25519 key on explicit TargetSpec is rejected with 401!
        let rogue_spec = TargetSpec::parse(
            &explicit_target,
            &TargetOverrides {
                pinned_fp: Some(handle.fingerprint.clone()),
                identity_files: vec![rogue_key_path],
                ..Default::default()
            },
        )
        .unwrap();
        let err = connect_target(&rogue_spec)
            .await
            .err()
            .expect("rogue key must be rejected");
        assert!(
            format!("{err:#}").contains("401"),
            "expected 401 rejection, got: {err:#}"
        );

        // 3. Fast direct probe (`try_direct_nshd_on`):
        //    a) First contact (no known_hosts entry): discovers FP via QUIC DoctorPing + cert,
        //       authenticates via Ed25519 key, and saves FP into known_hosts!
        let plain_spec = TargetSpec::parse(
            "127.0.0.1",
            &TargetOverrides {
                identity_files: vec![good_key_path.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!plain_spec.explicit_nsh_endpoint);
        let mux2 = try_direct_nshd_on(
            &plain_spec,
            handle.quic_addr,
            handle.h2_addr,
            &known_hosts_path,
            Duration::from_millis(1500),
        )
        .await
        .expect("first-contact direct probe must not error")
        .expect("first-contact direct probe must connect to live nshd");
        assert_eq!(
            load_known_host_fp_from(&known_hosts_path, "127.0.0.1").as_deref(),
            Some(handle.fingerprint.as_str())
        );
        mux2.close().await;

        //    b) Second contact (now pinned in known_hosts): connects directly in 1 RTT!
        let mux3 = try_direct_nshd_on(
            &plain_spec,
            handle.quic_addr,
            handle.h2_addr,
            &known_hosts_path,
            Duration::from_millis(1500),
        )
        .await
        .expect("pinned direct probe must not error")
        .expect("pinned direct probe must connect");
        assert_eq!(handle.total_accepted_sessions(), 3);
        mux3.close().await;

        //    c) Continuity pinning violation (wrong FP in known_hosts) -> hard error!
        save_known_host_fp_to(
            &known_hosts_path,
            "127.0.0.1",
            "nsh-fp:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        let mismatch = try_direct_nshd_on(
            &plain_spec,
            handle.quic_addr,
            handle.h2_addr,
            &known_hosts_path,
            Duration::from_millis(1500),
        )
        .await;
        assert!(
            mismatch.is_err(),
            "known_hosts fingerprint mismatch must hard-fail"
        );
        assert!(
            format!("{:#}", mismatch.err().unwrap()).contains("IDENTIFICATION HAS CHANGED"),
            "error should report host identification mismatch"
        );

        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn auto_bootstrap_disabled_falls_back_cleanly() {
        let mut spec = TargetSpec::parse("router.internal", &TargetOverrides::default()).unwrap();
        spec.ssh_config = Some(
            parse_ssh_config_str(
                "router.internal",
                "Host router.internal\n  AutoBootstrap no\n",
                None,
                None,
            )
            .unwrap(),
        );
        let outcome = bootstrap_ephemeral_session(&spec).await.unwrap();
        match outcome {
            AutoConnectOutcome::FallbackLegacySsh(reason) => {
                assert!(reason.contains("AutoBootstrap=no"), "unexpected reason: {reason}");
            }
            AutoConnectOutcome::Connected(_) => panic!("expected FallbackLegacySsh"),
        }
    }
}
