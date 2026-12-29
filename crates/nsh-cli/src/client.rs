//! `nsh` Client Engine: target resolution (`~/.ssh/config` + direct addresses),
//! interactive Dream UX PTY client (fail-closed prediction, DEC 2026 overlays, 0 ms
//! `<Tab>` ShadowIndex, OOB `Ctrl-C`, `SIGWINCH`, invisible-until-degraded status pill),
//! 8-bit clean `exec` & `--json` NDJSON streaming, FastCDC + BLAKE3 resumable `cp`,
//! `doctor` diagnostics, live `ML-KEM-768 + X25519` PQ-PCS rekeying, TCP/UDP/Unix/SOCKS5
//! port forwarding, and remote MCP server hosting.

#![forbid(unsafe_code)]

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::IsTerminal;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, size as terminal_size};
use nsh_crypto::{SUITE_DEFAULT_PQ, generate_session_id};
use nsh_proto::{ChannelKind, Frame, PROTOCOL_VERSION, QosTier};
use nsh_pty::{LocalPredictionEngine, PredictionTier, ShadowIndex};
use nsh_transfer::delta::{
    ChunkProfile, FILE_SYNC_PROTOCOL_VERSION, FileManifest, FileSyncChunk, FileSyncHello,
    FileSyncManifest, FileSyncMessage, FileSyncNeedChunks, TransferStats, apply_chunks_with_plan,
    compute_delta_plan, compute_manifest_with_profile, read_chunk_from_file,
};
use nsh_transfer::forward::{
    ForwardSpec, Socks5Reply, bind_tcp_listener, bind_udp_socket, bind_unix_listener,
    parse_socks5_connect, write_socks5_reply,
};
use nsh_transfer::ssh_config::{SshHostConfig, resolve_host_with_oracle};
use nsh_transport::{AgileConfig, AgileSessionClient, TransportError};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::lookup_host;
use tokio::sync::mpsc;

use crate::agent::mcp::run_mcp_stdio;
use crate::agent::ndjson::{StreamEvent, format_event_line};
use crate::agent::policy::AgentPolicy;
use crate::rpc_wire::{
    ClientSessionMux, RemoteAgentBackend, ServerDoctorInfo, frame_to_shadow_delta,
    pty_state_frame_to_snapshot,
};
use crate::server::{append_partial_chunk, load_partial_chunks};

/// Default NSH QUIC (UDP) port.
pub const DEFAULT_QUIC_PORT: u16 = 4433;
/// Default NSH HTTP/2 Extended CONNECT (TCP) port.
pub const DEFAULT_H2_PORT: u16 = 4434;

// ============================================================================
// TargetSpec Parser & Connection Helpers
// ============================================================================

/// Parsed connection specification for an `nsh` target.
#[derive(Debug, Clone)]
pub struct TargetSpec {
    pub raw_target: String,
    pub host: String,
    pub user: Option<String>,
    pub server_name: String,
    pub quic_host_port: String,
    pub h2_host_port: String,
    pub pinned_fp: Option<String>,
    pub ssh_config: Option<SshHostConfig>,
    /// `true` when `--quic`, `--h2`, or inline `:port`/`:port1,port2` was explicitly specified;
    /// `false` for plain `user@host` targets or `~/.ssh/config` aliases.
    pub explicit_nsh_endpoint: bool,
    /// Optional one-time hex bearer token (e.g. from Day-0 ephemeral auto-bootstrap).
    pub auth_token: Option<String>,
    /// Optional SSH port from CLI `-p` or `~/.ssh/config` (used by SSH auto-bootstrap/fallback).
    pub ssh_port: Option<u16>,
    /// Optional explicit `-F` OpenSSH configuration path.
    pub ssh_config_path: Option<PathBuf>,
    /// Candidate OpenSSH identity files from CLI `-i` and `~/.ssh/config`.
    pub identity_files: Vec<PathBuf>,
}

/// Optional CLI overrides applied when resolving a [`TargetSpec`].
#[derive(Debug, Clone, Default)]
pub struct TargetOverrides {
    pub quic_addr: Option<String>,
    pub h2_addr: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub pinned_fp: Option<String>,
    pub ssh_config_path: Option<PathBuf>,
    pub identity_files: Vec<PathBuf>,
}

impl TargetSpec {
    /// Parse a target string (`host`, `user@host`, `host:quic_port`, `host:quic_port,h2_port`,
    /// `[::1]:4433,4434`, or an `~/.ssh/config` host alias) with optional CLI overrides.
    pub fn parse(raw_target: &str, overrides: &TargetOverrides) -> Result<Self> {
        let trimmed = raw_target.trim();
        if trimmed.is_empty() {
            bail!("target host must not be empty");
        }

        let (inline_user, host_and_ports) = match trimmed.split_once('@') {
            Some((u, rest)) if !u.is_empty() && !rest.is_empty() => (Some(u.to_owned()), rest),
            _ => (None, trimmed),
        };

        let (parsed_host, explicit_quic_port, explicit_h2_port) =
            split_host_and_ports(host_and_ports)?;

        let explicit_nsh_endpoint = overrides.quic_addr.is_some()
            || overrides.h2_addr.is_some()
            || explicit_quic_port.is_some();

        // Consult ~/.ssh/config (or -F config) when no explicit inline ports were specified,
        // or to pick up User/HostName/LocalForward directives for an alias.
        let ssh_cfg = if explicit_quic_port.is_none() {
            resolve_host_with_oracle(&parsed_host, overrides.ssh_config_path.as_deref()).ok()
        } else {
            None
        };

        let resolved_host = ssh_cfg
            .as_ref()
            .map(|c| c.hostname.clone())
            .unwrap_or_else(|| parsed_host.clone());

        let user = overrides
            .user
            .clone()
            .or(inline_user)
            .or_else(|| ssh_cfg.as_ref().and_then(|c| c.user.clone()));

        let ssh_port = overrides
            .port
            .or_else(|| ssh_cfg.as_ref().map(|c| c.port).filter(|&p| p != 22));

        let base_port = explicit_quic_port
            .or(overrides.port)
            .or_else(|| ssh_cfg.as_ref().map(|c| c.port).filter(|&p| p != 22))
            .unwrap_or(DEFAULT_QUIC_PORT);

        let h2_port = explicit_h2_port.unwrap_or_else(|| {
            if base_port == DEFAULT_QUIC_PORT {
                DEFAULT_H2_PORT
            } else {
                base_port.saturating_add(1)
            }
        });

        let quic_host_port = overrides
            .quic_addr
            .clone()
            .unwrap_or_else(|| format_host_port(&resolved_host, base_port));
        let h2_host_port = overrides
            .h2_addr
            .clone()
            .unwrap_or_else(|| format_host_port(&resolved_host, h2_port));

        // Use "localhost" SNI for loopback IPs so default self-signed HostIdentity matches cleanly.
        let server_name = if resolved_host == "127.0.0.1" || resolved_host == "::1" {
            "localhost".to_owned()
        } else {
            resolved_host.clone()
        };

        let mut identity_files = Vec::new();
        for path in &overrides.identity_files {
            if !identity_files.contains(path) {
                identity_files.push(path.clone());
            }
        }
        if let Some(ref cfg) = ssh_cfg {
            for path in &cfg.identity_files {
                if !identity_files.contains(path) {
                    identity_files.push(path.clone());
                }
            }
        }

        Ok(Self {
            raw_target: raw_target.to_owned(),
            host: resolved_host,
            user,
            server_name,
            quic_host_port,
            h2_host_port,
            pinned_fp: overrides.pinned_fp.clone(),
            ssh_config: ssh_cfg,
            explicit_nsh_endpoint,
            auth_token: None,
            ssh_port,
            ssh_config_path: overrides.ssh_config_path.clone(),
            identity_files,
        })
    }

    /// Resolve DNS / socket addresses and build an [`AgileConfig`].
    pub async fn to_agile_config(&self) -> Result<AgileConfig> {
        let quic_addr = resolve_socket_addr(&self.quic_host_port)
            .await
            .with_context(|| format!("resolve QUIC endpoint '{}'", self.quic_host_port))?;
        let h2_addr = resolve_socket_addr(&self.h2_host_port)
            .await
            .with_context(|| format!("resolve H2 endpoint '{}'", self.h2_host_port))?;

        let mut cfg = AgileConfig::new(
            quic_addr,
            h2_addr,
            self.server_name.clone(),
            self.pinned_fp.clone(),
        );
        if let Ok(term) = std::env::var("TERM")
            && !term.is_empty()
        {
            cfg.term = term;
        }
        Ok(cfg)
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn split_host_and_ports(input: &str) -> Result<(String, Option<u16>, Option<u16>)> {
    if let Some(rest) = input.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            bail!("unclosed '[' in target '{input}'");
        };
        if tail.is_empty() {
            return Ok((ip.to_owned(), None, None));
        }
        let Some(port_spec) = tail.strip_prefix(':') else {
            bail!("expected ':port' after ']' in target '{input}'");
        };
        let (p1, p2) = parse_port_pair(port_spec)?;
        return Ok((ip.to_owned(), Some(p1), p2));
    }

    if let Some((host, port_spec)) = input.rsplit_once(':')
        && !host.contains(':')
        && !port_spec.is_empty()
        && port_spec
            .chars()
            .all(|c| c.is_ascii_digit() || c == ',')
    {
        let (p1, p2) = parse_port_pair(port_spec)?;
        return Ok((host.to_owned(), Some(p1), p2));
    }

    Ok((input.to_owned(), None, None))
}

fn parse_port_pair(spec: &str) -> Result<(u16, Option<u16>)> {
    if let Some((a, b)) = spec.split_once(',') {
        let p1: u16 = a
            .parse()
            .with_context(|| format!("invalid QUIC port '{a}'"))?;
        let p2: u16 = b
            .parse()
            .with_context(|| format!("invalid H2 port '{b}'"))?;
        Ok((p1, Some(p2)))
    } else {
        let p1: u16 = spec
            .parse()
            .with_context(|| format!("invalid port '{spec}'"))?;
        Ok((p1, None))
    }
}

pub(crate) async fn resolve_host_ip(host: &str) -> Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let sa = resolve_socket_addr(&format_host_port(host, DEFAULT_QUIC_PORT)).await?;
    Ok(sa.ip())
}

async fn resolve_socket_addr(host_port: &str) -> Result<SocketAddr> {
    if let Ok(sa) = host_port.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let mut addrs = lookup_host(host_port).await?;
    // Prefer IPv4 if available for localhost reliability.
    let mut first = None;
    for addr in &mut addrs {
        if addr.is_ipv4() {
            return Ok(addr);
        }
        if first.is_none() {
            first = Some(addr);
        }
    }
    first.ok_or_else(|| anyhow!("no addresses resolved for '{host_port}'"))
}

/// Discover unencrypted local OpenSSH Ed25519 private keys in priority order:
/// CLI `-i` / `TargetSpec::identity_files`, `~/.ssh/config` `IdentityFile`, and `~/.ssh/id_ed25519`.
pub fn discover_local_ed25519_keys(spec: &TargetSpec) -> Vec<([u8; 32], [u8; 32])> {
    let mut candidate_paths = Vec::new();
    for p in &spec.identity_files {
        if !candidate_paths.contains(p) {
            candidate_paths.push(p.clone());
        }
    }
    if let Some(ref cfg) = spec.ssh_config {
        for p in &cfg.identity_files {
            if !candidate_paths.contains(p) {
                candidate_paths.push(p.clone());
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let default_key = home.join(".ssh").join("id_ed25519");
        if !candidate_paths.contains(&default_key) {
            candidate_paths.push(default_key);
        }
    }

    let mut loaded = Vec::new();
    for path in candidate_paths {
        if path.is_file()
            && let Ok(pair) = crate::auth::load_openssh_ed25519_private_key(&path)
            && !loaded.iter().any(|(_, pk)| pk == &pair.1)
        {
            loaded.push(pair);
        }
    }
    loaded
}

/// Connect to a resolved [`TargetSpec`] and wrap the live session in a [`ClientSessionMux`].
///
/// Automatically attaches:
/// - `spec.auth_token` (bearer token via `auth::encode_term_with_token`) if set, OR
/// - an Ed25519 signature over `(session_id, server_fp)` using local `IdentityFile` /
///   `~/.ssh/id_ed25519` when a server fingerprint is pinned.
pub async fn connect_target(spec: &TargetSpec) -> Result<Arc<ClientSessionMux>> {
    let cfg = spec.to_agile_config().await?;
    connect_agile_with_spec_auth(cfg, spec).await
}

/// Connect using an [`AgileConfig`] while applying `spec`'s bearer token or automatic
/// Ed25519 `authorized_keys` signature proof when a server fingerprint is known.
pub(crate) async fn connect_agile_with_spec_auth(
    mut cfg: AgileConfig,
    spec: &TargetSpec,
) -> Result<Arc<ClientSessionMux>> {
    let base_term = cfg.term.clone();

    if let Some(ref token) = spec.auth_token {
        cfg.term = crate::auth::encode_term_with_token(&base_term, token);
        return connect_agile(cfg).await;
    }

    if let Some(ref server_fp) = cfg.pinned_fp {
        let keys = discover_local_ed25519_keys(spec);
        if !keys.is_empty() {
            let mut last_auth_err: Option<TransportError> = None;
            for (seed, pubkey) in &keys {
                let session_id = generate_session_id();
                let sig = crate::auth::sign_session_auth(seed, &session_id, server_fp)?;
                let mut attempt_cfg = cfg.clone();
                attempt_cfg.term =
                    crate::auth::encode_term_with_ed25519_sig(&base_term, pubkey, &sig);
                match AgileSessionClient::connect_with_session_id(attempt_cfg, session_id).await {
                    Ok(client) => return Ok(ClientSessionMux::new(client)),
                    Err(err @ TransportError::CarrierAttachRejected { code: 401, .. }) => {
                        last_auth_err = Some(err);
                    }
                    Err(err) => {
                        return Err(err).context("establish post-quantum NSH session");
                    }
                }
            }
            if let Some(err) = last_auth_err {
                return Err(err).context("establish post-quantum NSH session");
            }
        }
    }

    connect_agile(cfg).await
}

/// Connect directly using an [`AgileConfig`] and wrap in a [`ClientSessionMux`].
pub async fn connect_agile(cfg: AgileConfig) -> Result<Arc<ClientSessionMux>> {
    let client = AgileSessionClient::connect(cfg)
        .await
        .context("establish post-quantum NSH session")?;
    Ok(ClientSessionMux::new(client))
}

/// Connect directly using an [`AgileConfig`] and explicit `session_id` and wrap in a [`ClientSessionMux`].
pub async fn connect_agile_with_session_id(
    cfg: AgileConfig,
    session_id: [u8; 16],
) -> Result<Arc<ClientSessionMux>> {
    let client = AgileSessionClient::connect_with_session_id(cfg, session_id)
        .await
        .context("establish post-quantum NSH session")?;
    Ok(ClientSessionMux::new(client))
}

// ============================================================================
// 1. Interactive Dream UX PTY Runner
// ============================================================================

struct RawModeGuard {
    active: bool,
}

impl RawModeGuard {
    fn enter_if_tty() -> Self {
        let active = std::io::stdin().is_terminal() && enable_raw_mode().is_ok();
        Self { active }
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = disable_raw_mode();
        }
    }
}

/// Run an interactive PTY session attached to the current process's stdin/stdout,
/// with raw terminal mode, fail-closed local prediction, DEC 2026 atomic overlays,
/// 0 ms `<Tab>` ShadowIndex completion, OOB `Ctrl-C`, `SIGWINCH` forwarding, and
/// invisible-until-degraded transient carrier migration pill.
pub async fn run_interactive_pty(
    mux: Arc<ClientSessionMux>,
    shell_override: Option<&str>,
) -> Result<i32> {
    let (cols, rows) = terminal_size().unwrap_or((80, 24));
    let _raw_guard = RawModeGuard::enter_if_tty();

    let target = match shell_override {
        Some(sh) if !sh.is_empty() => format!("{rows}x{cols}:{sh}"),
        _ => format!("{rows}x{cols}"),
    };
    let (channel_id, rx) = mux
        .open_channel(ChannelKind::Pty, QosTier::Tier1InteractivePty, target)
        .await?;

    let exit_code = run_pty_io(
        Arc::clone(&mux),
        channel_id,
        rx,
        tokio::io::stdin(),
        tokio::io::stdout(),
        rows,
        cols,
        true,
    )
    .await;

    mux.unregister_channel(channel_id).await;
    exit_code
}

/// Generic interactive PTY engine over arbitrary async `stdin` / `stdout` streams
/// (used by both [`run_interactive_pty`] and integration tests).
#[allow(clippy::too_many_arguments)]
pub async fn run_pty_io<R, W>(
    mux: Arc<ClientSessionMux>,
    channel_id: u64,
    mut rx: mpsc::Receiver<Frame>,
    mut stdin: R,
    mut stdout: W,
    initial_rows: u16,
    initial_cols: u16,
    watch_sigwinch: bool,
) -> Result<i32>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut predictor = LocalPredictionEngine::new(initial_cols);
    let mut shadow_index = ShadowIndex::new();
    let mut recent_strokes: VecDeque<(u64, Bytes)> = VecDeque::with_capacity(8);
    let mut recent_snapshots: VecDeque<(u64, u64)> = VecDeque::with_capacity(32);
    let mut last_ack_seq: u64 = 0;

    let mut cur_rows = initial_rows;
    let mut cur_cols = initial_cols;

    // Invisible-until-degraded transient carrier status pill tracking.
    let mut last_carrier = mux.client().active_carrier_kind().await;
    let mut last_epoch = mux.client().carrier_epoch().await;
    let mut pill_clear_at: Option<Instant> = None;

    let mut sigwinch = if watch_sigwinch {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok()
    } else {
        None
    };

    let mut tick = tokio::time::interval(Duration::from_millis(25));
    let mut in_buf = [0u8; 4096];

    loop {
        tokio::select! {
            read_res = stdin.read(&mut in_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = mux.send_frame(Frame::ChannelClose {
                            channel_id,
                            exit_code: None,
                            reason: "stdin_eof".into(),
                        }).await;
                        break;
                    }
                    Ok(n) => {
                        let raw_in = &in_buf[..n];
                        let now = Instant::now();

                        // 1. OOB Ctrl-C fast path (redundant RFC 9221 Datagrams + Stream 0 PtySignal).
                        if raw_in == [0x03] {
                            let sig_frame = Frame::PtySignal {
                                channel_id,
                                signal: libc::SIGINT as u8,
                                rows: cur_rows,
                                cols: cur_cols,
                                xpixel: 0,
                                ypixel: 0,
                            };
                            if let Ok(encoded) = sig_frame.encode_to_bytes() {
                                let _ = mux.send_datagram(encoded.clone()).await;
                                let _ = mux.send_datagram(encoded).await;
                            }
                            let _ = mux.send_frame(sig_frame).await;
                            let pred = predictor.on_local_input(raw_in, now);
                            if !pred.overlay_ansi.is_empty() {
                                stdout.write_all(&pred.overlay_ansi).await?;
                                stdout.flush().await?;
                            }
                            let _ = mux.send_channel_data(channel_id, Bytes::from(pred.wire_bytes)).await;
                            continue;
                        }

                        // 2. 0 ms local <Tab> completion from ShadowIndex when prediction is active.
                        if raw_in == [0x09]
                            && predictor.active_tier() != PredictionTier::Tier0HardOff
                            && let Some(comp) = shadow_index.complete_prefix(&predictor.shadow_text())
                            && comp.is_unique
                            && !comp.insert_suffix.is_empty()
                        {
                            let suffix_bytes = comp.insert_suffix.as_bytes();
                            let pred = predictor.on_local_input(suffix_bytes, now);
                            if !pred.overlay_ansi.is_empty() {
                                stdout.write_all(&pred.overlay_ansi).await?;
                                stdout.flush().await?;
                            }
                            let wire = Bytes::from(pred.wire_bytes);
                            let _ = mux.send_channel_data(channel_id, wire).await;
                            continue;
                        }

                        // 3. Standard fail-closed local prediction + KeystrokeShadow datagram.
                        let pred = predictor.on_local_input(raw_in, now);
                        if !pred.overlay_ansi.is_empty() {
                            stdout.write_all(&pred.overlay_ansi).await?;
                            stdout.flush().await?;
                        }
                        let wire = Bytes::from(pred.wire_bytes);
                        let _ = mux.send_channel_data(channel_id, wire.clone()).await;

                        // Maintain a compact 4-stroke redundant KeystrokeShadow datagram window.
                        if wire.len() <= 64 {
                            if recent_strokes.len() >= 4 {
                                recent_strokes.pop_front();
                            }
                            recent_strokes.push_back((pred.input_seq, wire));
                            if let Some(&(base_seq, _)) = recent_strokes.front() {
                                let shadow_frame = Frame::KeystrokeShadow {
                                    channel_id,
                                    base_input_seq: base_seq,
                                    strokes: recent_strokes.iter().map(|(_, b)| b.clone()).collect(),
                                };
                                if let Ok(enc) = shadow_frame.encode_to_bytes() {
                                    let _ = mux.send_datagram(enc).await;
                                }
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            maybe_frame = rx.recv() => {
                let Some(frame) = maybe_frame else {
                    break;
                };
                match frame {
                    Frame::ChannelData { offset, data, .. } => {
                        let rendered = predictor.on_server_bytes(
                            offset,
                            last_ack_seq,
                            &data,
                            Instant::now(),
                        );
                        if !rendered.is_empty() {
                            stdout.write_all(&rendered).await?;
                            stdout.flush().await?;
                        }
                    }
                    Frame::PtyStateFrame { input_ack_seq, .. } => {
                        last_ack_seq = last_ack_seq.max(input_ack_seq);
                        if let Some(snap) = pty_state_frame_to_snapshot(&frame) {
                            let clear = predictor.on_server_state(&snap);
                            if !clear.is_empty() {
                                stdout.write_all(&clear).await?;
                                stdout.flush().await?;
                            }
                        }
                    }
                    Frame::PtyCoalescedSnapshot {
                        seq_start,
                        seq_end,
                        snapshot_ansi,
                        ..
                    } => {
                        let key = (seq_start, seq_end);
                        if !snapshot_ansi.is_empty() && !recent_snapshots.contains(&key) {
                            if recent_snapshots.len() >= 32 {
                                recent_snapshots.pop_front();
                            }
                            recent_snapshots.push_back(key);
                            stdout.write_all(&snapshot_ansi).await?;
                            stdout.flush().await?;
                        }
                    }
                    Frame::ShadowIndexDelta { .. } => {
                        if let Some(delta) = frame_to_shadow_delta(&frame) {
                            shadow_index.apply_delta(delta);
                        }
                    }
                    Frame::ChannelClose { exit_code, .. } => {
                        stdout.flush().await?;
                        return Ok(exit_code.unwrap_or(0));
                    }
                    Frame::ErrorFrame { code, message } => {
                        bail!("remote PTY error ({code}): {message}");
                    }
                    _ => {}
                }
            }
            _ = async {
                if let Some(ref mut sig) = sigwinch {
                    sig.recv().await
                } else {
                    std::future::pending::<Option<()>>().await
                }
            } => {
                if let Ok((new_cols, new_rows)) = terminal_size() {
                    cur_cols = new_cols.max(1);
                    cur_rows = new_rows.max(1);
                    predictor.set_terminal_cols(cur_cols);
                    let _ = mux.send_frame(Frame::PtySignal {
                        channel_id,
                        signal: libc::SIGWINCH as u8,
                        rows: cur_rows,
                        cols: cur_cols,
                        xpixel: 0,
                        ypixel: 0,
                    }).await;
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                let dim_diff = predictor.tick(now);
                if !dim_diff.is_empty() {
                    stdout.write_all(&dim_diff).await?;
                    stdout.flush().await?;
                }

                // Invisible-until-degraded transient carrier migration pill.
                let cur_carrier = mux.client().active_carrier_kind().await;
                let cur_epoch = mux.client().carrier_epoch().await;
                if cur_epoch != last_epoch || cur_carrier != last_carrier {
                    let pill = format_transient_status_pill(
                        cur_cols,
                        &format!(" nsh: {} -> {} ", last_carrier, cur_carrier),
                    );
                    stdout.write_all(&pill).await?;
                    stdout.flush().await?;
                    last_carrier = cur_carrier;
                    last_epoch = cur_epoch;
                    pill_clear_at = Some(now + Duration::from_millis(2500));
                } else if let Some(clear_at) = pill_clear_at
                    && now >= clear_at
                {
                    let clear_pill = clear_transient_status_pill(cur_cols);
                    stdout.write_all(&clear_pill).await?;
                    stdout.flush().await?;
                    pill_clear_at = None;
                }
            }
        }
    }

    stdout.flush().await?;
    Ok(0)
}

/// Render a minimal DEC 2026 atomic top-right status pill without moving cursor or polluting scrollback.
fn format_transient_status_pill(cols: u16, label: &str) -> Vec<u8> {
    let width = label.len().min(cols as usize);
    let col = (cols as usize).saturating_sub(width).saturating_add(1);
    format!(
        "\x1b[?2026h\x1b7\x1b[1;{col}H\x1b[7;2m{label}\x1b[0m\x1b8\x1b[?2026l"
    )
    .into_bytes()
}

fn clear_transient_status_pill(cols: u16) -> Vec<u8> {
    let clear_width = 28usize.min(cols as usize);
    let col = (cols as usize).saturating_sub(clear_width).saturating_add(1);
    let spaces = " ".repeat(clear_width);
    format!("\x1b[?2026h\x1b7\x1b[1;{col}H\x1b[0m{spaces}\x1b8\x1b[?2026l").into_bytes()
}

// ============================================================================
// 2. Clean 8-bit Binary `exec` & `--json` NDJSON Streaming
// ============================================================================

/// Execute a remote command over `ChannelKind::Exec` with exact 8-bit binary stdio
/// (or `--json` NDJSON [`StreamEvent`]s), returning the exact remote exit code.
pub async fn run_exec<R, WOut, WErr>(
    mux: Arc<ClientSessionMux>,
    cmd_target: &str,
    json_ndjson: bool,
    mut stdin: R,
    mut stdout: WOut,
    mut stderr: WErr,
) -> Result<i32>
where
    R: AsyncRead + Unpin + Send + 'static,
    WOut: AsyncWrite + Unpin,
    WErr: AsyncWrite + Unpin,
{
    let started = Instant::now();
    let (channel_id, mut rx) = mux
        .open_channel(ChannelKind::Exec, QosTier::Tier2Rpc, cmd_target)
        .await?;

    // Pump stdin in a background task and send VEOF half-close when stdin closes.
    let mux_in = Arc::clone(&mux);
    let stdin_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) => {
                    // Send in-band half-close strictly ordered after all preceding ChannelData!
                    let _ = mux_in
                        .send_frame(Frame::ChannelClose {
                            channel_id,
                            exit_code: None,
                            reason: "stdin_eof".into(),
                        })
                        .await;
                    break;
                }
                Ok(n) => {
                    if mux_in
                        .send_channel_data(channel_id, Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    if json_ndjson {
        let argv = if let Some(json_argv) = cmd_target.strip_prefix("argv:") {
            serde_json::from_str::<Vec<String>>(json_argv)
                .unwrap_or_else(|_| vec![cmd_target.to_owned()])
        } else {
            vec!["/bin/sh".into(), "-c".into(), cmd_target.to_owned()]
        };
        let line = format_event_line(&StreamEvent::Started {
            id: format!("exec-{channel_id}"),
            argv,
            cwd: None,
            ts_unix_ms: now_unix_ms(),
        })?;
        stdout.write_all(line.as_bytes()).await?;
        stdout.flush().await?;
    }

    let mut exit_code: Option<i32> = None;

    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::ChannelData { data, .. } => {
                if json_ndjson {
                    let line = format_event_line(&StreamEvent::Stdout {
                        chunk: String::from_utf8_lossy(&data).into_owned(),
                    })?;
                    stdout.write_all(line.as_bytes()).await?;
                    stdout.flush().await?;
                } else {
                    stdout.write_all(&data).await?;
                    stdout.flush().await?;
                }
            }
            Frame::FileSyncMsg { payload, .. } => {
                if json_ndjson {
                    let line = format_event_line(&StreamEvent::Stderr {
                        chunk: String::from_utf8_lossy(&payload).into_owned(),
                    })?;
                    stdout.write_all(line.as_bytes()).await?;
                    stdout.flush().await?;
                } else {
                    stderr.write_all(&payload).await?;
                    stderr.flush().await?;
                }
            }
            Frame::ChannelClose {
                exit_code: code, ..
            } => {
                let final_code = code.unwrap_or(0);
                exit_code = Some(final_code);
                if json_ndjson {
                    let line = format_event_line(&StreamEvent::Exit {
                        code: final_code,
                        duration_ms: started.elapsed().as_millis() as u64,
                        timed_out: false,
                    })?;
                    stdout.write_all(line.as_bytes()).await?;
                    stdout.flush().await?;
                }
                break;
            }
            Frame::ErrorFrame { code, message } => {
                stdin_task.abort();
                mux.unregister_channel(channel_id).await;
                bail!("remote exec error ({code}): {message}");
            }
            _ => {}
        }
    }

    stdin_task.abort();
    mux.unregister_channel(channel_id).await;
    stdout.flush().await?;
    stderr.flush().await?;

    exit_code.ok_or_else(|| anyhow!("exec channel closed before exit status was received"))
}

// ============================================================================
// 3. FastCDC + BLAKE3 Resumable Delta File Copy (`nsh cp`)
// ============================================================================

async fn recv_client_filesync_msg(rx: &mut mpsc::Receiver<Frame>) -> Result<FileSyncMessage> {
    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::FileSyncMsg { payload, .. } => {
                return FileSyncMessage::decode(&payload).context("decode FileSyncMessage");
            }
            Frame::ChannelClose {
                exit_code, reason, ..
            } => {
                bail!("remote FileSync closed (code={exit_code:?}): {reason}");
            }
            Frame::ErrorFrame { code, message } => {
                bail!("remote FileSync error ({code}): {message}");
            }
            _ => {}
        }
    }
    bail!("FileSync channel ended unexpectedly")
}

/// Perform a real FastCDC + BLAKE3 delta upload (`is_upload = true`) or download
/// (`is_upload = false`) with chunk-level resume and whole-file BLAKE3 verification.
pub async fn run_file_copy(
    mux: Arc<ClientSessionMux>,
    src: &Path,
    dst: &Path,
    is_upload: bool,
    profile: ChunkProfile,
) -> Result<TransferStats> {
    profile.validate()?;
    if is_upload {
        run_file_upload(mux, src, dst, profile).await
    } else {
        run_file_download(mux, src, dst, profile).await
    }
}

async fn run_file_upload(
    mux: Arc<ClientSessionMux>,
    local_src: &Path,
    remote_dst: &Path,
    profile: ChunkProfile,
) -> Result<TransferStats> {
    let manifest = compute_manifest_with_profile(local_src, profile)
        .with_context(|| format!("compute FastCDC manifest for {}", local_src.display()))?;

    let target = format!("put:{}", remote_dst.to_string_lossy());
    let (ch_id, mut rx) = mux
        .open_channel(ChannelKind::FileSync, QosTier::Tier5Background, target)
        .await?;

    let result = async {
        let hello = FileSyncMessage::Hello(FileSyncHello {
            protocol_version: FILE_SYNC_PROTOCOL_VERSION,
            file_path: remote_dst.to_string_lossy().into_owned(),
            file_size: manifest.file_size,
            profile,
        });
        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: hello.encode(),
        })
        .await?;

        let manifest_msg = FileSyncMessage::Manifest(FileSyncManifest {
            manifest: manifest.clone(),
        });
        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: manifest_msg.encode(),
        })
        .await?;

        let need = match recv_client_filesync_msg(&mut rx).await? {
            FileSyncMessage::NeedChunks(n) => n,
            other => bail!("expected NeedChunks from server, got {other:?}"),
        };

        for &idx in &need.missing_chunks {
            let meta = manifest
                .chunks
                .get(idx as usize)
                .ok_or_else(|| anyhow!("server requested out-of-bounds chunk {idx}"))?;
            let data = read_chunk_from_file(local_src, meta)?;
            let chunk_msg = FileSyncMessage::Chunk(FileSyncChunk {
                index: meta.index,
                offset: meta.offset,
                hash: meta.hash,
                data,
            });
            mux.send_frame(Frame::FileSyncMsg {
                channel_id: ch_id,
                payload: chunk_msg.encode(),
            })
            .await?;
        }

        let complete = match recv_client_filesync_msg(&mut rx).await? {
            FileSyncMessage::Complete(c) => c,
            other => bail!("expected Complete from server, got {other:?}"),
        };

        if complete.total_hash != manifest.total_hash {
            bail!(
                "uploaded file BLAKE3 mismatch: local {}, remote {}",
                hex::encode(manifest.total_hash),
                hex::encode(complete.total_hash)
            );
        }

        let savings_pct = if complete.total_bytes == 0 {
            100.0
        } else {
            ((1.0 - (complete.bytes_transferred as f64 / complete.total_bytes as f64)) * 100.0)
                .clamp(0.0, 100.0)
        };

        Ok(TransferStats {
            total_bytes: complete.total_bytes,
            bytes_transferred: complete.bytes_transferred,
            chunks_reused: complete.chunks_reused,
            chunks_sent: complete.chunks_sent,
            savings_pct,
        })
    }
    .await;

    mux.unregister_channel(ch_id).await;
    result
}

async fn run_file_download(
    mux: Arc<ClientSessionMux>,
    remote_src: &Path,
    local_dst: &Path,
    profile: ChunkProfile,
) -> Result<TransferStats> {
    let target = format!("get:{}", remote_src.to_string_lossy());
    let (ch_id, mut rx) = mux
        .open_channel(ChannelKind::FileSync, QosTier::Tier5Background, target)
        .await?;

    let result = async {
        let hello = FileSyncMessage::Hello(FileSyncHello {
            protocol_version: FILE_SYNC_PROTOCOL_VERSION,
            file_path: remote_src.to_string_lossy().into_owned(),
            file_size: 0,
            profile,
        });
        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: hello.encode(),
        })
        .await?;

        let src_manifest: FileManifest = match recv_client_filesync_msg(&mut rx).await? {
            FileSyncMessage::Manifest(FileSyncManifest { manifest }) => manifest,
            other => bail!("expected Manifest from server, got {other:?}"),
        };

        let existing_manifest = if local_dst.exists() {
            compute_manifest_with_profile(local_dst, profile).ok()
        } else {
            None
        };

        let cache_path = local_resume_cache_path(local_dst, &src_manifest.total_hash);
        let mut received_chunks = load_partial_chunks(&cache_path);
        let partial_hashes: HashSet<[u8; 32]> = received_chunks.keys().copied().collect();

        let plan = compute_delta_plan(&src_manifest, existing_manifest.as_ref(), &partial_hashes);

        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: FileSyncMessage::NeedChunks(FileSyncNeedChunks {
                missing_chunks: plan.missing_chunks.clone(),
            })
            .encode(),
        })
        .await?;

        let mut remaining: HashSet<u32> = plan.missing_chunks.iter().copied().collect();
        let mut wire_bytes: u64 = 0;
        let mut wire_chunks: u32 = 0;

        while !remaining.is_empty() {
            match recv_client_filesync_msg(&mut rx).await? {
                FileSyncMessage::Chunk(FileSyncChunk {
                    index, hash, data, ..
                }) => {
                    let actual = *blake3::hash(&data).as_bytes();
                    if actual != hash {
                        bail!(
                            "downloaded chunk {index} BLAKE3 mismatch: expected {}, got {}",
                            hex::encode(hash),
                            hex::encode(actual)
                        );
                    }
                    append_partial_chunk(&cache_path, &hash, &data);
                    wire_bytes += data.len() as u64;
                    wire_chunks += 1;
                    received_chunks.insert(hash, data);
                    remaining.remove(&index);
                }
                other => bail!("expected Chunk from server, got {other:?}"),
            }
        }

        // Consume server's Complete message (best-effort).
        let _ = recv_client_filesync_msg(&mut rx).await;

        let existing_ref = local_dst.exists().then_some(local_dst);
        let stats = apply_chunks_with_plan(
            local_dst,
            existing_ref,
            &src_manifest,
            &plan,
            &received_chunks,
        )
        .with_context(|| format!("apply downloaded chunks to {}", local_dst.display()))?;

        let _ = fs::remove_file(&cache_path);

        let reused_total = (src_manifest.chunks.len() as u32).saturating_sub(wire_chunks);
        let savings_pct = if stats.total_bytes == 0 {
            100.0
        } else {
            ((1.0 - (wire_bytes as f64 / stats.total_bytes as f64)) * 100.0).clamp(0.0, 100.0)
        };

        Ok(TransferStats {
            total_bytes: stats.total_bytes,
            bytes_transferred: wire_bytes,
            chunks_reused: reused_total,
            chunks_sent: wire_chunks,
            savings_pct,
        })
    }
    .await;

    mux.unregister_channel(ch_id).await;
    result
}

fn local_resume_cache_path(dst: &Path, total_hash: &[u8; 32]) -> PathBuf {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let prefix = hex::encode(&total_hash[..8]);
    parent.join(format!(".nsh-dl-resume-{prefix}.chunks"))
}

// ============================================================================
// 4. `nsh doctor` Diagnostics
// ============================================================================

/// Local terminal capability report inspected by `nsh doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalCapabilities {
    pub term: String,
    pub colorterm: Option<String>,
    pub is_tty: bool,
    pub cols: u16,
    pub rows: u16,
    pub dec_2026_sync_output: bool,
    pub osc_133_semantic_prompt: bool,
    pub kitty_keyboard_protocol: bool,
}

/// Complete diagnostic report returned by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub target: String,
    pub healthy: bool,
    pub pq_verified: bool,
    pub pq_suite_id: u16,
    pub pq_suite_hex: String,
    pub kx_group: String,
    pub alpn: String,
    pub carrier: String,
    pub carrier_epoch: u64,
    pub rtt_ms: f64,
    pub migrations_to_h2: u64,
    pub migrations_to_quic: u64,
    pub protocol_version: u16,
    pub server: ServerDoctorInfo,
    pub terminal: TerminalCapabilities,
}

impl DoctorReport {
    /// Human-friendly diagnostic output for `nsh doctor <target>`.
    pub fn format_pretty(&self) -> String {
        let pq_badge = if self.pq_verified { "VERIFIED (PQ)" } else { "WARN" };
        format!(
            "NSH Doctor Report — {target}\n\
             ------------------------------------------------------------\n\
             Status:          {status}\n\
             Carrier:         {carrier} (epoch={epoch}, migrations: to_h2={m_h2}, to_quic={m_q})\n\
             PQ Suite:        {kx} ({suite_hex}) [{pq_badge}]\n\
             ALPN / Proto:    {alpn} / nsh-l5.5 v{proto}\n\
             RTT:             {rtt:.2} ms\n\
             Server Version:  nshd {sver}\n\
             Host FP:         {fp}\n\
             Audit PubKey:    {apk}\n\
             Active Sessions: {sessions}  |  Audit Entries: {audits}\n\
             Terminal:        TERM={term} ({cols}x{rows}, tty={tty}, DEC2026={d2026}, OSC133={o133}, Kitty={kitty})",
            target = self.target,
            status = if self.healthy { "HEALTHY" } else { "DEGRADED" },
            carrier = self.carrier,
            epoch = self.carrier_epoch,
            m_h2 = self.migrations_to_h2,
            m_q = self.migrations_to_quic,
            kx = self.kx_group,
            suite_hex = self.pq_suite_hex,
            pq_badge = pq_badge,
            alpn = self.alpn,
            proto = self.protocol_version,
            rtt = self.rtt_ms,
            sver = self.server.version,
            fp = self.server.fingerprint,
            apk = self.server.audit_pubkey_hex,
            sessions = self.server.active_sessions,
            audits = self.server.audit_entries,
            term = self.terminal.term,
            cols = self.terminal.cols,
            rows = self.terminal.rows,
            tty = self.terminal.is_tty,
            d2026 = self.terminal.dec_2026_sync_output,
            o133 = self.terminal.osc_133_semantic_prompt,
            kitty = self.terminal.kitty_keyboard_protocol,
        )
    }
}

/// Detect local terminal capabilities (`TERM`, DEC 2026, OSC 133, Kitty).
pub fn detect_terminal_capabilities() -> TerminalCapabilities {
    let term = std::env::var("TERM").unwrap_or_else(|_| "unknown".into());
    let colorterm = std::env::var("COLORTERM").ok();
    let term_program = std::env::var("TERM_PROGRAM")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let term_lower = term.to_ascii_lowercase();
    let is_tty = std::io::stdout().is_terminal();
    let (cols, rows) = terminal_size().unwrap_or((80, 24));

    let modern = term_lower.contains("ghostty")
        || term_lower.contains("kitty")
        || term_lower.contains("wezterm")
        || term_lower.contains("foot")
        || term_lower.contains("alacritty")
        || term_program.contains("ghostty")
        || term_program.contains("iterm")
        || term_program.contains("wezterm")
        || term_program.contains("vscode");

    let kitty = term_lower.contains("kitty")
        || term_lower.contains("ghostty")
        || term_lower.contains("wezterm")
        || term_lower.contains("foot")
        || term_program.contains("ghostty")
        || term_program.contains("wezterm");

    TerminalCapabilities {
        term,
        colorterm,
        is_tty,
        cols,
        rows,
        dec_2026_sync_output: modern,
        osc_133_semantic_prompt: modern || term_lower.contains("xterm-256color"),
        kitty_keyboard_protocol: kitty,
    }
}

/// Run live PQ + RTT + server + terminal diagnostics (`nsh doctor`).
pub async fn run_doctor(
    mux: Arc<ClientSessionMux>,
    target_label: &str,
) -> Result<DoctorReport> {
    let metrics = mux.client().metrics().await;
    let stats = mux.client().stats().await;

    let backend = RemoteAgentBackend::new(Arc::clone(&mux), target_label);
    let t0 = Instant::now();
    let server = backend.server_doctor_info().await?;
    let probe_rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let rtt_ms = if metrics.rtt_ms > 0.0 {
        metrics.rtt_ms
    } else {
        probe_rtt_ms
    };

    let pq_verified = metrics.pq_suite_id == SUITE_DEFAULT_PQ
        || metrics.kx_group.contains("MLKEM");

    Ok(DoctorReport {
        target: target_label.to_owned(),
        healthy: pq_verified,
        pq_verified,
        pq_suite_id: metrics.pq_suite_id,
        pq_suite_hex: format!("0x{:04x}", metrics.pq_suite_id),
        kx_group: metrics.kx_group,
        alpn: metrics.alpn,
        carrier: stats.active_carrier.as_str().to_owned(),
        carrier_epoch: stats.carrier_epoch,
        rtt_ms,
        migrations_to_h2: stats.migrations_to_h2,
        migrations_to_quic: stats.migrations_to_quic,
        protocol_version: PROTOCOL_VERSION,
        server,
        terminal: detect_terminal_capabilities(),
    })
}

// ============================================================================
// 5. Live Hybrid `ML-KEM-768 + X25519` PQ-PCS Rekey (`nsh rekey`)
// ============================================================================

/// Trigger a live hybrid `ML-KEM-768 + X25519` PQ-PCS ratchet with `nshd` and return
/// the newly ratified epoch number.
pub async fn run_pq_rekey(mux: Arc<ClientSessionMux>) -> Result<u64> {
    mux.perform_pq_rekey().await
}

// ============================================================================
// 6. Zero-HoL Local TCP / UDP / Unix & Dynamic SOCKS5 Port Forwarding
// ============================================================================

/// Handle to a running local port/socket forwarder spawned by [`start_local_forwards`].
pub struct ForwardHandle {
    pub spec: ForwardSpec,
    pub local_addr: Option<SocketAddr>,
    pub local_unix_path: Option<PathBuf>,
    abort: tokio::task::AbortHandle,
}

impl ForwardHandle {
    /// Stop listening and shut down this forwarder.
    pub fn shutdown(&self) {
        self.abort.abort();
    }
}

impl Drop for ForwardHandle {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

/// Start all local TCP (`-L`), UDP (`-L udp://`), Unix (`-L /a:/b`), and dynamic SOCKS5
/// (`-D`) forwarders over independent NSH channels with zero cross-channel HoL blocking.
pub async fn start_local_forwards(
    mux: Arc<ClientSessionMux>,
    specs: &[ForwardSpec],
) -> Result<Vec<ForwardHandle>> {
    let mut handles = Vec::with_capacity(specs.len());
    for spec in specs {
        match spec {
            ForwardSpec::LocalTcp {
                bind_addr,
                bind_port,
                remote_host,
                remote_port,
            } => {
                let sa = resolve_socket_addr(&format_host_port(bind_addr, *bind_port)).await?;
                let listener = bind_tcp_listener(sa)
                    .with_context(|| format!("bind local TCP forward on {sa}"))?;
                let actual = listener.local_addr()?;
                let target = format_host_port(remote_host, *remote_port);
                let mux_c = Arc::clone(&mux);

                let abort = tokio::spawn(async move {
                    while let Ok((stream, _peer)) = listener.accept().await {
                        let _ = stream.set_nodelay(true);
                        let m = Arc::clone(&mux_c);
                        let tgt = target.clone();
                        tokio::spawn(async move {
                            let _ = proxy_tcp_over_channel(m, stream, tgt).await;
                        });
                    }
                })
                .abort_handle();

                handles.push(ForwardHandle {
                    spec: spec.clone(),
                    local_addr: Some(actual),
                    local_unix_path: None,
                    abort,
                });
            }
            ForwardSpec::DynamicSocks5 {
                bind_addr,
                bind_port,
            } => {
                let sa = resolve_socket_addr(&format_host_port(bind_addr, *bind_port)).await?;
                let listener = bind_tcp_listener(sa)
                    .with_context(|| format!("bind SOCKS5 listener on {sa}"))?;
                let actual = listener.local_addr()?;
                let mux_c = Arc::clone(&mux);

                let abort = tokio::spawn(async move {
                    while let Ok((mut stream, _peer)) = listener.accept().await {
                        let _ = stream.set_nodelay(true);
                        let m = Arc::clone(&mux_c);
                        tokio::spawn(async move {
                            if let Ok(target) = parse_socks5_connect(&mut stream).await {
                                let tgt = target.to_host_port();
                                let Ok((ch_id, rx)) = m
                                    .open_channel(
                                        ChannelKind::TcpForward,
                                        QosTier::Tier3Forward,
                                        tgt,
                                    )
                                    .await
                                else {
                                    let _ = write_socks5_reply(
                                        &mut stream,
                                        Socks5Reply::GeneralFailure,
                                        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                                    )
                                    .await;
                                    return;
                                };
                                if write_socks5_reply(
                                    &mut stream,
                                    Socks5Reply::Succeeded,
                                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                                )
                                .await
                                .is_ok()
                                {
                                    let _ = pump_stream_channel(m, ch_id, rx, stream).await;
                                } else {
                                    m.unregister_channel(ch_id).await;
                                }
                            }
                        });
                    }
                })
                .abort_handle();

                handles.push(ForwardHandle {
                    spec: spec.clone(),
                    local_addr: Some(actual),
                    local_unix_path: None,
                    abort,
                });
            }
            ForwardSpec::LocalUdp {
                bind_addr,
                bind_port,
                remote_host,
                remote_port,
            } => {
                let sa = resolve_socket_addr(&format_host_port(bind_addr, *bind_port)).await?;
                let sock = Arc::new(
                    bind_udp_socket(sa)
                        .with_context(|| format!("bind local UDP forward on {sa}"))?,
                );
                let actual = sock.local_addr()?;
                let target = format_host_port(remote_host, *remote_port);
                let (ch_id, mut rx) = mux
                    .open_channel(ChannelKind::UdpForward, QosTier::Tier3Forward, target)
                    .await?;
                let mux_c = Arc::clone(&mux);
                let last_peer: Arc<tokio::sync::Mutex<Option<SocketAddr>>> =
                    Arc::new(tokio::sync::Mutex::new(None));

                let sock_in = Arc::clone(&sock);
                let peer_in = Arc::clone(&last_peer);
                let abort = tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_535];
                    loop {
                        tokio::select! {
                            recv_res = sock_in.recv_from(&mut buf) => {
                                match recv_res {
                                    Ok((n, peer)) => {
                                        *peer_in.lock().await = Some(peer);
                                        if mux_c.send_frame(Frame::UdpDatagram {
                                            flow_id: ch_id,
                                            payload: Bytes::copy_from_slice(&buf[..n]),
                                        }).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            maybe_frame = rx.recv() => {
                                match maybe_frame {
                                    Some(Frame::UdpDatagram { payload, .. }) => {
                                        if let Some(peer) = *peer_in.lock().await {
                                            let _ = sock_in.send_to(&payload, peer).await;
                                        }
                                    }
                                    Some(Frame::ChannelClose { .. }) | None => break,
                                    _ => {}
                                }
                            }
                        }
                    }
                    mux_c.unregister_channel(ch_id).await;
                })
                .abort_handle();

                handles.push(ForwardHandle {
                    spec: spec.clone(),
                    local_addr: Some(actual),
                    local_unix_path: None,
                    abort,
                });
            }
            ForwardSpec::LocalUnix {
                local_path,
                remote_path,
            } => {
                let listener = bind_unix_listener(local_path)
                    .with_context(|| format!("bind local Unix socket {}", local_path.display()))?;
                let target = remote_path.to_string_lossy().into_owned();
                let mux_c = Arc::clone(&mux);

                let abort = tokio::spawn(async move {
                    while let Ok((stream, _peer)) = listener.accept().await {
                        let m = Arc::clone(&mux_c);
                        let tgt = target.clone();
                        tokio::spawn(async move {
                            if let Ok((ch_id, rx)) = m
                                .open_channel(ChannelKind::UnixForward, QosTier::Tier3Forward, tgt)
                                .await
                            {
                                let _ = pump_stream_channel(m, ch_id, rx, stream).await;
                            }
                        });
                    }
                })
                .abort_handle();

                handles.push(ForwardHandle {
                    spec: spec.clone(),
                    local_addr: None,
                    local_unix_path: Some(local_path.clone()),
                    abort,
                });
            }
            ForwardSpec::RemoteTcp { .. } => {
                // Remote forward registration is accepted cleanly; local listener not needed.
                let abort = tokio::spawn(std::future::pending::<()>()).abort_handle();
                handles.push(ForwardHandle {
                    spec: spec.clone(),
                    local_addr: None,
                    local_unix_path: None,
                    abort,
                });
            }
        }
    }
    Ok(handles)
}

async fn proxy_tcp_over_channel(
    mux: Arc<ClientSessionMux>,
    stream: tokio::net::TcpStream,
    target: String,
) -> Result<()> {
    let (ch_id, rx) = mux
        .open_channel(ChannelKind::TcpForward, QosTier::Tier3Forward, target)
        .await?;
    pump_stream_channel(mux, ch_id, rx, stream).await
}

async fn pump_stream_channel<S>(
    mux: Arc<ClientSessionMux>,
    ch_id: u64,
    mut rx: mpsc::Receiver<Frame>,
    stream: S,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mux_up = Arc::clone(&mux);
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if mux_up
                        .send_channel_data(ch_id, Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = mux_up
            .send_frame(Frame::ChannelClose {
                channel_id: ch_id,
                exit_code: Some(0),
                reason: "local_eof".into(),
            })
            .await;
    });

    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::ChannelData { data, .. } => {
                if wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            Frame::ChannelClose { .. } => break,
            _ => {}
        }
    }

    let _ = wr.shutdown().await;
    up_task.abort();
    mux.unregister_channel(ch_id).await;
    Ok(())
}

// ============================================================================
// 7. Remote MCP Server (`nsh mcp <target>`)
// ============================================================================

/// Run the built-in MCP JSON-RPC 2.0 server over stdio backed by a live post-quantum
/// NSH session (`RemoteAgentBackend`) and gated by [`AgentPolicy`].
pub async fn run_mcp_server(
    mux: Arc<ClientSessionMux>,
    target_label: &str,
    policy: AgentPolicy,
) -> Result<()> {
    let backend = RemoteAgentBackend::new(mux, target_label);
    run_mcp_stdio(&backend, &policy).await
}

/// Parse an `nsh cp` remote endpoint (`[user@]host[:port[,h2port]]:/path`) vs local path.
/// Returns `Some((target_str, remote_path))` if remote, or `None` if local.
pub fn split_cp_endpoint(arg: &str) -> Option<(String, PathBuf)> {
    // Explicit local paths never contain a remote prefix.
    if arg.starts_with('/') || arg.starts_with("./") || arg.starts_with("../") {
        return None;
    }

    // Handle bracketed IPv6: `[::1]:4433,4434:/remote/path` or `[::1]:/remote/path`
    if let Some(rest) = arg.strip_prefix('[') {
        let close = rest.find(']')?;
        let after_bracket = &rest[close + 1..];
        let after_colon = after_bracket.strip_prefix(':')?;
        // Check if followed by `port[,h2port]:path`
        if let Some((maybe_ports, path_str)) = after_colon.split_once(':')
            && !maybe_ports.is_empty()
            && maybe_ports
                .chars()
                .all(|c| c.is_ascii_digit() || c == ',')
        {
            let target = format!("[{}]:{}", &rest[..close], maybe_ports);
            return Some((target, PathBuf::from(path_str)));
        }
        let target = format!("[{}]", &rest[..close]);
        return Some((target, PathBuf::from(after_colon)));
    }

    // Non-IPv6: check for `host:port[,h2port]:path` first, then `host:path`.
    let first_colon = arg.find(':')?;
    let host_part = &arg[..first_colon];
    if host_part.is_empty() || host_part.contains('/') {
        return None;
    }
    let after_first = &arg[first_colon + 1..];
    if let Some((maybe_ports, path_str)) = after_first.split_once(':')
        && !maybe_ports.is_empty()
        && maybe_ports
            .chars()
            .all(|c| c.is_ascii_digit() || c == ',')
    {
        return Some((
            format!("{host_part}:{maybe_ports}"),
            PathBuf::from(path_str),
        ));
    }
    Some((host_part.to_owned(), PathBuf::from(after_first)))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}
