//! Native Multi-Hop `ProxyJump` (`-J`), `ProxyCommand`, and `nsh -W host:port` Stdio
//! Forwarding with End-to-End Post-Quantum TLS 1.3 (`X25519MLKEM768`).
//!
//! Each hop establishes a local loopback TCP bridge backed by `ChannelKind::TcpForward`
//! over the preceding hop's live L5.5 session. The inner hop (and final target) then
//! performs a fresh end-to-end PQ TLS 1.3 handshake (`nsh-h2` control + `nsh-bulk/1`
//! high-speed PQ-TCP bulk file copy) directly with the destination `nshd`, verifying
//! the destination's pinned `nsh-fp:...` host fingerprint. Intermediate jump hosts
//! cannot decrypt, inspect, or MITM inner sessions, and local private keys never leave
//! the client machine.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use nsh_proto::{ChannelKind, Frame, QosTier};
use nsh_transport::AgileConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::{AbortHandle, JoinHandle};

use crate::client::{
    TargetOverrides, TargetSpec, connect_agile, connect_agile_with_spec_auth,
};
use crate::rpc_wire::ClientSessionMux;

/// Per-hop read/write buffer size for TCP tunnel & stdio forwarding (64 KiB).
const TUNNEL_BUF_BYTES: usize = 64 * 1024;

/// Background QUIC upgrade probe interval for TCP-tunneled inner hops (1 hour).
/// Inner hops run end-to-end PQ TLS over the jump host's TCP forward channel, so we
/// avoid periodic UDP upgrade probes against the unreachable dummy QUIC port.
const TUNNELED_QUIC_UPGRADE_INTERVAL_MS: u64 = 3_600_000;

/// Optional callback customizing `SessionInit.term` per hop during multi-hop setup.
///
/// Receives `(hop_index, target_spec, base_term)` where `0..hops.len()` are intermediate
/// jump hops and `hops.len()` is the final destination, returning the `term` string to send.
pub type HopAuthTermFn = Arc<dyn Fn(usize, &TargetSpec, &str) -> String + Send + Sync>;

// ============================================================================
// 1. OpenSSH `-J` / `ProxyJump` Spec Parser
// ============================================================================

/// A single parsed hop in an OpenSSH `-J` / `ProxyJump` chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpHop {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl JumpHop {
    /// Resolve this jump hop into a [`TargetSpec`], inheriting optional `-F` SSH config
    /// path and `-i` identity files from the caller.
    pub fn to_target_spec(
        &self,
        ssh_config_path: Option<&Path>,
        identity_files: &[PathBuf],
    ) -> Result<TargetSpec> {
        let overrides = TargetOverrides {
            user: self.user.clone(),
            port: self.port,
            ssh_config_path: ssh_config_path.map(Path::to_path_buf),
            identity_files: identity_files.to_vec(),
            ..Default::default()
        };
        let mut spec = TargetSpec::parse(&self.host, &overrides)?;
        if spec.pinned_fp.is_none() && !is_loopback_host(&spec.host) {
            spec.pinned_fp = crate::auto_connect::load_known_host_fp(&spec.host);
        }
        Ok(spec)
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" || trimmed == "::1"
}

/// Parse an OpenSSH `-J` / `ProxyJump` specification string into an ordered list of hops.
///
/// - Returns an empty `Vec` for `"none"` (case-insensitive) or empty/whitespace strings.
/// - Supports comma-separated hop chains (`jump1,user@jump2:4434,[::1]:4434`).
/// - Handles optional `user@`, bracketed IPv6 `[addr]:port` or `[addr]`, bare IPv6,
///   IPv4/hostname `host:port`, and bare `host`.
/// - Rejects empty hop segments, missing hosts, unclosed brackets, or invalid ports (`0`
///   or non-numeric).
pub fn parse_jump_spec(spec: &str) -> Result<Vec<JumpHop>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }

    let mut hops = Vec::new();
    for raw_seg in trimmed.split(',') {
        let seg = raw_seg.trim();
        if seg.is_empty() {
            bail!("empty hop segment in ProxyJump specification '{spec}'");
        }
        if seg.chars().any(char::is_whitespace) {
            bail!("whitespace is not allowed inside ProxyJump hop '{seg}'");
        }

        let (user, host_port) = match seg.rsplit_once('@') {
            Some((u, rest)) => {
                if u.is_empty() {
                    bail!("empty username before '@' in ProxyJump hop '{seg}'");
                }
                if rest.is_empty() {
                    bail!("missing host after '@' in ProxyJump hop '{seg}'");
                }
                (Some(u.to_owned()), rest)
            }
            None => (None, seg),
        };

        let (host, port) = parse_jump_host_port(host_port, seg)?;
        hops.push(JumpHop { user, host, port });
    }

    Ok(hops)
}

fn parse_jump_host_port(input: &str, raw_hop: &str) -> Result<(String, Option<u16>)> {
    if let Some(rest) = input.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            bail!("unclosed '[' in ProxyJump hop '{raw_hop}'");
        };
        if addr.is_empty() {
            bail!("empty bracketed host in ProxyJump hop '{raw_hop}'");
        }
        if tail.is_empty() {
            return Ok((addr.to_owned(), None));
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            bail!("unexpected characters after ']' in ProxyJump hop '{raw_hop}'");
        };
        let port = parse_nonzero_port(port_str, raw_hop)?;
        return Ok((addr.to_owned(), Some(port)));
    }

    if input.contains('[') || input.contains(']') {
        bail!("malformed brackets in ProxyJump hop '{raw_hop}'");
    }

    let colon_count = input.matches(':').count();
    if colon_count == 0 {
        if input.is_empty() {
            bail!("missing host in ProxyJump hop '{raw_hop}'");
        }
        return Ok((input.to_owned(), None));
    }

    if colon_count == 1 {
        let (host, port_str) = input
            .split_once(':')
            .expect("colon_count == 1 guarantees ':'");
        if host.is_empty() {
            bail!("missing host before ':' in ProxyJump hop '{raw_hop}'");
        }
        let port = parse_nonzero_port(port_str, raw_hop)?;
        return Ok((host.to_owned(), Some(port)));
    }

    // Multiple colons without brackets: only valid as a bare IPv6 address with no port.
    if input.parse::<Ipv6Addr>().is_ok() {
        return Ok((input.to_owned(), None));
    }

    bail!("invalid host/port syntax in ProxyJump hop '{raw_hop}' (wrap IPv6 addresses in '[...]')")
}

fn parse_nonzero_port(port_str: &str, raw_hop: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid port '{port_str}' in ProxyJump hop '{raw_hop}'");
    }
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("port out of range '{port_str}' in ProxyJump hop '{raw_hop}'"))?;
    if port == 0 {
        bail!("port 0 is not allowed in ProxyJump hop '{raw_hop}'");
    }
    Ok(port)
}

// ============================================================================
// 2. RAII Multi-Hop Lifecycle Guard (`JumpTunnelGuard`)
// ============================================================================

/// RAII lifecycle guard owning intermediate jump hop sessions, local loopback TCP bridge
/// tasks, and any optional `ProxyCommand` child process.
///
/// Calling [`JumpTunnelGuard::shutdown`] cleanly aborts all bridge listeners and active
/// forwarding tasks, terminates any owned `ProxyCommand` child process, and closes
/// intermediate hop muxes in reverse order (innermost first).
///
/// Dropping the guard aborts all bridge tasks and signals any owned child process to exit
/// so zero leaked tasks or sockets remain.
pub struct JumpTunnelGuard {
    hop_muxes: Vec<Arc<ClientSessionMux>>,
    bridge_tasks: Vec<JoinHandle<()>>,
    active_conn_aborts: Arc<StdMutex<Vec<AbortHandle>>>,
    proxy_child: Option<Child>,
}

impl JumpTunnelGuard {
    /// Create an empty guard holding no hops or background bridges.
    pub fn empty() -> Self {
        Self {
            hop_muxes: Vec::new(),
            bridge_tasks: Vec::new(),
            active_conn_aborts: Arc::new(StdMutex::new(Vec::new())),
            proxy_child: None,
        }
    }

    /// Number of intermediate jump host sessions owned by this guard.
    pub fn hop_count(&self) -> usize {
        self.hop_muxes.len()
    }

    /// Number of background loopback bridge listener tasks owned by this guard.
    pub fn bridge_count(&self) -> usize {
        self.bridge_tasks.len()
    }

    /// Attach a standalone `ProxyCommand` child process to be killed on shutdown/drop.
    pub fn attach_proxy_child(&mut self, child: Child) {
        self.proxy_child = Some(child);
    }

    fn abort_all_tasks(&mut self) {
        for handle in self.bridge_tasks.drain(..) {
            handle.abort();
        }
        if let Ok(mut aborts) = self.active_conn_aborts.lock() {
            for h in aborts.drain(..) {
                h.abort();
            }
        }
    }

    /// Gracefully shut down all loopback bridges, terminate any `ProxyCommand` child, and
    /// close intermediate hop sessions in reverse order (innermost first).
    pub async fn shutdown(mut self) {
        self.abort_all_tasks();

        if let Some(mut child) = self.proxy_child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }

        // Close intermediate hops innermost-first so outer hops remain alive while inner
        // close frames flush cleanly.
        for mux in self.hop_muxes.drain(..).rev() {
            mux.close().await;
        }
    }
}

impl Drop for JumpTunnelGuard {
    fn drop(&mut self) {
        self.abort_all_tasks();
        if let Some(ref mut child) = self.proxy_child {
            let _ = child.start_kill();
        }
    }
}

fn track_conn_abort(registry: &Arc<StdMutex<Vec<AbortHandle>>>, handle: AbortHandle) {
    if let Ok(mut guard) = registry.lock() {
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }
}

// ============================================================================
// 3. Local Loopback TCP Tunnel over `ChannelKind::TcpForward`
// ============================================================================

/// Bind a local loopback TCP listener (`127.0.0.1:0`) that forwards every incoming TCP
/// connection over a fresh `ChannelKind::TcpForward` channel on `hop_mux` targeting
/// `remote_target` (e.g. `"10.0.0.2:4434"` or `"127.0.0.1:14434"`).
///
/// Both `nsh-h2` (control) and `nsh-bulk/1` (high-speed PQ-TCP bulk file copy) connections
/// arriving on the returned `SocketAddr` are transparently forwarded through the jump host
/// with full end-to-end PQ TLS 1.3 security.
pub async fn open_hop_tcp_bridge(
    hop_mux: Arc<ClientSessionMux>,
    remote_target: impl Into<String>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let conn_aborts = Arc::new(StdMutex::new(Vec::new()));
    open_hop_tcp_bridge_tracked(hop_mux, remote_target.into(), conn_aborts).await
}

async fn open_hop_tcp_bridge_tracked(
    hop_mux: Arc<ClientSessionMux>,
    remote_target: String,
    active_conn_aborts: Arc<StdMutex<Vec<AbortHandle>>>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    if remote_target.trim().is_empty() {
        bail!("remote_target for hop TCP bridge must not be empty");
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind loopback TCP listener for jump hop bridge")?;
    let local_addr = listener
        .local_addr()
        .context("query local address of jump hop bridge listener")?;

    let accept_task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let mux_c = Arc::clone(&hop_mux);
            let target_c = remote_target.clone();
            let abort = tokio::spawn(async move {
                let _ = pump_tcp_over_channel(mux_c, stream, target_c).await;
            })
            .abort_handle();
            track_conn_abort(&active_conn_aborts, abort);
        }
    });

    Ok((local_addr, accept_task))
}

async fn pump_tcp_over_channel(
    mux: Arc<ClientSessionMux>,
    stream: TcpStream,
    remote_target: String,
) -> Result<()> {
    let (ch_id, mut rx) = mux
        .open_channel(ChannelKind::TcpForward, QosTier::Tier3Forward, remote_target)
        .await?;

    let (mut tcp_rd, mut tcp_wr) = stream.into_split();
    let mux_up = Arc::clone(&mux);
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; TUNNEL_BUF_BYTES];
        loop {
            match tcp_rd.read(&mut buf).await {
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

    let mut remote_closed = false;
    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::ChannelData { data, .. } => {
                if tcp_wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            Frame::ChannelClose { .. } | Frame::ErrorFrame { .. } => {
                remote_closed = true;
                break;
            }
            _ => {}
        }
    }

    let _ = tcp_wr.shutdown().await;
    up_task.abort();
    if !remote_closed {
        let _ = mux
            .send_frame(Frame::ChannelClose {
                channel_id: ch_id,
                exit_code: Some(0),
                reason: "bridge_closed".into(),
            })
            .await;
    }
    mux.unregister_channel(ch_id).await;
    Ok(())
}

// ============================================================================
// 4. Multi-Hop Connector (`connect_via_proxy_jump` / `connect_via_jump_specs`)
// ============================================================================

/// Live end-to-end post-quantum session established through one or more jump hosts (or a
/// `ProxyCommand` bridge), paired with its RAII [`JumpTunnelGuard`].
pub struct ProxyJumpResult {
    /// End-to-end PQ TLS 1.3 multiplexed session directly with the final destination `nshd`.
    pub mux: Arc<ClientSessionMux>,
    /// Lifecycle guard owning all intermediate hop sessions and loopback bridge tasks.
    pub guard: JumpTunnelGuard,
    /// Number of intermediate jump hops traversed (`0` if connected directly).
    pub hop_count: usize,
}

/// Build a tunneled [`TargetSpec`] that routes TCP (`h2_host_port`) through a local
/// loopback bridge (`127.0.0.1:<bridge_port>`) while preserving the real destination's
/// `server_name`, `pinned_fp`, `user`, `auth_token`, and `identity_files`.
pub fn build_tunneled_target_spec(original: &TargetSpec, bridge_addr: SocketAddr) -> TargetSpec {
    let mut tunneled = original.clone();
    tunneled.quic_host_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).to_string();
    tunneled.h2_host_port = bridge_addr.to_string();
    tunneled.explicit_nsh_endpoint = true;
    tunneled
}

/// Build an [`AgileConfig`] targeting a local loopback bridge (`127.0.0.1:<bridge_port>`)
/// with `hev3_delay_ms = 0` so H2/TCP connects in 1 RTT immediately without waiting for UDP,
/// while preserving the destination's true `server_name` and `pinned_fp`.
fn build_tunneled_agile_config(dest: &TargetSpec, bridge_addr: SocketAddr) -> AgileConfig {
    // Port 0 causes `QuicClient::connect` to reject immediately (<1 ms, zero UDP packets),
    // guaranteeing that H2/TCP wins in 1 RTT and that any TLS/fingerprint error from the
    // destination is surfaced immediately rather than masked by a QUIC timeout.
    let unreachable_quic = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut cfg = AgileConfig::new(
        unreachable_quic,
        bridge_addr,
        dest.server_name.clone(),
        dest.pinned_fp.clone(),
    );
    cfg.hev3_delay_ms = 0;
    cfg.quic_upgrade_probe_interval_ms = TUNNELED_QUIC_UPGRADE_INTERVAL_MS;
    if let Ok(term) = std::env::var("TERM")
        && !term.is_empty()
    {
        cfg.term = term;
    }
    cfg
}

async fn connect_hop_with_optional_auth(
    mut cfg: AgileConfig,
    spec: &TargetSpec,
    hop_idx: usize,
    auth_term_fn: Option<&HopAuthTermFn>,
) -> Result<Arc<ClientSessionMux>> {
    if let Some(term_fn) = auth_term_fn {
        let base_term = cfg.term.clone();
        cfg.term = term_fn(hop_idx, spec, &base_term);
        return connect_agile(cfg).await;
    }
    connect_agile_with_spec_auth(cfg, spec).await
}

/// Establish an end-to-end post-quantum NSH session to `final_spec` through an arbitrary
/// chain of OpenSSH-style [`JumpHop`]s (`hops[0] -> hops[1] -> ... -> final_spec`).
///
/// Each hop resolves via `TargetSpec::parse` (honoring `final_spec.ssh_config_path` and
/// `final_spec.identity_files`). If `hops` is empty, connects directly to `final_spec`.
pub async fn connect_via_proxy_jump(
    hops: &[JumpHop],
    final_spec: &TargetSpec,
    auth_term_fn: Option<HopAuthTermFn>,
) -> Result<ProxyJumpResult> {
    let mut hop_specs = Vec::with_capacity(hops.len());
    for (idx, hop) in hops.iter().enumerate() {
        let spec = hop
            .to_target_spec(
                final_spec.ssh_config_path.as_deref(),
                &final_spec.identity_files,
            )
            .with_context(|| format!("resolve ProxyJump hop #{} ('{}')", idx + 1, hop.host))?;
        hop_specs.push(spec);
    }

    connect_via_jump_specs_with_auth(&hop_specs, final_spec, auth_term_fn).await
}

/// Establish an end-to-end post-quantum NSH session to `final_spec` through an ordered
/// chain of pre-resolved [`TargetSpec`] jump hosts (`hop_specs[0] -> ... -> final_spec`).
pub async fn connect_via_jump_specs(
    hop_specs: &[TargetSpec],
    final_spec: &TargetSpec,
) -> Result<ProxyJumpResult> {
    connect_via_jump_specs_with_auth(hop_specs, final_spec, None).await
}

/// Establish an end-to-end post-quantum NSH session through pre-resolved [`TargetSpec`]
/// jump hosts with an optional per-hop `SessionInit.term` customization callback.
pub async fn connect_via_jump_specs_with_auth(
    hop_specs: &[TargetSpec],
    final_spec: &TargetSpec,
    auth_term_fn: Option<HopAuthTermFn>,
) -> Result<ProxyJumpResult> {
    if hop_specs.is_empty() {
        let cfg = final_spec.to_agile_config().await?;
        let mux =
            connect_hop_with_optional_auth(cfg, final_spec, 0, auth_term_fn.as_ref()).await?;
        return Ok(ProxyJumpResult {
            mux,
            guard: JumpTunnelGuard::empty(),
            hop_count: 0,
        });
    }

    let mut guard = JumpTunnelGuard::empty();

    // Connect hop 0 directly over QUIC/H2 Happy Eyeballs v3.
    let hop0_cfg = hop_specs[0]
        .to_agile_config()
        .await
        .with_context(|| format!("resolve jump hop 0 ('{}')", hop_specs[0].raw_target))?;
    let mut current_mux =
        connect_hop_with_optional_auth(hop0_cfg, &hop_specs[0], 0, auth_term_fn.as_ref())
            .await
            .with_context(|| format!("connect to jump hop 0 ('{}')", hop_specs[0].raw_target))?;
    guard.hop_muxes.push(Arc::clone(&current_mux));

    // Tunnel each subsequent hop and finally `final_spec` through the previous hop's
    // `ChannelKind::TcpForward` loopback bridge with fresh end-to-end PQ TLS 1.3.
    let remaining: Vec<&TargetSpec> = hop_specs[1..]
        .iter()
        .chain(std::iter::once(final_spec))
        .collect();

    for (offset, next_spec) in remaining.into_iter().enumerate() {
        let step_idx = offset + 1;
        let is_final = step_idx == hop_specs.len();
        let label = if is_final {
            format!("final target '{}'", next_spec.raw_target)
        } else {
            format!("jump hop {step_idx} ('{}')", next_spec.raw_target)
        };

        let remote_tcp_target = next_spec.h2_host_port.clone();
        let bridge_res = open_hop_tcp_bridge_tracked(
            Arc::clone(&current_mux),
            remote_tcp_target.clone(),
            Arc::clone(&guard.active_conn_aborts),
        )
        .await;

        let (bridge_addr, bridge_handle) = match bridge_res {
            Ok(pair) => pair,
            Err(err) => {
                guard.shutdown().await;
                return Err(err).with_context(|| {
                    format!("open loopback TCP bridge to '{remote_tcp_target}' for {label}")
                });
            }
        };
        guard.bridge_tasks.push(bridge_handle);

        let tunneled_cfg = build_tunneled_agile_config(next_spec, bridge_addr);
        let next_mux = match connect_hop_with_optional_auth(
            tunneled_cfg,
            next_spec,
            step_idx,
            auth_term_fn.as_ref(),
        )
        .await
        {
            Ok(mux) => mux,
            Err(err) => {
                guard.shutdown().await;
                return Err(err).with_context(|| {
                    format!("establish end-to-end PQ TLS session to {label} via jump tunnel")
                });
            }
        };

        if !is_final {
            guard.hop_muxes.push(Arc::clone(&next_mux));
        }
        current_mux = next_mux;
    }

    Ok(ProxyJumpResult {
        mux: current_mux,
        guard,
        hop_count: hop_specs.len(),
    })
}

// ============================================================================
// 5. Native `ProxyCommand` Bridge & `nsh -W host:port` Stdio Forwarding
// ============================================================================

/// Safe `AsyncRead + AsyncWrite` wrapper combining a child process's `stdout` (reads)
/// and `stdin` (writes) for zero-copy `tokio::io::copy_bidirectional`.
struct ChildStdioStream {
    stdout: ChildStdout,
    stdin: ChildStdin,
}

impl AsyncRead for ChildStdioStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChildStdioStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// Bind a local loopback TCP bridge (`127.0.0.1:0`) backed by an OpenSSH-style
/// `ProxyCommand` (`sh -c <command_str>`).
///
/// For every incoming local TCP connection, spawns `sh -c <command_str>` with piped
/// stdin/stdout (`kill_on_drop(true)`) and bidirectionally copies bytes between the TCP
/// stream and the child's stdio. Supports `ProxyCommand nsh -W %h:%p bastion`,
/// `ProxyCommand nc %h %p`, or any custom transport command with full end-to-end PQ TLS.
pub async fn open_proxy_command_bridge(
    command_str: &str,
) -> Result<(SocketAddr, JumpTunnelGuard)> {
    let trimmed = command_str.trim();
    if trimmed.is_empty() {
        bail!("ProxyCommand must not be empty");
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind loopback TCP listener for ProxyCommand bridge")?;
    let local_addr = listener
        .local_addr()
        .context("query local address of ProxyCommand bridge listener")?;

    let mut guard = JumpTunnelGuard::empty();
    let active_conn_aborts = Arc::clone(&guard.active_conn_aborts);
    let cmd_owned = trimmed.to_owned();

    let accept_task = tokio::spawn(async move {
        while let Ok((mut tcp_stream, _peer)) = listener.accept().await {
            let _ = tcp_stream.set_nodelay(true);
            let cmd = cmd_owned.clone();
            let abort = tokio::spawn(async move {
                let mut child = match Command::new("/bin/sh")
                    .arg("-c")
                    .arg(&cmd)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                {
                    Ok(c) => c,
                    Err(_) => return,
                };

                let (Some(child_stdin), Some(child_stdout)) =
                    (child.stdin.take(), child.stdout.take())
                else {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return;
                };

                let mut child_io = ChildStdioStream {
                    stdout: child_stdout,
                    stdin: child_stdin,
                };
                let _ = tokio::io::copy_bidirectional(&mut tcp_stream, &mut child_io).await;
                drop(child_io);

                // Allow a brief clean exit before force-killing so well-behaved commands
                // flush and exit cleanly without leaving zombies.
                if tokio::time::timeout(Duration::from_millis(250), child.wait())
                    .await
                    .is_err()
                {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
            })
            .abort_handle();
            track_conn_abort(&active_conn_aborts, abort);
        }
    });

    guard.bridge_tasks.push(accept_task);
    Ok((local_addr, guard))
}

/// Connect end-to-end PQ TLS 1.3 to `final_spec` through an OpenSSH-compatible
/// `ProxyCommand` loopback bridge.
pub async fn connect_via_proxy_command(
    command_str: &str,
    final_spec: &TargetSpec,
) -> Result<ProxyJumpResult> {
    let (bridge_addr, guard) = open_proxy_command_bridge(command_str).await?;
    let cfg = build_tunneled_agile_config(final_spec, bridge_addr);
    match connect_agile_with_spec_auth(cfg, final_spec).await {
        Ok(mux) => Ok(ProxyJumpResult {
            mux,
            guard,
            hop_count: 1,
        }),
        Err(err) => {
            guard.shutdown().await;
            Err(err).with_context(|| {
                format!(
                    "establish end-to-end PQ TLS session to '{}' via ProxyCommand",
                    final_spec.raw_target
                )
            })
        }
    }
}

/// Implement OpenSSH-compatible `nsh -W host:port <jump_host>` stdio forwarding.
///
/// Opens a `ChannelKind::TcpForward` channel on `mux` targeting `target_host_port`, then
/// pumps `stdin -> ChannelData` and `ChannelData -> stdout` cleanly until EOF.
pub async fn run_stdio_forward<R, W>(
    mux: Arc<ClientSessionMux>,
    target_host_port: &str,
    mut stdin: R,
    mut stdout: W,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let target = target_host_port.trim();
    if target.is_empty() || !target.contains(':') {
        bail!("invalid -W stdio forward target '{target_host_port}' (expected host:port)");
    }

    let (ch_id, mut rx) = mux
        .open_channel(
            ChannelKind::TcpForward,
            QosTier::Tier3Forward,
            target.to_owned(),
        )
        .await
        .with_context(|| format!("open TcpForward channel to '{target}'"))?;

    let mux_up = Arc::clone(&mux);
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; TUNNEL_BUF_BYTES];
        loop {
            match stdin.read(&mut buf).await {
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
                reason: "stdin_eof".into(),
            })
            .await;
    });

    let mut remote_closed = false;
    let mut forward_err: Option<anyhow::Error> = None;

    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::ChannelData { data, .. } => {
                if let Err(err) = stdout.write_all(&data).await {
                    forward_err = Some(err.into());
                    break;
                }
                if let Err(err) = stdout.flush().await {
                    forward_err = Some(err.into());
                    break;
                }
            }
            Frame::ChannelClose {
                exit_code, reason, ..
            } => {
                remote_closed = true;
                if exit_code.is_some_and(|code| code != 0) && !reason.is_empty() {
                    forward_err = Some(anyhow!("stdio forward to '{target}' failed: {reason}"));
                }
                break;
            }
            Frame::ErrorFrame { code, message } => {
                remote_closed = true;
                forward_err = Some(anyhow!("stdio forward error ({code}): {message}"));
                break;
            }
            _ => {}
        }
    }

    let _ = stdout.flush().await;
    let _ = stdout.shutdown().await;
    up_task.abort();

    if !remote_closed {
        let _ = mux
            .send_frame(Frame::ChannelClose {
                channel_id: ch_id,
                exit_code: Some(0),
                reason: "stdio_closed".into(),
            })
            .await;
    }
    mux.unregister_channel(ch_id).await;

    if let Some(err) = forward_err {
        return Err(err);
    }
    Ok(())
}

// ============================================================================
// 6. Unit & Live End-to-End Integration Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use nsh_transfer::delta::ChunkProfile;

    use super::*;
    use crate::client::{
        TargetOverrides, TargetSpec, connect_target, run_doctor, run_exec, run_file_copy,
    };
    use crate::server::{NshdConfig, NshdHandle};

    static PJ_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = PJ_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-proxyjump-test-{tag}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn localhost_ephemeral() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    async fn start_test_nshd(tag: &str) -> (NshdHandle, PathBuf) {
        let dir = temp_dir(tag);
        let cfg = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity"),
            audit_log: Some(dir.join("audit.jsonl")),
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle = NshdHandle::start(cfg).await.expect("start nshd");
        (handle, dir)
    }

    fn target_spec_for_nshd(handle: &NshdHandle, pinned_fp: Option<String>) -> TargetSpec {
        let raw = format!(
            "127.0.0.1:{},{}",
            handle.quic_addr.port(),
            handle.h2_addr.port()
        );
        TargetSpec::parse(
            &raw,
            &TargetOverrides {
                pinned_fp,
                ..Default::default()
            },
        )
        .expect("parse test TargetSpec")
    }

    #[test]
    fn parse_jump_spec_handles_chains_ipv6_users_and_none() {
        // Empty, whitespace, and case-insensitive "none" return empty list.
        assert_eq!(parse_jump_spec("").unwrap(), Vec::new());
        assert_eq!(parse_jump_spec("   \t  ").unwrap(), Vec::new());
        assert_eq!(parse_jump_spec("none").unwrap(), Vec::new());
        assert_eq!(parse_jump_spec("NONE").unwrap(), Vec::new());
        assert_eq!(parse_jump_spec("  None  ").unwrap(), Vec::new());

        // Single bare host.
        assert_eq!(
            parse_jump_spec("bastion.internal").unwrap(),
            vec![JumpHop {
                user: None,
                host: "bastion.internal".into(),
                port: None,
            }]
        );

        // Multi-hop chain with bare host, user@host:port, and bracketed IPv6 + port.
        let chain = parse_jump_spec("jump1, user@jump2:4434, admin@[::1]:4434, [2001:db8::1]")
            .expect("parse valid chain");
        assert_eq!(
            chain,
            vec![
                JumpHop {
                    user: None,
                    host: "jump1".into(),
                    port: None,
                },
                JumpHop {
                    user: Some("user".into()),
                    host: "jump2".into(),
                    port: Some(4434),
                },
                JumpHop {
                    user: Some("admin".into()),
                    host: "::1".into(),
                    port: Some(4434),
                },
                JumpHop {
                    user: None,
                    host: "2001:db8::1".into(),
                    port: None,
                },
            ]
        );

        // Bare unbracketed IPv6 without port is accepted.
        assert_eq!(
            parse_jump_spec("::1").unwrap(),
            vec![JumpHop {
                user: None,
                host: "::1".into(),
                port: None,
            }]
        );

        // Reject invalid inputs: empty segments, port 0, non-numeric port, overflow, malformed.
        for bad in [
            "jump1,",
            ",jump1",
            "jump1,,jump2",
            "jump1:0",
            "jump1:abc",
            "jump1:70000",
            "jump1:",
            "[::1]:0",
            "[::1]:notaport",
            "[::1",
            "[]:4434",
            "@jump1",
            "user@",
            "jump1:4434:extra",
            "bad host:4434",
        ] {
            assert!(
                parse_jump_spec(bad).is_err(),
                "expected parse_jump_spec({bad:?}) to fail"
            );
        }
    }

    #[tokio::test]
    async fn live_two_hop_end_to_end_pq_proxy_jump_exec_and_cp() {
        let (jump_srv, jump_dir) = start_test_nshd("jump").await;
        let (target_srv, target_dir) = start_test_nshd("target").await;

        assert_ne!(
            jump_srv.fingerprint, target_srv.fingerprint,
            "jump and target servers must have distinct host identities"
        );

        let jump_spec = target_spec_for_nshd(&jump_srv, Some(jump_srv.fingerprint.clone()));
        let target_spec = target_spec_for_nshd(&target_srv, Some(target_srv.fingerprint.clone()));

        // 1. Establish 2-hop end-to-end PQ TLS session: client -> jump_srv -> target_srv.
        let pj = connect_via_jump_specs(std::slice::from_ref(&jump_spec), &target_spec)
            .await
            .expect("2-hop ProxyJump connect");
        assert_eq!(pj.hop_count, 1);
        assert_eq!(pj.guard.hop_count(), 1);
        assert_eq!(pj.guard.bridge_count(), 1);

        // 2. Verify end-to-end PQ TLS reached `target_srv` (NOT `jump_srv`).
        let doc = run_doctor(Arc::clone(&pj.mux), "target-via-jump")
            .await
            .expect("doctor over 2-hop tunnel");
        assert!(doc.pq_verified, "inner hop must negotiate PQ TLS 1.3");
        assert_eq!(
            doc.server.fingerprint, target_srv.fingerprint,
            "session must terminate at target_srv, not jump_srv"
        );

        // 3. Run real `run_exec` through the 2-hop tunnel.
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let code = run_exec(
            Arc::clone(&pj.mux),
            "printf 'PROXY_JUMP_OK\\n'",
            false,
            tokio::io::empty(),
            &mut stdout_buf,
            &mut stderr_buf,
        )
        .await
        .expect("run_exec over 2-hop tunnel");
        assert_eq!(code, 0);
        assert_eq!(stdout_buf, b"PROXY_JUMP_OK\n");
        assert!(stderr_buf.is_empty());

        // 4. Run real `run_file_copy` (upload + BLAKE3 verify) through the 2-hop tunnel.
        let payload: Vec<u8> = (0u32..65_536)
            .flat_map(|i| i.to_le_bytes())
            .collect(); // 256 KiB deterministic binary payload
        let src_path = target_dir.join("upload_src.bin");
        let dst_path = target_dir.join("upload_dst.bin");
        std::fs::write(&src_path, &payload).expect("write source payload");

        let stats = run_file_copy(
            Arc::clone(&pj.mux),
            &src_path,
            &dst_path,
            true,
            ChunkProfile::DEFAULT,
        )
        .await
        .expect("run_file_copy over 2-hop tunnel");
        assert_eq!(stats.total_bytes, payload.len() as u64);
        let copied = std::fs::read(&dst_path).expect("read copied file");
        assert_eq!(copied, payload, "copied file bytes must match exactly");

        // Clean RAII teardown.
        pj.mux.close().await;
        pj.guard.shutdown().await;

        // 5. Security verification: pinning the WRONG fingerprint for `target_srv`
        //    (specifically `jump_srv`'s fingerprint!) MUST be rejected end-to-end.
        let wrong_fp_target =
            target_spec_for_nshd(&target_srv, Some(jump_srv.fingerprint.clone()));
        let mitm_attempt =
            connect_via_jump_specs(std::slice::from_ref(&jump_spec), &wrong_fp_target).await;
        assert!(
            mitm_attempt.is_err(),
            "pinning jump_srv fingerprint for target_srv must fail end-to-end PQ TLS verification"
        );

        target_srv.shutdown();
        jump_srv.shutdown();
        let _ = std::fs::remove_dir_all(&jump_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[tokio::test]
    async fn live_stdio_forward_dash_w_bridges_tcp_cleanly() {
        let (srv, srv_dir) = start_test_nshd("stdio-w").await;

        // Spin up a local TCP echo server that echoes everything until client half-closes.
        let echo_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_addr = echo_listener.local_addr().expect("echo local_addr");
        let echo_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = sock.shutdown().await;
            }
        });

        let spec = target_spec_for_nshd(&srv, Some(srv.fingerprint.clone()));
        let mux = connect_target(&spec).await.expect("connect to jump nshd");

        // Wire in-memory duplex streams simulating process stdin/stdout for `nsh -W`.
        let (mut stdin_writer, stdin_reader) = tokio::io::duplex(8192);
        let (stdout_writer, mut stdout_reader) = tokio::io::duplex(8192);

        let mux_fwd = Arc::clone(&mux);
        let target_str = echo_addr.to_string();
        let fwd_task = tokio::spawn(async move {
            run_stdio_forward(mux_fwd, &target_str, stdin_reader, stdout_writer).await
        });

        let test_msg = b"NSH_STDIO_FORWARD_DASH_W_ECHO_PAYLOAD_0123456789\n";
        stdin_writer
            .write_all(test_msg)
            .await
            .expect("write to stdio forward stdin");
        stdin_writer
            .shutdown()
            .await
            .expect("half-close stdio forward stdin");

        let mut echoed = Vec::new();
        stdout_reader
            .read_to_end(&mut echoed)
            .await
            .expect("read echoed bytes from stdio forward stdout");
        assert_eq!(echoed, test_msg);

        let fwd_res = fwd_task.await.expect("join stdio forward task");
        assert!(fwd_res.is_ok(), "run_stdio_forward returned error: {fwd_res:?}");

        let _ = echo_task.await;
        mux.close().await;
        srv.shutdown();
        let _ = std::fs::remove_dir_all(&srv_dir);
    }

    #[tokio::test]
    async fn live_proxy_command_bridge_copies_bidirectionally_and_shuts_down() {
        // Use `/bin/cat` as a portable stdio echo ProxyCommand to verify loopback TCP <-> child
        // stdio bidirectional bridging and clean RAII shutdown.
        let (addr, guard) = open_proxy_command_bridge("cat")
            .await
            .expect("open ProxyCommand bridge");
        assert_eq!(guard.bridge_count(), 1);

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect to ProxyCommand bridge");
        let payload = b"PROXY_COMMAND_BRIDGE_ROUNDTRIP_OK\n";
        stream.write_all(payload).await.expect("write to bridge");
        stream.shutdown().await.expect("half-close bridge write");

        let mut echoed = Vec::new();
        stream
            .read_to_end(&mut echoed)
            .await
            .expect("read from bridge");
        assert_eq!(echoed, payload);

        guard.shutdown().await;
    }
}
