//! `nshd` Server Engine: dual-stack PQ QUIC + HTTP/2 Extended CONNECT (`AgileServer`)
//! and Day-0 framed `--stdio` (`StdioCarrier`) session server.
//!
//! Handles multiplexed `Pty`, `Exec`, `ExecRpc`, `FileSync` (FastCDC + BLAKE3 delta
//! upload/download with partial-transfer resume), `TcpForward`, `UdpForward`,
//! `UnixForward`, hybrid `ML-KEM-768 + X25519` PQ-PCS rekeying, `DoctorPing`/`DoctorPong`,
//! and Ed25519-signed hash-chained `AuditChain` logging.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use nix::sys::signal::Signal;
use nsh_crypto::{
    AuditChain, AuditEntry, AuditEvent, HostIdentity, PqRatchetState, RekeyOffer,
    generate_session_id,
};
use nsh_proto::{ChannelKind, Frame, PROTOCOL_VERSION, QosTier};
use nsh_pty::{
    AdaptiveFloodCoalescer, DEFAULT_MAX_CWD_ENTRIES, FloodAction, PassiveVtObserver,
    PtyReadEvent, ScrollbackRingLog, ServerPty, build_shadow_delta,
};
use nsh_transport::{
    AcceptedBulkStream, AgileServer, AgileServerSession, CarrierKind, CarrierMetrics,
    PeerSessionAuthHook, QuicTransportOptions, StdioCarrier,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock, mpsc};
use tracing::{info, warn};

use crate::agent::exec_rpc::{
    AgentBackend, AgentError, DoctorResp, LocalProcessBackend, SessionSnapshotReq,
    SessionSnapshotResp, strip_ansi_escapes,
};
use crate::auth::{AuthRateLimiter, PeerAuthConfig, PeerAuthPolicy, PeerAuthPolicyMap};
use crate::persistent_pty::{AttachedPtyHandle, PersistentPtyEvent, PersistentPtyManager};
use crate::rpc_wire::{
    AgentRpcRequest, AgentRpcResponse, RpcErrorPayload, ServerDoctorInfo, SessionSummary,
    compute_rekey_confirm_mac, derive_initial_ratchet_root, encode_rpc_envelope,
    pty_osc133_to_agent, shadow_delta_to_frame, snapshot_to_pty_state_frame,
    try_decode_rpc_envelope,
};

/// Server configuration for `nshd`.
#[derive(Debug, Clone)]
pub struct NshdConfig {
    pub quic_listen: SocketAddr,
    pub h2_listen: SocketAddr,
    pub identity_dir: PathBuf,
    pub audit_log: Option<PathBuf>,
    pub stdio_mode: bool,
    pub session_ttl_secs: u64,
}

impl Default for NshdConfig {
    fn default() -> Self {
        let base_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(".nsh")
            .join("identity");
        Self {
            quic_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433),
            h2_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4434),
            identity_dir: base_dir,
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 3600,
        }
    }
}

/// Client authentication and ephemeral lifecycle options for [`NshdHandle::start_with_auth`].
#[derive(Debug, Clone)]
pub struct NshdAuthOptions {
    /// Optional one-time hex bearer token required in `SessionInit.term`.
    pub auth_token: Option<String>,
    /// Optional path to an OpenSSH `authorized_keys` file containing allowed public keys.
    pub authorized_keys: Option<PathBuf>,
    /// Ephemeral single-use daemon mode (auto-exits cleanly after idle / session completion).
    pub ephemeral: bool,
    /// Enable per-user `~/.ssh/authorized_keys` lookup and OS user execution.
    pub multi_user: bool,
    /// Enforce OpenSSH `StrictModes` permissions on `authorized_keys` and its parent directory.
    pub strict_modes: bool,
    /// Enforce full OpenSSH `authorized_keys` options (`command=`, `restrict`, `from=`,
    /// `expiry-time=`, `cert-authority`, multi-algorithm & FIDO2 keys). When `false`,
    /// falls back to legacy unrestricted `ssh-ed25519`-only auth hook.
    pub enforce_key_options: bool,
    /// Failed authentication attempts per 60 s per IP before temporary lockout
    /// (`None` disables per-IP rate limiting).
    pub rate_limit_max_failures: Option<u32>,
}

impl Default for NshdAuthOptions {
    fn default() -> Self {
        Self {
            auth_token: None,
            authorized_keys: None,
            ephemeral: false,
            multi_user: false,
            strict_modes: false,
            enforce_key_options: true,
            rate_limit_max_failures: Some(10),
        }
    }
}

/// Reason an ephemeral `nshd` instance triggered automatic shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EphemeralExitReason {
    /// No authenticated client connected within the initial startup timeout.
    NoClientConnected,
    /// At least one session was served and all sessions remained closed for the idle grace window.
    SessionsCompleted,
}

/// Live PTY entry exposed to `SessionSnapshot` and `ListSessions`.
struct PtyRegistryEntry {
    session_id_hex: String,
    channel_id: u64,
    target: String,
    started_at_unix: u64,
    observer: Arc<Mutex<PassiveVtObserver>>,
    rows: AtomicU64,
    cols: AtomicU64,
    fg_is_shell: AtomicBool,
}

/// Shared daemon state across all active sessions.
pub(crate) struct SharedServerState {
    fingerprint: String,
    audit_pubkey: [u8; 32],
    audit_chain: StdMutex<AuditChain>,
    audit_log_path: Option<PathBuf>,
    pty_registry: RwLock<HashMap<(String, u64), Arc<PtyRegistryEntry>>>,
    persistent_ptys: PersistentPtyManager,
    auth_policies: PeerAuthPolicyMap,
    multi_user: bool,
    active_sessions: AtomicUsize,
}

impl SharedServerState {
    fn new(
        identity: &HostIdentity,
        audit_log_path: Option<PathBuf>,
        session_ttl_secs: u64,
        auth_policies: PeerAuthPolicyMap,
        multi_user: bool,
    ) -> Result<Self> {
        let audit_chain = match identity.ed25519_key_pair() {
            Ok(kp) => AuditChain::new(kp),
            Err(_) => AuditChain::generate().context("generate audit chain key")?,
        };
        let audit_pubkey = audit_chain.public_key_bytes();
        if let Some(ref p) = audit_log_path
            && let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("create audit log parent dir {}", parent.display()))?;
        }
        Ok(Self {
            fingerprint: identity.fingerprint().to_owned(),
            audit_pubkey,
            audit_chain: StdMutex::new(audit_chain),
            audit_log_path,
            pty_registry: RwLock::new(HashMap::new()),
            persistent_ptys: PersistentPtyManager::new(Duration::from_secs(session_ttl_secs)),
            auth_policies,
            multi_user,
            active_sessions: AtomicUsize::new(0),
        })
    }

    pub(crate) fn record_audit(&self, event: AuditEvent) {
        let ts = now_unix_secs();
        let entry_opt = {
            let mut chain = self
                .audit_chain
                .lock()
                .expect("audit_chain mutex poisoned");
            chain.append(event, ts).ok().cloned()
        };
        if let (Some(entry), Some(path)) = (entry_opt, &self.audit_log_path)
            && let Ok(line) = serde_json::to_string(&entry)
            && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(f, "{line}");
        }
    }

    fn audit_len(&self) -> usize {
        self.audit_chain
            .lock()
            .map(|c| c.len())
            .unwrap_or(0)
    }

    fn audit_entries(&self) -> Vec<AuditEntry> {
        self.audit_chain
            .lock()
            .map(|c| c.entries().to_vec())
            .unwrap_or_default()
    }

    fn build_doctor_info(&self, metrics: &CarrierMetrics) -> ServerDoctorInfo {
        ServerDoctorInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pq_suite: format!("0x{:04x}", metrics.pq_suite_id),
            pq_suite_id: metrics.pq_suite_id,
            kx_group: metrics.kx_group.clone(),
            carrier: metrics.kind.as_str().to_owned(),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            audit_entries: self.audit_len(),
            fingerprint: self.fingerprint.clone(),
            audit_pubkey_hex: hex::encode(self.audit_pubkey),
        }
    }
}

/// Handle to a running `nshd` instance (for both the CLI binary and programmatic tests).
pub struct NshdHandle {
    pub quic_addr: SocketAddr,
    pub h2_addr: SocketAddr,
    pub fingerprint: String,
    pub audit_pubkey: [u8; 32],
    server: Arc<AgileServer>,
    shared: Arc<SharedServerState>,
    accept_abort: tokio::task::AbortHandle,
    reap_abort: tokio::task::AbortHandle,
    shutdown_flag: Arc<AtomicBool>,
}

impl NshdHandle {
    /// Start a live dual-stack `nshd` instance bound to `config.quic_listen` and `config.h2_listen`.
    pub async fn start(config: NshdConfig) -> Result<Self> {
        Self::start_with_auth(config, NshdAuthOptions::default()).await
    }

    /// Start a live dual-stack `nshd` instance with explicit client authentication and
    /// ephemeral lifecycle options.
    pub async fn start_with_auth(config: NshdConfig, auth_opts: NshdAuthOptions) -> Result<Self> {
        let identity = HostIdentity::load_or_generate(
            &config.identity_dir,
            &["localhost", "127.0.0.1"],
        )
        .with_context(|| {
            format!(
                "load or generate host identity in {}",
                config.identity_dir.display()
            )
        })?;

        let fingerprint = identity.fingerprint().to_owned();

        let auth_token = match auth_opts.auth_token {
            Some(tok) => {
                let trimmed = tok.trim().to_owned();
                if trimmed.is_empty() {
                    bail!("auth token must not be empty");
                }
                Some(trimmed)
            }
            None => None,
        };

        let authorized_keys_path = match auth_opts.authorized_keys {
            Some(path) => {
                if auth_opts.enforce_key_options {
                    let entries = crate::auth::load_authorized_keys_entries(&path)?;
                    if entries.is_empty() && auth_token.is_none() && !auth_opts.multi_user {
                        bail!(
                            "authorized_keys file {} contains no valid public key entries",
                            path.display()
                        );
                    }
                } else {
                    let keys = crate::auth::load_authorized_keys_file(&path)?;
                    if keys.is_empty() && auth_token.is_none() {
                        bail!(
                            "authorized_keys file {} contains no valid unrestricted ssh-ed25519 public keys",
                            path.display()
                        );
                    }
                }
                Some(path)
            }
            None => None,
        };

        let (peer_auth_hook, auth_policies): (Option<PeerSessionAuthHook>, PeerAuthPolicyMap) =
            if auth_token.is_some() || authorized_keys_path.is_some() || auth_opts.multi_user {
                if auth_opts.enforce_key_options {
                    let rate_limiter = auth_opts
                        .rate_limit_max_failures
                        .filter(|&n| n > 0)
                        .map(|max_failures| {
                            Arc::new(AuthRateLimiter::new(
                                max_failures,
                                Duration::from_secs(60),
                                Duration::from_secs(60),
                            ))
                        });
                    let default_user = current_os_username();
                    let (hook, policies) = crate::auth::build_nshd_peer_auth_hook(PeerAuthConfig {
                        token: auth_token,
                        authorized_keys_path,
                        server_fp: fingerprint.clone(),
                        strict_modes: auth_opts.strict_modes,
                        multi_user: auth_opts.multi_user,
                        default_user,
                        rate_limiter,
                    });
                    (Some(hook), policies)
                } else {
                    let legacy_hook = crate::auth::build_auth_hook_live(
                        auth_token,
                        authorized_keys_path,
                        fingerprint.clone(),
                    )
                    .map(|hook| {
                        Arc::new(move |sid: &[u8; 16], term: &str, _peer: Option<SocketAddr>| {
                            hook(sid, term)
                        }) as PeerSessionAuthHook
                    });
                    (legacy_hook, Arc::new(StdMutex::new(HashMap::new())))
                }
            } else {
                (None, Arc::new(StdMutex::new(HashMap::new())))
            };

        let shared = Arc::new(SharedServerState::new(
            &identity,
            config.audit_log.clone(),
            config.session_ttl_secs,
            auth_policies,
            auth_opts.multi_user,
        )?);
        let server = Arc::new(
            AgileServer::bind_with_peer_auth(
                config.quic_listen,
                config.h2_listen,
                &identity,
                &QuicTransportOptions::default(),
                peer_auth_hook,
            )
            .await
            .context("bind AgileServer (QUIC + H2/TCP)")?,
        );

        let quic_addr = server.quic_addr();
        let h2_addr = server.h2_addr();
        let audit_pubkey = shared.audit_pubkey;
        let shutdown_flag = Arc::new(AtomicBool::new(false));

        let accept_srv = Arc::clone(&server);
        let accept_shared = Arc::clone(&shared);
        let accept_flag = Arc::clone(&shutdown_flag);
        let accept_abort = tokio::spawn(async move {
            while !accept_flag.load(Ordering::Relaxed) {
                match accept_srv.accept_session().await {
                    Ok(session) => {
                        let shared_c = Arc::clone(&accept_shared);
                        tokio::spawn(async move {
                            let transport = SessionTransport::Agile(Arc::new(session));
                            handle_session(transport, shared_c).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        })
        .abort_handle();

        let reap_shared = Arc::clone(&shared);
        let reap_flag = Arc::clone(&shutdown_flag);
        let reap_abort = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.tick().await;
            while !reap_flag.load(Ordering::Relaxed) {
                interval.tick().await;
                reap_shared.persistent_ptys.reap_expired().await;
            }
        })
        .abort_handle();

        info!(
            %quic_addr,
            %h2_addr,
            %fingerprint,
            ephemeral = auth_opts.ephemeral,
            multi_user = auth_opts.multi_user,
            strict_modes = auth_opts.strict_modes,
            "nshd listening on QUIC (P0) and H2/TCP (P1)"
        );

        Ok(Self {
            quic_addr,
            h2_addr,
            fingerprint,
            audit_pubkey,
            server,
            shared,
            accept_abort,
            reap_abort,
            shutdown_flag,
        })
    }

    /// Hex-encoded Ed25519 audit verification public key.
    pub fn audit_pubkey_hex(&self) -> String {
        hex::encode(self.audit_pubkey)
    }

    /// Number of currently active sessions.
    pub fn active_session_count(&self) -> usize {
        self.shared.active_sessions.load(Ordering::Relaxed)
    }

    /// Cumulative number of authenticated sessions accepted by the underlying [`AgileServer`].
    pub fn total_accepted_sessions(&self) -> u64 {
        self.server.total_accepted_sessions()
    }

    /// Waits until an ephemeral daemon should automatically exit cleanly:
    /// - Returns [`EphemeralExitReason::NoClientConnected`] if no session is accepted within
    ///   `initial_connect_timeout`.
    /// - Returns [`EphemeralExitReason::SessionsCompleted`] once at least one session has been
    ///   accepted and active sessions remain `0` continuously for `post_session_idle`.
    pub async fn wait_ephemeral_exit(
        &self,
        initial_connect_timeout: Duration,
        post_session_idle: Duration,
    ) -> EphemeralExitReason {
        let started = Instant::now();
        let mut idle_since: Option<Instant> = None;
        let poll_interval = Duration::from_millis(50);

        loop {
            if self.shutdown_flag.load(Ordering::Relaxed) {
                return if self.total_accepted_sessions() == 0 {
                    EphemeralExitReason::NoClientConnected
                } else {
                    EphemeralExitReason::SessionsCompleted
                };
            }

            let accepted = self.total_accepted_sessions();
            if accepted == 0 {
                if started.elapsed() >= initial_connect_timeout {
                    return EphemeralExitReason::NoClientConnected;
                }
            } else {
                let handler_active = self.active_session_count();
                let transport_active = self.server.active_session_count().await;
                if handler_active == 0 && transport_active == 0 {
                    let since = *idle_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= post_session_idle {
                        return EphemeralExitReason::SessionsCompleted;
                    }
                } else {
                    idle_since = None;
                }
            }

            tokio::time::sleep(poll_interval).await;
        }
    }

    /// Number of signed entries currently in the server's [`AuditChain`].
    pub fn audit_entries_count(&self) -> usize {
        self.shared.audit_len()
    }

    /// Clone of all signed [`AuditEntry`] records recorded by this server.
    pub fn audit_entries(&self) -> Vec<AuditEntry> {
        self.shared.audit_entries()
    }

    /// Gracefully shut down the daemon and its listeners.
    pub fn shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::Relaxed);
        self.accept_abort.abort();
        self.reap_abort.abort();
        self.server.shutdown();
        let ptys = self.shared.persistent_ptys.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                ptys.shutdown_all().await;
            });
        }
    }
}

impl Drop for NshdHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Start `nshd` (convenience free function matching `server::start(config)`).
pub async fn start(config: NshdConfig) -> Result<NshdHandle> {
    NshdHandle::start(config).await
}

/// Run `nshd` in Day-0 / OpenSSH Subsystem `--stdio` mode over process stdin/stdout.
pub async fn run_stdio_server(config: NshdConfig) -> Result<()> {
    let carrier = StdioCarrier::from_stdio();
    serve_stdio_carrier(carrier, config).await
}

/// Run the full `nshd` session handler over an arbitrary [`StdioCarrier`] (e.g., stdin/stdout
/// or an in-memory `tokio::io::DuplexStream` in tests).
pub async fn serve_stdio_carrier(carrier: StdioCarrier, config: NshdConfig) -> Result<()> {
    let identity = HostIdentity::load_or_generate(
        &config.identity_dir,
        &["localhost", "127.0.0.1"],
    )
    .or_else(|_| HostIdentity::generate_default())
    .context("initialize host identity for stdio mode")?;
    let shared = Arc::new(SharedServerState::new(
        &identity,
        config.audit_log.clone(),
        config.session_ttl_secs,
        Arc::new(StdMutex::new(HashMap::new())),
        false,
    )?);

    // Perform lightweight SessionInit handshake if the peer sends one first, or serve immediately.
    let mut session_id = generate_session_id();
    let mut initial_frame: Option<Frame> = None;

    match carrier.recv_frame().await {
        Ok(Frame::SessionInit {
            protocol_version,
            session_id: peer_sid,
            ..
        }) => {
            if protocol_version != PROTOCOL_VERSION {
                let _ = carrier
                    .send_frame(Frame::ErrorFrame {
                        code: 400,
                        message: format!("unsupported protocol version {protocol_version}"),
                    })
                    .await;
                carrier.close();
                bail!("unsupported protocol version {protocol_version}");
            }
            session_id = peer_sid;
            carrier
                .send_frame(Frame::CarrierAttachOk {
                    carrier_epoch: 0,
                    server_ack_watermarks: Vec::new(),
                    replay_start_offsets: Vec::new(),
                    resync_needed: false,
                })
                .await
                .context("send stdio CarrierAttachOk")?;
        }
        Ok(other) => {
            initial_frame = Some(other);
        }
        Err(_) => return Ok(()),
    }

    let transport = SessionTransport::Stdio {
        carrier,
        session_id,
        next_tx_offsets: Arc::new(Mutex::new(HashMap::new())),
    };
    handle_session_with_initial(transport, shared, initial_frame).await;
    Ok(())
}

// ============================================================================
// Unified Session Transport Abstraction (AgileServerSession + StdioCarrier)
// ============================================================================

#[derive(Clone)]
pub(crate) enum SessionTransport {
    Agile(Arc<AgileServerSession>),
    Stdio {
        carrier: StdioCarrier,
        session_id: [u8; 16],
        next_tx_offsets: Arc<Mutex<HashMap<u64, u64>>>,
    },
}

impl SessionTransport {
    fn session_id(&self) -> [u8; 16] {
        match self {
            SessionTransport::Agile(s) => s.session_id(),
            SessionTransport::Stdio { session_id, .. } => *session_id,
        }
    }

    async fn metrics(&self) -> CarrierMetrics {
        match self {
            SessionTransport::Agile(s) => s.metrics().await,
            SessionTransport::Stdio { carrier, .. } => carrier.metrics(),
        }
    }

    async fn active_carrier_kind(&self) -> CarrierKind {
        match self {
            SessionTransport::Agile(s) => s.active_carrier_kind().await,
            SessionTransport::Stdio { .. } => CarrierKind::Stdio,
        }
    }

    async fn carrier_epoch(&self) -> u64 {
        match self {
            SessionTransport::Agile(s) => s.carrier_epoch().await,
            SessionTransport::Stdio { .. } => 0,
        }
    }

    pub(crate) async fn send_frame(&self, frame: Frame) -> Result<()> {
        match self {
            SessionTransport::Agile(s) => Ok(s.send_frame(frame).await?),
            SessionTransport::Stdio { carrier, .. } => Ok(carrier.send_frame(frame).await?),
        }
    }

    pub(crate) async fn send_frame_pipelined(&self, frame: Frame, tier: QosTier) -> Result<()> {
        match self {
            SessionTransport::Agile(s) => Ok(s.send_frame_pipelined(frame, tier).await?),
            SessionTransport::Stdio { carrier, .. } => Ok(carrier.send_frame(frame).await?),
        }
    }

    pub(crate) fn has_quic_bulk(&self) -> bool {
        match self {
            SessionTransport::Agile(s) => s.has_quic_bulk(),
            SessionTransport::Stdio { .. } => false,
        }
    }

    pub(crate) fn has_tcp_bulk(&self) -> bool {
        match self {
            SessionTransport::Agile(s) => s.has_tcp_bulk(),
            SessionTransport::Stdio { .. } => false,
        }
    }

    pub(crate) async fn register_bulk_transfer(
        &self,
        transfer_id: u64,
        stream_token: [u8; 16],
    ) -> Result<mpsc::Receiver<AcceptedBulkStream>> {
        match self {
            SessionTransport::Agile(s) => Ok(s.register_bulk_transfer(transfer_id, stream_token).await?),
            SessionTransport::Stdio { .. } => {
                bail!("bulk QUIC streams are not supported on stdio carrier")
            }
        }
    }

    pub(crate) async fn unregister_bulk_transfer(&self, transfer_id: u64) {
        if let SessionTransport::Agile(s) = self {
            s.unregister_bulk_transfer(transfer_id).await;
        }
    }

    async fn send_channel_data(&self, channel_id: u64, data: Bytes) -> Result<u64> {
        match self {
            SessionTransport::Agile(s) => Ok(s.send_channel_data(channel_id, data).await?),
            SessionTransport::Stdio {
                carrier,
                next_tx_offsets,
                ..
            } => {
                let offset = {
                    let mut map = next_tx_offsets.lock().await;
                    let entry = map.entry(channel_id).or_insert(0);
                    let off = *entry;
                    *entry = entry.saturating_add(data.len() as u64);
                    off
                };
                carrier
                    .send_frame(Frame::ChannelData {
                        channel_id,
                        offset,
                        data,
                    })
                    .await?;
                Ok(offset)
            }
        }
    }

    async fn recv_frame(&self) -> Result<Frame> {
        match self {
            SessionTransport::Agile(s) => Ok(s.recv_frame().await?),
            SessionTransport::Stdio { carrier, .. } => Ok(carrier.recv_frame().await?),
        }
    }

    async fn recv_datagram(&self) -> Result<Bytes> {
        match self {
            SessionTransport::Agile(s) => Ok(s.recv_datagram().await?),
            SessionTransport::Stdio { carrier, .. } => Ok(carrier.recv_datagram().await?),
        }
    }

    async fn send_datagram(&self, payload: Bytes) -> Result<()> {
        match self {
            SessionTransport::Agile(s) => Ok(s.send_datagram(payload).await?),
            SessionTransport::Stdio { carrier, .. } => Ok(carrier.send_datagram(payload).await?),
        }
    }

    async fn close(&self) {
        match self {
            SessionTransport::Agile(s) => s.close().await,
            SessionTransport::Stdio { carrier, .. } => carrier.close(),
        }
    }
}

// ============================================================================
// Core Session Loop & Channel Dispatch
// ============================================================================

async fn handle_session(transport: SessionTransport, shared: Arc<SharedServerState>) {
    handle_session_with_initial(transport, shared, None).await;
}

async fn handle_session_with_initial(
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    initial_frame: Option<Frame>,
) {
    let sid = transport.session_id();
    let sid_hex = hex::encode(sid);
    let started_at = Instant::now();
    shared.active_sessions.fetch_add(1, Ordering::Relaxed);

    let init_metrics = transport.metrics().await;
    let mut last_carrier = init_metrics.kind;
    let mut last_epoch = transport.carrier_epoch().await;

    let policy: Option<PeerAuthPolicy> = {
        shared
            .auth_policies
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&sid)
            .cloned()
    };

    let current_user = policy
        .as_ref()
        .and_then(|p| p.authenticated_user.clone())
        .unwrap_or_else(|| std::env::var("USER").unwrap_or_else(|_| "unknown".into()));
    let auth_tier = policy
        .as_ref()
        .filter(|p| !p.auth_method.is_empty())
        .map(|p| p.auth_method.clone())
        .unwrap_or_else(|| "pq-tls13".into());
    shared.record_audit(AuditEvent::SessionStart {
        session_id: sid_hex.clone(),
        user: current_user,
        remote_addr: init_metrics.kind.as_str().to_owned(),
        auth_tier,
        pq_suite: init_metrics.pq_suite_id,
        kx_group: init_metrics.kx_group.clone(),
    });

    let channels: Arc<Mutex<HashMap<u64, mpsc::Sender<Frame>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let ratchet = Arc::new(Mutex::new(PqRatchetState::new(
        sid,
        derive_initial_ratchet_root(&sid),
    )));

    // Spawn OOB datagram listener (RFC 9221 on QUIC / RFC 9297 on H2) for low-latency
    // PtySignal (Ctrl-C) and KeystrokeShadow frames.
    let dg_transport = transport.clone();
    let dg_channels = Arc::clone(&channels);
    let dgram_task = tokio::spawn(async move {
        while let Ok(raw) = dg_transport.recv_datagram().await {
            if let Ok((frame, _)) = Frame::decode(&raw)
                && let Some(ch_id) = crate::rpc_wire::frame_routing_channel_id(&frame)
            {
                let tx = dg_channels.lock().await.get(&ch_id).cloned();
                if let Some(tx) = tx {
                    let _ = tx.send(frame).await;
                }
            }
        }
    });

    if let Some(first) = initial_frame {
        dispatch_session_frame(
            first,
            &transport,
            &shared,
            &sid,
            &sid_hex,
            &channels,
            &ratchet,
            &policy,
        )
        .await;
    }

    loop {
        let frame = match transport.recv_frame().await {
            Ok(f) => f,
            Err(_) => break,
        };

        // Detect live mid-session carrier migration and record tamper-evident audit event.
        let cur_carrier = transport.active_carrier_kind().await;
        let cur_epoch = transport.carrier_epoch().await;
        if cur_epoch > last_epoch {
            shared.record_audit(AuditEvent::CarrierMigration {
                session_id: sid_hex.clone(),
                from_carrier: last_carrier.as_str().to_owned(),
                to_carrier: cur_carrier.as_str().to_owned(),
                carrier_epoch: cur_epoch,
            });
            last_carrier = cur_carrier;
            last_epoch = cur_epoch;
        }

        dispatch_session_frame(
            frame,
            &transport,
            &shared,
            &sid,
            &sid_hex,
            &channels,
            &ratchet,
            &policy,
        )
        .await;
    }

    dgram_task.abort();
    channels.lock().await.clear();

    // Clean up any PTY registry entries and resolved auth policy belonging to this session.
    {
        let mut reg = shared.pty_registry.write().await;
        reg.retain(|(s, _), _| s != &sid_hex);
    }
    {
        shared
            .auth_policies
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&sid);
    }

    shared.active_sessions.fetch_sub(1, Ordering::Relaxed);
    shared.record_audit(AuditEvent::SessionEnd {
        session_id: sid_hex,
        reason: "closed".into(),
        duration_secs: started_at.elapsed().as_secs(),
    });
    transport.close().await;
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_session_frame(
    frame: Frame,
    transport: &SessionTransport,
    shared: &Arc<SharedServerState>,
    sid: &[u8; 16],
    sid_hex: &str,
    channels: &Arc<Mutex<HashMap<u64, mpsc::Sender<Frame>>>>,
    ratchet: &Arc<Mutex<PqRatchetState>>,
    policy: &Option<PeerAuthPolicy>,
) {
    match frame {
        Frame::DoctorPing {
            nonce,
            timestamp_us,
        } => {
            let m = transport.metrics().await;
            let info = shared.build_doctor_info(&m);
            let info_json = serde_json::to_string(&info).unwrap_or_else(|_| "{}".into());
            let _ = transport
                .send_frame(Frame::DoctorPong {
                    nonce,
                    client_ts_us: timestamp_us,
                    server_info_json: info_json,
                })
                .await;
        }
        Frame::RekeyInit {
            rekey_epoch,
            x25519_pub,
            mlkem_pub,
        } => {
            let offer = RekeyOffer {
                epoch: rekey_epoch,
                mlkem768_encap_key: mlkem_pub,
                x25519_public_key: x25519_pub,
            };
            let result = {
                let mut r = ratchet.lock().await;
                r.respond_rekey(&offer)
            };
            match result {
                Ok((answer, new_key)) => {
                    let confirm_mac =
                        compute_rekey_confirm_mac(sid, answer.epoch, new_key.epoch_key_bytes());
                    shared.record_audit(AuditEvent::PqRekey {
                        session_id: sid_hex.to_owned(),
                        rekey_epoch: answer.epoch,
                        algorithm: "ML-KEM-768+X25519".into(),
                    });
                    let _ = transport
                        .send_frame(Frame::RekeyResp {
                            rekey_epoch: answer.epoch,
                            x25519_pub: answer.x25519_public_key,
                            mlkem_ct: answer.mlkem768_ciphertext,
                            confirm_mac,
                        })
                        .await;
                }
                Err(err) => {
                    warn!(error = %err, "PQ rekey respond_rekey failed");
                    let _ = transport
                        .send_frame(Frame::ErrorFrame {
                            code: 400,
                            message: format!("PQ rekey failed: {err}"),
                        })
                        .await;
                }
            }
        }
        Frame::ChannelOpen {
            channel_id,
            kind,
            mut target,
            ..
        } => {
            // Enforce PeerAuthPolicy restrictions before allocating channels or spawning processes.
            match kind {
                ChannelKind::Pty if policy.as_ref().is_some_and(|p| !p.allow_pty) => {
                    let _ = transport
                        .send_frame(Frame::ErrorFrame {
                            code: 403,
                            message: "PTY allocation disabled by authorized_keys policy".into(),
                        })
                        .await;
                    return;
                }
                ChannelKind::TcpForward | ChannelKind::UdpForward | ChannelKind::UnixForward
                    if policy.as_ref().is_some_and(|p| !p.allow_port_forwarding) =>
                {
                    let _ = transport
                        .send_frame(Frame::ErrorFrame {
                            code: 403,
                            message: "port forwarding disabled by authorized_keys policy".into(),
                        })
                        .await;
                    return;
                }
                _ => {}
            }

            let forced_command = policy.as_ref().and_then(|p| p.forced_command.clone());
            if matches!(kind, ChannelKind::Exec)
                && let Some(ref cmd) = forced_command
            {
                target = cmd.clone();
            }

            let (tx, rx) = mpsc::channel::<Frame>(256);
            channels.lock().await.insert(channel_id, tx);

            let t_clone = transport.clone();
            let s_clone = Arc::clone(shared);
            let ch_map = Arc::clone(channels);
            let sid_str = sid_hex.to_owned();
            let policy_clone = policy.clone();

            tokio::spawn(async move {
                match kind {
                    ChannelKind::Pty => {
                        if forced_command.is_none()
                            && let Some(persist_req) = parse_persistent_pty_target(&target)
                        {
                            handle_persistent_pty_channel(
                                channel_id,
                                persist_req,
                                rx,
                                t_clone,
                                s_clone,
                            )
                            .await;
                        } else {
                            handle_pty_channel(
                                channel_id,
                                target,
                                forced_command,
                                rx,
                                t_clone,
                                s_clone,
                                sid_str,
                            )
                            .await;
                        }
                    }
                    ChannelKind::Exec => {
                        handle_exec_channel(
                            channel_id,
                            target,
                            policy_clone,
                            rx,
                            t_clone,
                            s_clone,
                            sid_str,
                        )
                        .await;
                    }
                    ChannelKind::ExecRpc => {
                        handle_exec_rpc_channel(
                            channel_id,
                            policy_clone,
                            rx,
                            t_clone,
                            s_clone,
                            sid_str,
                        )
                        .await;
                    }
                    ChannelKind::FileSync => {
                        handle_file_sync_channel(channel_id, target, rx, t_clone, s_clone, sid_str)
                            .await;
                    }
                    ChannelKind::TcpForward => {
                        handle_tcp_forward_channel(
                            channel_id, target, rx, t_clone, s_clone, sid_str,
                        )
                        .await;
                    }
                    ChannelKind::UdpForward => {
                        handle_udp_forward_channel(
                            channel_id, target, rx, t_clone, s_clone, sid_str,
                        )
                        .await;
                    }
                    ChannelKind::UnixForward => {
                        handle_unix_forward_channel(
                            channel_id, target, rx, t_clone, s_clone, sid_str,
                        )
                        .await;
                    }
                    other => {
                        let _ = t_clone
                            .send_frame(Frame::ChannelClose {
                                channel_id,
                                exit_code: Some(1),
                                reason: format!("unsupported channel kind: {other:?}"),
                            })
                            .await;
                    }
                }
                ch_map.lock().await.remove(&channel_id);
            });
        }
        other => {
            if let Some(ch_id) = crate::rpc_wire::frame_routing_channel_id(&other) {
                let tx = channels.lock().await.get(&ch_id).cloned();
                if let Some(tx) = tx {
                    let _ = tx.send(other).await;
                }
            }
        }
    }
}

// ============================================================================
// 1. ChannelKind::Pty Handler
// ============================================================================

fn parse_pty_target(target: &str) -> (u16, u16, String) {
    let default_shell = std::env::var("SHELL")
        .ok()
        .filter(|s| !s.trim().is_empty() && Path::new(s).exists())
        .unwrap_or_else(|| "/bin/sh".to_owned());

    let trimmed = target.trim();
    if trimmed.is_empty() {
        return (24, 80, default_shell);
    }

    // Format: "ROWSxCOLS" or "ROWSxCOLS:/bin/bash"
    let (dims_part, shell_opt) = match trimmed.split_once(':') {
        Some((l, r)) => (l, Some(r)),
        None => (trimmed, None),
    };
    if let Some((r_s, c_s)) = dims_part.split_once('x')
        && let (Ok(r), Ok(c)) = (r_s.parse::<u16>(), c_s.parse::<u16>())
    {
        let shell = shell_opt
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or(default_shell);
        return (r.max(1), c.max(1), shell);
    }

    (24, 80, trimmed.to_owned())
}

enum PersistentPtyRequest {
    CreateUnnamed {
        rows: u16,
        cols: u16,
        cmd: String,
    },
    CreateOrAttach {
        rows: u16,
        cols: u16,
        name: String,
        cmd: String,
    },
    Attach {
        rows: u16,
        cols: u16,
        id_or_name: Option<String>,
    },
}

fn parse_persistent_pty_target(target: &str) -> Option<PersistentPtyRequest> {
    let trimmed = target.trim();
    let (rows, cols, rest) = if let Some((dims_part, after)) = trimmed.split_once(':')
        && let Some((r_s, c_s)) = dims_part.split_once('x')
        && let (Ok(r), Ok(c)) = (r_s.parse::<u16>(), c_s.parse::<u16>())
    {
        (r.max(1), c.max(1), after)
    } else {
        (24, 80, trimmed)
    };

    if rest == "__persist__" {
        return Some(PersistentPtyRequest::CreateUnnamed {
            rows,
            cols,
            cmd: "shell".to_owned(),
        });
    }
    if let Some(after) = rest.strip_prefix("__persist__:") {
        let (name_part, cmd_part) = match after.split_once(':') {
            Some((n, c)) => (n.trim(), c.trim()),
            None => (after.trim(), ""),
        };
        let cmd = if cmd_part.is_empty() {
            "shell".to_owned()
        } else {
            cmd_part.to_owned()
        };
        if name_part.is_empty() {
            return Some(PersistentPtyRequest::CreateUnnamed { rows, cols, cmd });
        }
        return Some(PersistentPtyRequest::CreateOrAttach {
            rows,
            cols,
            name: name_part.to_owned(),
            cmd,
        });
    }
    if rest == "__attach__" {
        return Some(PersistentPtyRequest::Attach {
            rows,
            cols,
            id_or_name: None,
        });
    }
    if let Some(after) = rest.strip_prefix("__attach__:") {
        let key = after.trim();
        return Some(PersistentPtyRequest::Attach {
            rows,
            cols,
            id_or_name: if key.is_empty() {
                None
            } else {
                Some(key.to_owned())
            },
        });
    }
    None
}

async fn handle_persistent_pty_channel(
    channel_id: u64,
    req: PersistentPtyRequest,
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
) {
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
    let attached_res: Result<AttachedPtyHandle> = match req {
        PersistentPtyRequest::CreateUnnamed { rows, cols, cmd } => {
            shared
                .persistent_ptys
                .create(None, &cmd, rows, cols, &term)
                .await
        }
        PersistentPtyRequest::CreateOrAttach {
            rows,
            cols,
            name,
            cmd,
        } => shared
            .persistent_ptys
            .create_or_attach(&name, &cmd, rows, cols, &term)
            .await
            .map(|(handle, _)| handle),
        PersistentPtyRequest::Attach {
            rows,
            cols,
            id_or_name,
        } => {
            shared
                .persistent_ptys
                .attach(id_or_name.as_deref(), rows, cols)
                .await
        }
    };

    let mut attached = match attached_res {
        Ok(h) => h,
        Err(err) => {
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(1),
                    reason: format!("persistent PTY failed: {err}"),
                })
                .await;
            return;
        }
    };

    // Deliver initial VT/kernel state snapshot and scrollback replay immediately on attach.
    let _ = transport
        .send_frame(snapshot_to_pty_state_frame(
            channel_id,
            &attached.initial_snapshot,
        ))
        .await;
    if !attached.initial_replay.is_empty() {
        let _ = transport
            .send_channel_data(channel_id, attached.initial_replay.clone())
            .await;
    }
    if let Ok(cwd) = std::env::current_dir()
        && let Ok(delta) = build_shadow_delta(&cwd, DEFAULT_MAX_CWD_ENTRIES)
    {
        let _ = transport
            .send_frame(shadow_delta_to_frame(channel_id, &delta))
            .await;
    }

    let mut pty_in_offset: u64 = 0;
    let mut last_sigint: Option<Instant> = None;
    let mut last_sigint_seq: u16 = 0;
    let mut exit_code: Option<i32> = None;
    let mut detach_reason: Option<String> = None;

    loop {
        tokio::select! {
            maybe_ev = attached.rx.recv() => {
                match maybe_ev {
                    Some(PersistentPtyEvent::Output(chunk)) => {
                        if transport.send_channel_data(channel_id, chunk).await.is_err() {
                            detach_reason = Some("detached".into());
                            break;
                        }
                    }
                    Some(PersistentPtyEvent::StateChanged(snap)) => {
                        let _ = transport
                            .send_frame(snapshot_to_pty_state_frame(channel_id, &snap))
                            .await;
                    }
                    Some(PersistentPtyEvent::CwdChanged(new_cwd)) => {
                        if let Ok(delta) = build_shadow_delta(Path::new(&new_cwd), DEFAULT_MAX_CWD_ENTRIES) {
                            let _ = transport
                                .send_frame(shadow_delta_to_frame(channel_id, &delta))
                                .await;
                        }
                    }
                    Some(PersistentPtyEvent::Exited(code)) => {
                        exit_code = Some(code);
                        break;
                    }
                    None => {
                        detach_reason = Some("displaced".into());
                        break;
                    }
                }
            }
            maybe_frame = rx.recv() => {
                let Some(frame) = maybe_frame else {
                    detach_reason = Some("detached".into());
                    break;
                };
                match frame {
                    Frame::ChannelData { offset, data, .. } => {
                        let end = offset.saturating_add(data.len() as u64);
                        if end > pty_in_offset {
                            let skip = pty_in_offset.saturating_sub(offset) as usize;
                            let fresh = &data[skip..];
                            if attached.write_input(fresh).await.is_err() {
                                break;
                            }
                            pty_in_offset = end;
                        }
                    }
                    Frame::KeystrokeShadow {
                        base_input_seq,
                        strokes,
                        ..
                    } => {
                        let mut cur = base_input_seq;
                        let mut write_failed = false;
                        for stroke in &strokes {
                            let next = cur.saturating_add(stroke.len() as u64);
                            if cur <= pty_in_offset && next > pty_in_offset {
                                let skip = (pty_in_offset - cur) as usize;
                                let fresh = &stroke[skip..];
                                if attached.write_input(fresh).await.is_err() {
                                    write_failed = true;
                                    break;
                                }
                                pty_in_offset = next;
                            } else if cur > pty_in_offset {
                                break;
                            }
                            cur = next;
                        }
                        if write_failed {
                            break;
                        }
                    }
                    Frame::PtySignal {
                        signal,
                        rows,
                        cols,
                        xpixel,
                        ypixel,
                        ..
                    } => {
                        if signal == libc::SIGWINCH as u8 || (signal == 0 && rows > 0 && cols > 0) {
                            let _ = attached.resize(rows, cols, xpixel, ypixel).await;
                        } else if signal == libc::SIGINT as u8 {
                            let now = Instant::now();
                            if xpixel != 0 {
                                if xpixel == last_sigint_seq {
                                    continue;
                                }
                                last_sigint_seq = xpixel;
                            } else if last_sigint
                                .is_some_and(|t| now.duration_since(t) < Duration::from_millis(80))
                            {
                                continue;
                            }
                            last_sigint = Some(now);
                            let _ = attached.send_sigint().await;
                        }
                    }
                    Frame::ChannelClose { reason, .. } => {
                        detach_reason = Some(if reason.is_empty() {
                            "detached".into()
                        } else {
                            reason
                        });
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    // Always detach cleanly WITHOUT killing the background persistent PTY!
    attached.detach().await;

    let (close_code, close_reason) = match exit_code {
        Some(code) => (Some(code), "pty_exited".into()),
        None => (
            Some(0),
            detach_reason.unwrap_or_else(|| "detached".into()),
        ),
    };
    let _ = transport
        .send_frame(Frame::ChannelClose {
            channel_id,
            exit_code: close_code,
            reason: close_reason,
        })
        .await;
}

async fn handle_pty_channel(
    channel_id: u64,
    target: String,
    forced_command: Option<String>,
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    let (rows, cols, parsed_shell) = parse_pty_target(&target);
    let (spawn_prog, spawn_args, shell): (String, Vec<String>, String) = match forced_command {
        Some(cmd) => {
            let trimmed = cmd.trim();
            if !trimmed.chars().any(char::is_whitespace) && Path::new(trimmed).is_file() {
                (trimmed.to_owned(), Vec::new(), trimmed.to_owned())
            } else {
                (
                    "/bin/sh".to_owned(),
                    vec!["-c".to_owned(), trimmed.to_owned()],
                    trimmed.to_owned(),
                )
            }
        }
        None => (parsed_shell.clone(), Vec::new(), parsed_shell),
    };
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());

    let pty = match ServerPty::spawn(
        &spawn_prog,
        &spawn_args,
        [
            ("TERM", term.as_str()),
            ("NSH_SESSION", "1"),
            ("NSH_SESSION_ID", sid_hex.as_str()),
        ],
        rows,
        cols,
    ) {
        Ok(p) => Arc::new(p),
        Err(err) => {
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(127),
                    reason: format!("failed to spawn PTY ({shell}): {err}"),
                })
                .await;
            return;
        }
    };

    let (pty_reader, pty_writer) = pty.split_io();
    let observer = Arc::new(Mutex::new(PassiveVtObserver::new(rows, cols)));
    let ring = Arc::new(Mutex::new(ScrollbackRingLog::default()));
    let coalescer = Arc::new(Mutex::new(AdaptiveFloodCoalescer::new(nsh_pty::FloodConfig {
        coalesce_interval: Duration::from_millis(200),
        ..nsh_pty::FloodConfig::default()
    })));
    let post_interrupt_until: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let echo_epoch = Arc::new(AtomicU64::new(1));
    let input_ack_seq = Arc::new(AtomicU64::new(0));
    let pt_seq = Arc::new(AtomicU64::new(0));

    let reg_entry = Arc::new(PtyRegistryEntry {
        session_id_hex: sid_hex.clone(),
        channel_id,
        target: shell.clone(),
        started_at_unix: now_unix_secs(),
        observer: Arc::clone(&observer),
        rows: AtomicU64::new(rows as u64),
        cols: AtomicU64::new(cols as u64),
        fg_is_shell: AtomicBool::new(true),
    });
    shared
        .pty_registry
        .write()
        .await
        .insert((sid_hex.clone(), channel_id), Arc::clone(&reg_entry));

    // Emit initial PtyStateFrame and initial ShadowIndexDelta.
    if let Ok(kstate) = pty.probe_kernel_state() {
        reg_entry
            .fg_is_shell
            .store(kstate.fg_is_shell, Ordering::Relaxed);
        let snap = {
            let obs = observer.lock().await;
            kstate.to_snapshot(&obs, 0, 0, 1)
        };
        let _ = transport
            .send_frame(snapshot_to_pty_state_frame(channel_id, &snap))
            .await;
    }

    if let Ok(cwd) = std::env::current_dir()
        && let Ok(delta) = build_shadow_delta(&cwd, DEFAULT_MAX_CWD_ENTRIES)
    {
        let _ = transport
            .send_frame(shadow_delta_to_frame(channel_id, &delta))
            .await;
    }

    // Spawn PTY output reader + flood coalescer + kernel state change emitter.
    let out_pty = Arc::clone(&pty);
    let out_obs = Arc::clone(&observer);
    let out_ring = Arc::clone(&ring);
    let out_coal = Arc::clone(&coalescer);
    let out_post_int = Arc::clone(&post_interrupt_until);
    let out_epoch = Arc::clone(&echo_epoch);
    let out_in_ack = Arc::clone(&input_ack_seq);
    let out_pt_seq = Arc::clone(&pt_seq);
    let out_reg = Arc::clone(&reg_entry);
    let out_transport = transport.clone();

    let output_task = tokio::spawn(async move {
        let mut last_state_sig: Option<(u32, u32, u8, bool, u64)> = None;
        let mut last_cwd: Option<String> = None;
        let mut tick = tokio::time::interval(Duration::from_millis(50));

        loop {
            tokio::select! {
                ev = pty_reader.read_event() => {
                    match ev {
                        Ok(PtyReadEvent::Data(chunk)) => {
                            let chunk_len = chunk.len() as u64;
                            let cur_seq = out_pt_seq.fetch_add(chunk_len, Ordering::Relaxed) + chunk_len;
                            let in_post_interrupt = {
                                let mut pi = out_post_int.lock().await;
                                match *pi {
                                    Some(until) if Instant::now() < until => true,
                                    Some(_) => {
                                        *pi = None;
                                        false
                                    }
                                    None => false,
                                }
                            };
                            let (action, priority_chunk, maybe_new_cwd, state_frame_opt) = {
                                let mut obs = out_obs.lock().await;
                                obs.observe(&chunk);
                                let _ = out_ring.lock().await.append(&chunk);

                                let cwd_changed = obs.cwd().and_then(|c| {
                                    if last_cwd.as_deref() != Some(c) {
                                        last_cwd = Some(c.to_owned());
                                        Some(c.to_owned())
                                    } else {
                                        None
                                    }
                                });

                                let mut coal = out_coal.lock().await;
                                let (action, priority_chunk) = if in_post_interrupt && chunk.len() <= 512 {
                                    // Post-SIGINT priority window (small interactive prompt / command
                                    // replies <= 512 B only — never large flood chunks!): deliver
                                    // immediately via priority-100 control stream + OOB datagram,
                                    // bypassing any stale pre-SIGINT packets draining on data_send!
                                    let _ = coal.on_pty_output(chunk.clone(), &obs, Instant::now());
                                    let _ = coal.on_client_ack(cur_seq, &obs);
                                    (FloodAction::Suppress, Some(chunk))
                                } else {
                                    // Real client ACK watermarks drive AdaptiveFloodCoalescer cleanly.
                                    (coal.on_pty_output(chunk, &obs, Instant::now()), None)
                                };

                                let sf = if let Ok(ks) = out_pty.probe_kernel_state() {
                                    out_reg.fg_is_shell.store(ks.fg_is_shell, Ordering::Relaxed);
                                    let ep = out_epoch.load(Ordering::Relaxed);
                                    let sig = (
                                        ks.flags.bits(),
                                        obs.vt_modes().bits(),
                                        obs.osc133_zone() as u8,
                                        ks.fg_is_shell,
                                        ep,
                                    );
                                    if last_state_sig != Some(sig) {
                                        last_state_sig = Some(sig);
                                        let snap = ks.to_snapshot(
                                            &obs,
                                            cur_seq,
                                            out_in_ack.load(Ordering::Relaxed),
                                            ep,
                                        );
                                        Some(snapshot_to_pty_state_frame(channel_id, &snap))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                                (action, priority_chunk, cwd_changed, sf)
                            };

                            if let Some(p_bytes) = priority_chunk {
                                let snap_frame = Frame::PtyCoalescedSnapshot {
                                    channel_id,
                                    seq_start: cur_seq.saturating_sub(chunk_len),
                                    seq_end: cur_seq,
                                    skipped_bytes: 0,
                                    snapshot_ansi: p_bytes,
                                };
                                // Redundant OOB RFC 9221 datagram delivery (completely immune to
                                // Stream-0 & Stream-1 HoL blocking under packet loss!).
                                if let Ok(enc) = snap_frame.encode_to_bytes()
                                    && enc.len() <= 1050
                                {
                                    let _ = out_transport.send_datagram(enc.clone()).await;
                                    let _ = out_transport.send_datagram(enc).await;
                                }
                                let _ = out_transport.send_frame(snap_frame).await;
                            } else {
                                emit_flood_action(channel_id, action, &out_transport).await;
                            }
                            if let Some(sf) = state_frame_opt {
                                let _ = out_transport.send_frame(sf).await;
                            }
                            if let Some(new_cwd) = maybe_new_cwd
                                && let Ok(delta) = build_shadow_delta(Path::new(&new_cwd), DEFAULT_MAX_CWD_ENTRIES)
                            {
                                let _ = out_transport
                                    .send_frame(shadow_delta_to_frame(channel_id, &delta))
                                    .await;
                            }
                        }
                        Ok(PtyReadEvent::PacketStatus(_)) => {
                            // Immediate termios/ioctl transition notification (e.g. `stty -echo`)!
                            let ep = out_epoch.fetch_add(1, Ordering::Relaxed) + 1;
                            if let Ok(ks) = out_pty.probe_kernel_state() {
                                out_reg.fg_is_shell.store(ks.fg_is_shell, Ordering::Relaxed);
                                let obs = out_obs.lock().await;
                                let sig = (
                                    ks.flags.bits(),
                                    obs.vt_modes().bits(),
                                    obs.osc133_zone() as u8,
                                    ks.fg_is_shell,
                                    ep,
                                );
                                last_state_sig = Some(sig);
                                let snap = ks.to_snapshot(
                                    &obs,
                                    out_pt_seq.load(Ordering::Relaxed),
                                    out_in_ack.load(Ordering::Relaxed),
                                    ep,
                                );
                                let _ = out_transport
                                    .send_frame(snapshot_to_pty_state_frame(channel_id, &snap))
                                    .await;
                            }
                        }
                        Ok(PtyReadEvent::Eof) | Err(_) => break,
                    }
                }
                _ = tick.tick() => {
                    // Periodic coalescer flush + kernel termios/fg_pgid probe.
                    let (tick_action, state_frame_opt) = {
                        let obs = out_obs.lock().await;
                        let tick_act = out_coal.lock().await.poll_tick(&obs, Instant::now());
                        let sf = if let Ok(ks) = out_pty.probe_kernel_state() {
                            out_reg.fg_is_shell.store(ks.fg_is_shell, Ordering::Relaxed);
                            let ep = out_epoch.load(Ordering::Relaxed);
                            let sig = (
                                ks.flags.bits(),
                                obs.vt_modes().bits(),
                                obs.osc133_zone() as u8,
                                ks.fg_is_shell,
                                ep,
                            );
                            if last_state_sig != Some(sig) {
                                last_state_sig = Some(sig);
                                let snap = ks.to_snapshot(
                                    &obs,
                                    out_pt_seq.load(Ordering::Relaxed),
                                    out_in_ack.load(Ordering::Relaxed),
                                    ep,
                                );
                                Some(snapshot_to_pty_state_frame(channel_id, &snap))
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        (tick_act, sf)
                    };
                    if let Some(act) = tick_action {
                        emit_flood_action(channel_id, act, &out_transport).await;
                    }
                    if let Some(sf) = state_frame_opt {
                        let _ = out_transport.send_frame(sf).await;
                    }
                }
            }
        }
    });

    // Input & OOB signal handler loop.
    // Exact monotonic L5.5 byte offset already written to `pty_writer`. Deduplicates
    // redundant `KeystrokeShadow` datagrams against reliable `ChannelData` in BOTH arrival orders
    // (datagram-first under packet loss OR stream-first normally) with zero duplicate execution.
    let mut pty_in_offset: u64 = 0;
    let mut last_sigint: Option<Instant> = None;
    let mut last_sigint_seq: u16 = 0;
    let mut output_done = output_task;

    loop {
        tokio::select! {
            _ = &mut output_done => {
                break;
            }
            maybe_frame = rx.recv() => {
                let Some(frame) = maybe_frame else {
                    break;
                };
                match frame {
                    Frame::ChannelData { offset, data, .. } => {
                        let end = offset.saturating_add(data.len() as u64);
                        if end > pty_in_offset {
                            let skip = pty_in_offset.saturating_sub(offset) as usize;
                            let fresh = &data[skip..];
                            if pty_writer.write_all(fresh).await.is_err() {
                                break;
                            }
                            pty_in_offset = end;
                            input_ack_seq.fetch_add(1, Ordering::Relaxed);
                            if fresh.contains(&b'\r') || fresh.contains(&b'\n') {
                                echo_epoch.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    Frame::KeystrokeShadow {
                        base_input_seq,
                        strokes,
                        ..
                    } => {
                        let mut cur = base_input_seq;
                        let mut write_failed = false;
                        for stroke in &strokes {
                            let next = cur.saturating_add(stroke.len() as u64);
                            if cur <= pty_in_offset && next > pty_in_offset {
                                let skip = (pty_in_offset - cur) as usize;
                                let fresh = &stroke[skip..];
                                if pty_writer.write_all(fresh).await.is_err() {
                                    write_failed = true;
                                    break;
                                }
                                pty_in_offset = next;
                                input_ack_seq.fetch_add(1, Ordering::Relaxed);
                                if fresh.contains(&b'\r') || fresh.contains(&b'\n') {
                                    echo_epoch.fetch_add(1, Ordering::Relaxed);
                                }
                            } else if cur > pty_in_offset {
                                // Never apply out-of-order bytes ahead of an earlier gap.
                                break;
                            }
                            cur = next;
                        }
                        if write_failed {
                            break;
                        }
                    }
                    Frame::ChannelAck { ack_offset, .. } => {
                        let resume_opt = {
                            let obs = observer.lock().await;
                            coalescer.lock().await.on_client_ack(ack_offset, &obs)
                        };
                        if let Some(act) = resume_opt {
                            emit_flood_action(channel_id, act, &transport).await;
                        }
                    }
                    Frame::PtySignal {
                        signal,
                        rows,
                        cols,
                        xpixel,
                        ypixel,
                        ..
                    } => {
                        if signal == libc::SIGWINCH as u8 || (signal == 0 && rows > 0 && cols > 0) {
                            let r = rows.max(1);
                            let c = cols.max(1);
                            let _ = pty.resize(r, c, xpixel, ypixel);
                            observer.lock().await.resize(r, c);
                            reg_entry.rows.store(r as u64, Ordering::Relaxed);
                            reg_entry.cols.store(c as u64, Ordering::Relaxed);
                        } else if signal == libc::SIGINT as u8 {
                            // Deduplicate redundant RFC 9221 datagram + Stream-0 SIGINT arrivals.
                            // Clients tag all redundant copies of one Ctrl-C press with a non-zero
                            // sequence number in `xpixel` so even multi-RTT Stream-0 retransmits
                            // are 100% suppressed while rapid intentional double-Ctrl-C passes.
                            let now = Instant::now();
                            if xpixel != 0 {
                                if xpixel == last_sigint_seq {
                                    continue;
                                }
                                last_sigint_seq = xpixel;
                            } else if last_sigint
                                .is_some_and(|t| now.duration_since(t) < Duration::from_millis(80))
                            {
                                continue;
                            }
                            last_sigint = Some(now);
                            // Probe kernel PTY state:
                            // - `!ISIG` (raw-mode apps like vim/emacs/tmux): deliver literal 0x03.
                            // - `ISIG && fg_is_shell`: write 0x03 through `pty_writer` so the kernel
                            //   TTY line discipline (`n_tty`) clears any partial canonical input line
                            //   (e.g., abandoned typed text) and delivers SIGINT cleanly to the shell.
                            // - `ISIG && !fg_is_shell` (runaway foreground child flood): fire OOB
                            //   `killpg(SIGINT)` + `TCIOFLUSH` immediately and open a brief 250 ms
                            //   priority-100 bypass window so the returned shell prompt beats any
                            //   stale flood packets still draining on `data_send`.
                            let ks_opt = pty.probe_kernel_state().ok();
                            let isig_enabled = ks_opt
                                .as_ref()
                                .map(|ks| ks.flags.contains(nsh_pty::KernelPtyFlags::ISIG))
                                .unwrap_or(true);
                            let fg_is_shell = ks_opt.as_ref().is_some_and(|ks| ks.fg_is_shell);

                            input_ack_seq.fetch_add(1, Ordering::Relaxed);
                            if !isig_enabled {
                                let _ = pty_writer.write_all(&[0x03]).await;
                                continue;
                            }
                            if fg_is_shell {
                                let _ = pty_writer.write_all(&[0x03]).await;
                            } else {
                                *post_interrupt_until.lock().await =
                                    Some(now + Duration::from_secs(2));
                                let _ = pty.send_oob_signal(Signal::SIGINT, true);
                            }
                            let ep = echo_epoch.fetch_add(1, Ordering::Relaxed) + 1;
                            let resume_opt = {
                                let obs = observer.lock().await;
                                coalescer.lock().await.reset_on_interrupt(&obs)
                            };
                            if let Some(act) = resume_opt {
                                emit_flood_action(channel_id, act, &transport).await;
                            }
                            if let Ok(ks) = pty.probe_kernel_state() {
                                let obs = observer.lock().await;
                                let snap = ks.to_snapshot(
                                    &obs,
                                    pt_seq.load(Ordering::Relaxed),
                                    input_ack_seq.load(Ordering::Relaxed),
                                    ep,
                                );
                                let _ = transport
                                    .send_frame(snapshot_to_pty_state_frame(channel_id, &snap))
                                    .await;
                            }
                        } else if let Ok(sig) = Signal::try_from(signal as i32) {
                            let _ = pty.send_oob_signal(sig, false);
                        }
                    }
                    Frame::ChannelClose { .. } => {
                        let _ = pty.kill_and_wait();
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    let exit_code = match pty.try_wait() {
        Ok(Some(st)) => st.code(),
        _ => {
            tokio::time::sleep(Duration::from_millis(30)).await;
            match pty.try_wait() {
                Ok(Some(st)) => st.code(),
                _ => pty.kill_and_wait().ok().and_then(|s| s.code()),
            }
        }
    };

    shared
        .pty_registry
        .write()
        .await
        .remove(&(sid_hex, channel_id));

    let _ = transport
        .send_frame(Frame::ChannelClose {
            channel_id,
            exit_code: exit_code.or(Some(0)),
            reason: "pty_exited".into(),
        })
        .await;
}

async fn emit_flood_action(
    channel_id: u64,
    action: FloodAction,
    transport: &SessionTransport,
) {
    match action {
        FloodAction::ForwardRaw(raw) => {
            let _ = transport.send_channel_data(channel_id, raw).await;
        }
        FloodAction::Suppress => {}
        FloodAction::EmitCoalesced {
            seq_start,
            seq_end,
            skipped_bytes,
            snapshot_ansi,
        } => {
            let _ = transport
                .send_frame(Frame::PtyCoalescedSnapshot {
                    channel_id,
                    seq_start,
                    seq_end,
                    skipped_bytes,
                    snapshot_ansi: Bytes::from(snapshot_ansi),
                })
                .await;
        }
        FloodAction::ResumeRaw {
            seq_start,
            seq_end,
            skipped_bytes,
            mut snapshot_ansi,
            tombstone_ansi,
        } => {
            if !tombstone_ansi.is_empty() {
                snapshot_ansi.extend_from_slice(&tombstone_ansi);
            }
            let _ = transport
                .send_frame(Frame::PtyCoalescedSnapshot {
                    channel_id,
                    seq_start,
                    seq_end,
                    skipped_bytes,
                    snapshot_ansi: Bytes::from(snapshot_ansi),
                })
                .await;
        }
    }
}

// ============================================================================
// 2. ChannelKind::Exec Handler (Clean 8-bit Binary Stdio for git/rsync/scripts)
// ============================================================================

async fn handle_exec_channel(
    channel_id: u64,
    target: String,
    policy: Option<PeerAuthPolicy>,
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    let (mut cmd, audit_argv) = if let Some(json_argv) = target.strip_prefix("argv:") {
        match serde_json::from_str::<Vec<String>>(json_argv) {
            Ok(argv) if !argv.is_empty() => {
                let mut c = Command::new(&argv[0]);
                c.args(&argv[1..]);
                (c, argv)
            }
            _ => {
                let _ = transport
                    .send_frame(Frame::ChannelClose {
                        channel_id,
                        exit_code: Some(127),
                        reason: "invalid argv JSON".into(),
                    })
                    .await;
                return;
            }
        }
    } else {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(&target);
        (c, vec!["/bin/sh".into(), "-c".into(), target.clone()])
    };

    if shared.multi_user
        && let Some(username) = policy
            .as_ref()
            .and_then(|p| p.authenticated_user.as_deref())
    {
        let user_info = match crate::auth::lookup_os_user(username) {
            Ok(info) => info,
            Err(err) => {
                let _ = transport
                    .send_frame(Frame::ErrorFrame {
                        code: 403,
                        message: format!("multi-user OS lookup failed for '{username}': {err}"),
                    })
                    .await;
                let _ = transport
                    .send_frame(Frame::ChannelClose {
                        channel_id,
                        exit_code: Some(1),
                        reason: "multi-user lookup failed".into(),
                    })
                    .await;
                return;
            }
        };

        #[cfg(unix)]
        {
            let my_uid = nix::unistd::geteuid();
            if my_uid.is_root() {
                cmd.uid(user_info.uid).gid(user_info.gid);
            } else if user_info.uid != my_uid.as_raw() {
                let _ = transport
                    .send_frame(Frame::ErrorFrame {
                        code: 403,
                        message: "multi-user UID switch requires root privileges".into(),
                    })
                    .await;
                let _ = transport
                    .send_frame(Frame::ChannelClose {
                        channel_id,
                        exit_code: Some(1),
                        reason: "multi-user UID switch requires root privileges".into(),
                    })
                    .await;
                return;
            }
        }

        cmd.env("HOME", &user_info.home_dir)
            .env("USER", &user_info.username)
            .env("LOGNAME", &user_info.username)
            .env("SHELL", &user_info.shell);
        if user_info.home_dir.is_dir() {
            cmd.current_dir(&user_info.home_dir);
        }
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(127),
                    reason: format!("exec spawn failed: {err}"),
                })
                .await;
            return;
        }
    };

    let mut child_stdin = child.stdin.take();
    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();

    // Pump stdout verbatim as 8-bit clean ChannelData.
    let t_out = transport.clone();
    let stdout_task = tokio::spawn(async move {
        if let Some(ref mut out) = child_stdout {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match out.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if t_out
                            .send_channel_data(channel_id, Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    // Pump stderr on a separate sideband frame (`Frame::FileSyncMsg`) so stdout stays
    // 100% 8-bit binary clean for `git` and `rsync`!
    let t_err = transport.clone();
    let stderr_task = tokio::spawn(async move {
        if let Some(ref mut err_pipe) = child_stderr {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match err_pipe.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if t_err
                            .send_frame(Frame::FileSyncMsg {
                                channel_id,
                                payload: Bytes::copy_from_slice(&buf[..n]),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    // Forward client stdin until child exits or client half-closes stdin.
    let exit_code = loop {
        tokio::select! {
            status = child.wait() => {
                break status.ok().and_then(|s| s.code()).unwrap_or(-1);
            }
            maybe_frame = rx.recv() => {
                match maybe_frame {
                    Some(Frame::ChannelData { data, .. }) => {
                        if let Some(ref mut stdin) = child_stdin {
                            if data.is_empty() {
                                let _ = stdin.shutdown().await;
                                child_stdin = None;
                            } else if stdin.write_all(&data).await.is_err() {
                                child_stdin = None;
                            }
                        }
                    }
                    Some(Frame::PtySignal { signal, .. }) => {
                        if signal == 4 {
                            // Half-close stdin EOF (VEOF).
                            if let Some(mut stdin) = child_stdin.take() {
                                let _ = stdin.shutdown().await;
                            }
                        } else if signal == libc::SIGINT as u8 || signal == libc::SIGTERM as u8 {
                            let _ = child.kill().await;
                        }
                    }
                    Some(Frame::ChannelClose { reason, .. }) => {
                        if reason == "stdin_eof" {
                            if let Some(mut stdin) = child_stdin.take() {
                                let _ = stdin.shutdown().await;
                            }
                        } else {
                            let _ = child.kill().await;
                            break -1;
                        }
                    }
                    None => {
                        drop(child_stdin.take());
                        let status = child.wait().await;
                        break status.ok().and_then(|s| s.code()).unwrap_or(-1);
                    }
                    _ => {}
                }
            }
        }
    };

    drop(child_stdin);
    // Drain all remaining stdout and stderr bytes before closing channel!
    let _ = stdout_task.await;
    let _ = stderr_task.await;

    let cwd_str = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| ".".into());
    shared.record_audit(AuditEvent::ExecCommand {
        session_id: sid_hex,
        argv: audit_argv,
        cwd: cwd_str,
        exit_code: Some(exit_code),
    });

    let _ = transport
        .send_frame(Frame::ChannelClose {
            channel_id,
            exit_code: Some(exit_code),
            reason: "exited".into(),
        })
        .await;
}

// ============================================================================
// 3. ChannelKind::ExecRpc Handler (Typed Remote Agent Backend + Live Snapshots)
// ============================================================================

async fn handle_exec_rpc_channel(
    channel_id: u64,
    policy: Option<PeerAuthPolicy>,
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    let mut buf = BytesMut::new();
    let req = loop {
        match rx.recv().await {
            Some(Frame::ChannelData { data, .. }) => {
                buf.extend_from_slice(&data);
                match try_decode_rpc_envelope::<AgentRpcRequest>(&mut buf) {
                    Ok(Some(req)) => break req,
                    Ok(None) => continue,
                    Err(err) => {
                        let resp = AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(
                            &AgentError::InvalidRequest(err.to_string()),
                        ));
                        if let Ok(enc) = encode_rpc_envelope(&resp) {
                            let _ = transport.send_channel_data(channel_id, enc).await;
                        }
                        let _ = transport
                            .send_frame(Frame::ChannelClose {
                                channel_id,
                                exit_code: Some(1),
                                reason: "rpc_decode_error".into(),
                            })
                            .await;
                        return;
                    }
                }
            }
            Some(Frame::ChannelClose { .. }) | None => return,
            _ => {}
        }
    };

    let metrics = transport.metrics().await;
    let backend = LocalProcessBackend::new().with_transport_info(
        metrics.kind.as_str(),
        &metrics.kx_group,
        "nshd",
    );

    let response = match req {
        AgentRpcRequest::Exec(mut exec_req) => {
            if let Some(forced) = policy.as_ref().and_then(|p| p.forced_command.as_ref()) {
                exec_req.argv = vec!["/bin/sh".into(), "-c".into(), forced.clone()];
            }
            let argv_copy = exec_req.argv.clone();
            let cwd_copy = exec_req.cwd.clone().unwrap_or_else(|| ".".into());
            match backend.exec(exec_req).await {
                Ok(res) => {
                    shared.record_audit(AuditEvent::ExecCommand {
                        session_id: sid_hex,
                        argv: argv_copy,
                        cwd: cwd_copy,
                        exit_code: Some(res.exit_code),
                    });
                    AgentRpcResponse::Exec(res)
                }
                Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(&e)),
            }
        }
        AgentRpcRequest::ReadFile(read_req) => match backend.read_file(read_req).await {
            Ok(res) => AgentRpcResponse::ReadFile(res),
            Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(&e)),
        },
        AgentRpcRequest::WriteFile(write_req) => match backend.write_file(write_req).await {
            Ok(res) => AgentRpcResponse::WriteFile(res),
            Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(&e)),
        },
        AgentRpcRequest::ListDir(list_req) => match backend.list_dir(list_req).await {
            Ok(res) => AgentRpcResponse::ListDir(res),
            Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(&e)),
        },
        AgentRpcRequest::SessionSnapshot(snap_req) => {
            match build_live_session_snapshot(&shared, &sid_hex, snap_req).await {
                Ok(snap) => AgentRpcResponse::SessionSnapshot(snap),
                Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(&e)),
            }
        }
        AgentRpcRequest::Doctor(_doc_req) => {
            let info = shared.build_doctor_info(&metrics);
            AgentRpcResponse::Doctor(DoctorResp {
                healthy: true,
                transport: info.carrier.clone(),
                pq_suite: info.kx_group.clone(),
                rtt_ms: if metrics.rtt_ms > 0.0 {
                    Some(metrics.rtt_ms)
                } else {
                    None
                },
                target: "nshd".into(),
                protocol_version: format!("nsh/{PROTOCOL_VERSION}"),
                policy_agent_id: None,
                policy_expires_at_unix: None,
                policy_allow_writes: None,
                policy_allow_port_forward: None,
                notes: vec![
                    format!("version={}", info.version),
                    format!("pq_suite_id={}", info.pq_suite),
                    format!("fingerprint={}", info.fingerprint),
                    format!("active_sessions={}", info.active_sessions),
                    format!("audit_entries={}", info.audit_entries),
                ],
            })
        }
        AgentRpcRequest::ServerDoctor => {
            AgentRpcResponse::ServerDoctor(shared.build_doctor_info(&metrics))
        }
        AgentRpcRequest::ListSessions => {
            let reg = shared.pty_registry.read().await;
            let mut list = Vec::with_capacity(reg.len());
            for entry in reg.values() {
                let cwd = entry.observer.lock().await.cwd().map(ToOwned::to_owned);
                list.push(SessionSummary {
                    session_id: entry.session_id_hex.clone(),
                    channel_id: entry.channel_id,
                    kind: "pty".into(),
                    target: entry.target.clone(),
                    cwd,
                    rows: entry.rows.load(Ordering::Relaxed) as u16,
                    cols: entry.cols.load(Ordering::Relaxed) as u16,
                    fg_is_shell: entry.fg_is_shell.load(Ordering::Relaxed),
                    started_at_unix: entry.started_at_unix,
                    name: None,
                    state: None,
                    persistent: false,
                });
            }
            drop(reg);

            let persistent_list = shared.persistent_ptys.list().await;
            for p in persistent_list {
                list.push(SessionSummary {
                    session_id: p.id,
                    channel_id: 0,
                    kind: "pty".into(),
                    target: p.target,
                    cwd: p.cwd,
                    rows: p.rows,
                    cols: p.cols,
                    fg_is_shell: p.fg_is_shell,
                    started_at_unix: p.started_at_unix,
                    name: p.name,
                    state: Some(p.state),
                    persistent: true,
                });
            }

            list.sort_by(|a, b| {
                a.session_id
                    .cmp(&b.session_id)
                    .then_with(|| a.channel_id.cmp(&b.channel_id))
            });
            AgentRpcResponse::ListSessions(list)
        }
        AgentRpcRequest::DirList(dir_req) => match crate::dir_sync::handle_dir_list(dir_req).await {
            Ok(res) => AgentRpcResponse::DirList(res),
            Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(
                &AgentError::Backend(e.to_string()),
            )),
        },
        AgentRpcRequest::DirApplyBundle(bundle_req) => {
            match crate::dir_sync::handle_dir_apply_bundle(bundle_req).await {
                Ok(res) => AgentRpcResponse::DirApplyBundle(res),
                Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(
                    &AgentError::Backend(e.to_string()),
                )),
            }
        }
        AgentRpcRequest::DirFetchBundle(fetch_req) => {
            match crate::dir_sync::handle_dir_fetch_bundle(fetch_req).await {
                Ok(res) => AgentRpcResponse::DirFetchBundle(res),
                Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(
                    &AgentError::Backend(e.to_string()),
                )),
            }
        }
        AgentRpcRequest::DirDelete(del_req) => {
            match crate::dir_sync::handle_dir_delete(del_req).await {
                Ok(res) => AgentRpcResponse::DirDelete(res),
                Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(
                    &AgentError::Backend(e.to_string()),
                )),
            }
        }
        AgentRpcRequest::KillSession { id_or_name } => {
            match shared.persistent_ptys.kill(&id_or_name).await {
                Ok(killed) => AgentRpcResponse::KillSession { killed },
                Err(e) => AgentRpcResponse::Error(RpcErrorPayload::from_agent_error(
                    &AgentError::Backend(e.to_string()),
                )),
            }
        }
    };

    if let Ok(encoded) = encode_rpc_envelope(&response) {
        let _ = transport.send_channel_data(channel_id, encoded).await;
    }
    let _ = transport
        .send_frame(Frame::ChannelClose {
            channel_id,
            exit_code: Some(0),
            reason: "rpc_done".into(),
        })
        .await;
}

async fn build_live_session_snapshot(
    shared: &SharedServerState,
    current_sid_hex: &str,
    req: SessionSnapshotReq,
) -> std::result::Result<SessionSnapshotResp, AgentError> {
    let entry_opt = {
        let reg = shared.pty_registry.read().await;
        if let Some(ref target_id) = req.session_id {
            reg.values()
                .find(|e| {
                    e.session_id_hex == *target_id
                        || format!("{}:{}", e.session_id_hex, e.channel_id) == *target_id
                        || format!("pty-{}", e.channel_id) == *target_id
                })
                .cloned()
        } else {
            // Prefer an active PTY in this session, else the newest active PTY on the daemon.
            reg.values()
                .filter(|e| e.session_id_hex == current_sid_hex)
                .max_by_key(|e| e.started_at_unix)
                .or_else(|| reg.values().max_by_key(|e| e.started_at_unix))
                .cloned()
        }
    };

    if let Some(entry) = entry_opt {
        let obs = entry.observer.lock().await;
        let raw_contents = obs.screen().contents();
        let clean = strip_ansi_escapes(&raw_contents);
        let viewport = match req.max_lines {
            Some(limit) => {
                let lines: Vec<&str> = clean.lines().collect();
                if lines.len() <= limit {
                    clean
                } else {
                    lines[lines.len() - limit..].join("\n")
                }
            }
            None => clean,
        };
        let (cursor_col, cursor_row) = obs.cursor_xy();
        let fg_is_shell = entry.fg_is_shell.load(Ordering::Relaxed);
        return Ok(SessionSnapshotResp {
            session_id: format!("{}:{}", entry.session_id_hex, entry.channel_id),
            viewport,
            rows: entry.rows.load(Ordering::Relaxed) as u16,
            cols: entry.cols.load(Ordering::Relaxed) as u16,
            cursor_row,
            cursor_col,
            cwd: obs.cwd().map(ToOwned::to_owned),
            osc133_zone: pty_osc133_to_agent(obs.osc133_zone()),
            foreground_process: Some(entry.target.clone()),
            foreground_running: !fg_is_shell,
            last_exit_code: obs.last_exit_code(),
            captured_at_unix: now_unix_secs(),
        });
    }

    // Fall back to persistent PTY sessions when no ephemeral PTY matches.
    let persist_key = req.session_id.as_deref().unwrap_or("");
    match shared
        .persistent_ptys
        .snapshot(persist_key, req.max_lines.unwrap_or(0))
        .await
    {
        Ok(Some((viewport, cwd, fg_is_shell, rows, cols))) => {
            let resolved_sid = req
                .session_id
                .clone()
                .unwrap_or_else(|| current_sid_hex.to_owned());
            return Ok(SessionSnapshotResp {
                session_id: resolved_sid,
                viewport,
                rows,
                cols,
                cursor_row: 0,
                cursor_col: 0,
                cwd,
                osc133_zone: crate::agent::exec_rpc::Osc133Zone::Unknown,
                foreground_process: None,
                foreground_running: !fg_is_shell,
                last_exit_code: None,
                captured_at_unix: now_unix_secs(),
            });
        }
        Ok(None) => {}
        Err(err) => {
            return Err(AgentError::Backend(err.to_string()));
        }
    }

    if let Some(target_id) = req.session_id {
        return Err(AgentError::NotFound(format!(
            "no active PTY session matching '{target_id}'"
        )));
    }

    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    Ok(SessionSnapshotResp {
        session_id: current_sid_hex.to_owned(),
        viewport: String::new(),
        rows: 24,
        cols: 80,
        cursor_row: 0,
        cursor_col: 0,
        cwd,
        osc133_zone: crate::agent::exec_rpc::Osc133Zone::Unknown,
        foreground_process: None,
        foreground_running: false,
        last_exit_code: None,
        captured_at_unix: now_unix_secs(),
    })
}

// ============================================================================
// 4. ChannelKind::FileSync Handler (Delegated to `crate::file_sync`)
// ============================================================================

/// Load any previously verified chunks from a partial resume cache file.
pub fn load_partial_chunks(path: &Path) -> HashMap<[u8; 32], Vec<u8>> {
    let mut map = HashMap::new();
    let Ok(bytes) = fs::read(path) else {
        return map;
    };
    let mut cursor = bytes.as_slice();
    while cursor.len() >= 36 {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&cursor[..32]);
        let len = u32::from_be_bytes([cursor[32], cursor[33], cursor[34], cursor[35]]) as usize;
        cursor = &cursor[36..];
        if cursor.len() < len {
            break;
        }
        let data = cursor[..len].to_vec();
        cursor = &cursor[len..];
        if *blake3::hash(&data).as_bytes() == hash {
            map.insert(hash, data);
        }
    }
    map
}

/// Append a verified chunk to the partial resume cache file.
pub fn append_partial_chunk(path: &Path, hash: &[u8; 32], data: &[u8]) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(hash);
        let _ = f.write_all(&(data.len() as u32).to_be_bytes());
        let _ = f.write_all(data);
    }
}

async fn handle_file_sync_channel(
    channel_id: u64,
    target: String,
    rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    crate::file_sync::handle_file_sync_channel(channel_id, target, rx, transport, shared, sid_hex)
        .await;
}

// ============================================================================
// 5. ChannelKind::TcpForward, UdpForward, UnixForward Handlers
// ============================================================================

async fn handle_tcp_forward_channel(
    channel_id: u64,
    target: String,
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    let stream = match TcpStream::connect(&target).await {
        Ok(s) => {
            let _ = s.set_nodelay(true);
            s
        }
        Err(err) => {
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(1),
                    reason: format!("tcp connect to '{target}' failed: {err}"),
                })
                .await;
            return;
        }
    };

    shared.record_audit(AuditEvent::PortForward {
        session_id: sid_hex,
        direction: "local".into(),
        bind_addr: "client".into(),
        target_addr: target,
        protocol: "tcp".into(),
    });

    let (mut tcp_rd, mut tcp_wr) = stream.into_split();
    let t_rd = transport.clone();
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match tcp_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if t_rd
                        .send_channel_data(channel_id, Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::ChannelData { data, .. } => {
                if tcp_wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            Frame::ChannelClose { .. } => break,
            _ => {}
        }
    }

    let _ = tcp_wr.shutdown().await;
    let _ = read_task.await;
    let _ = transport
        .send_frame(Frame::ChannelClose {
            channel_id,
            exit_code: Some(0),
            reason: "tcp_forward_closed".into(),
        })
        .await;
}

async fn handle_udp_forward_channel(
    channel_id: u64,
    target: String,
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    let bind_addr = if target.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = match UdpSocket::bind(bind_addr).await {
        Ok(s) => match s.connect(&target).await {
            Ok(()) => Arc::new(s),
            Err(err) => {
                let _ = transport
                    .send_frame(Frame::ChannelClose {
                        channel_id,
                        exit_code: Some(1),
                        reason: format!("udp connect to '{target}' failed: {err}"),
                    })
                    .await;
                return;
            }
        },
        Err(err) => {
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(1),
                    reason: format!("udp bind failed: {err}"),
                })
                .await;
            return;
        }
    };

    shared.record_audit(AuditEvent::PortForward {
        session_id: sid_hex,
        direction: "local".into(),
        bind_addr: "client".into(),
        target_addr: target,
        protocol: "udp".into(),
    });

    let sock_rd = Arc::clone(&sock);
    let t_rd = transport.clone();
    let rd_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok(n) = sock_rd.recv(&mut buf).await {
            if t_rd
                .send_frame(Frame::UdpDatagram {
                    flow_id: channel_id,
                    payload: Bytes::copy_from_slice(&buf[..n]),
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::UdpDatagram { payload, .. } => {
                let _ = sock.send(&payload).await;
            }
            Frame::ChannelData { data, .. } => {
                let _ = sock.send(&data).await;
            }
            Frame::ChannelClose { .. } => break,
            _ => {}
        }
    }

    rd_task.abort();
    let _ = transport
        .send_frame(Frame::ChannelClose {
            channel_id,
            exit_code: Some(0),
            reason: "udp_forward_closed".into(),
        })
        .await;
}

async fn handle_unix_forward_channel(
    channel_id: u64,
    target: String,
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    let stream = match tokio::net::UnixStream::connect(&target).await {
        Ok(s) => s,
        Err(err) => {
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(1),
                    reason: format!("unix connect to '{target}' failed: {err}"),
                })
                .await;
            return;
        }
    };

    shared.record_audit(AuditEvent::PortForward {
        session_id: sid_hex,
        direction: "local".into(),
        bind_addr: "client".into(),
        target_addr: target,
        protocol: "unix".into(),
    });

    let (mut u_rd, mut u_wr) = stream.into_split();
    let t_rd = transport.clone();
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match u_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if t_rd
                        .send_channel_data(channel_id, Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::ChannelData { data, .. } => {
                if u_wr.write_all(&data).await.is_err() {
                    break;
                }
            }
            Frame::ChannelClose { .. } => break,
            _ => {}
        }
    }

    let _ = u_wr.shutdown().await;
    let _ = read_task.await;
    let _ = transport
        .send_frame(Frame::ChannelClose {
            channel_id,
            exit_code: Some(0),
            reason: "unix_forward_closed".into(),
        })
        .await;
}

fn current_os_username() -> Option<String> {
    #[cfg(unix)]
    {
        if let Ok(Some(user)) = nix::unistd::User::from_uid(nix::unistd::geteuid())
            && !user.name.is_empty()
        {
            return Some(user.name);
        }
    }
    std::env::var("USER").ok().filter(|u| !u.is_empty())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use nsh_transport::{AgileConfig, AgileSessionClient};

    use super::*;
    use crate::dir_sync::{DirSyncOptions, sync_dir_download, sync_dir_upload};
    use crate::rpc_wire::{ClientSessionMux, RemoteAgentBackend};

    static SERVER_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = SERVER_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-server-test-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn localhost_ephemeral() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    #[test]
    fn session_summary_json_backwards_compat() {
        let legacy_json = r#"{
            "session_id": "abc123",
            "channel_id": 7,
            "kind": "pty",
            "target": "/bin/sh",
            "rows": 24,
            "cols": 80,
            "fg_is_shell": true,
            "started_at_unix": 1700000000
        }"#;
        let parsed: SessionSummary =
            serde_json::from_str(legacy_json).expect("legacy JSON must deserialize");
        assert_eq!(parsed.session_id, "abc123");
        assert_eq!(parsed.name, None);
        assert_eq!(parsed.state, None);
        assert!(!parsed.persistent);

        let reserialized = serde_json::to_string(&parsed).unwrap();
        assert!(!reserialized.contains("\"name\""));
        assert!(!reserialized.contains("\"state\""));
    }

    #[tokio::test]
    async fn persistent_pty_create_detach_reattach_list_snapshot_and_kill_live() {
        let dir = temp_dir("persist-live");
        let cfg = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle = NshdHandle::start(cfg).await.expect("start nshd");

        let cli_cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux1 = ClientSessionMux::new(
            AgileSessionClient::connect(cli_cfg.clone())
                .await
                .expect("connect mux1"),
        );

        // 1. Open named persistent PTY and send a marker command.
        let (ch1, mut rx1) = mux1
            .open_channel(
                ChannelKind::Pty,
                QosTier::Tier1InteractivePty,
                "__persist__:work:/bin/sh",
            )
            .await
            .expect("open persistent PTY");

        mux1.send_channel_data(ch1, Bytes::from_static(b"echo PERSIST_WAVE2A_MARKER\n"))
            .await
            .expect("send command");

        let mut seen = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !seen.contains("PERSIST_WAVE2A_MARKER") {
            let frame = tokio::time::timeout_at(deadline, rx1.recv())
                .await
                .expect("timeout waiting for persistent PTY output")
                .expect("persistent PTY channel closed unexpectedly");
            if let Frame::ChannelData { data, .. } = frame {
                seen.push_str(&String::from_utf8_lossy(&data));
            }
        }

        // 2. Detach cleanly without killing the background PTY.
        mux1.send_frame(Frame::ChannelClose {
            channel_id: ch1,
            exit_code: Some(0),
            reason: "detach".into(),
        })
        .await
        .expect("send detach");
        mux1.close().await;

        // 3. Reconnect with a brand-new session: ListSessions must show detached persistent PTY.
        let mux2 = ClientSessionMux::new(
            AgileSessionClient::connect(cli_cfg)
                .await
                .expect("connect mux2"),
        );
        let backend = RemoteAgentBackend::new(Arc::clone(&mux2), "localhost");

        let mut detached_ok = false;
        let list_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < list_deadline {
            let sessions = backend.list_sessions().await.expect("list_sessions");
            if let Some(s) = sessions.iter().find(|s| s.name.as_deref() == Some("work"))
                && s.persistent
                && s.state.as_deref() == Some("detached")
            {
                detached_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(detached_ok, "expected detached persistent session 'work'");

        // 4. SessionSnapshot must fall back to persistent PTYs cleanly.
        let snap = backend
            .session_snapshot(SessionSnapshotReq {
                session_id: Some("work".into()),
                max_lines: Some(50),
            })
            .await
            .expect("snapshot persistent session");
        assert!(
            snap.viewport.contains("PERSIST_WAVE2A_MARKER"),
            "snapshot viewport missing marker: {:?}",
            snap.viewport
        );

        // 5. Reattach via __attach__:work and verify scrollback replay contains our marker.
        let (ch2, mut rx2) = mux2
            .open_channel(
                ChannelKind::Pty,
                QosTier::Tier1InteractivePty,
                "__attach__:work",
            )
            .await
            .expect("reattach persistent PTY");
        let mut replayed = String::new();
        let replay_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !replayed.contains("PERSIST_WAVE2A_MARKER") {
            let frame = tokio::time::timeout_at(replay_deadline, rx2.recv())
                .await
                .expect("timeout waiting for reattach replay")
                .expect("reattach channel closed");
            if let Frame::ChannelData { data, .. } = frame {
                replayed.push_str(&String::from_utf8_lossy(&data));
            }
        }
        mux2.send_frame(Frame::ChannelClose {
            channel_id: ch2,
            exit_code: Some(0),
            reason: "detach".into(),
        })
        .await
        .ok();

        // 6. KillSession RPC terminates the persistent PTY cleanly.
        assert!(mux2.kill_session("work").await.expect("kill_session"));
        assert!(!mux2.kill_session("work").await.expect("second kill returns false"));
        let remaining = backend.list_sessions().await.expect("list after kill");
        assert!(remaining.iter().all(|s| s.name.as_deref() != Some("work")));

        mux2.close().await;
        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dir_sync_upload_and_download_over_live_nshd() {
        let dir = temp_dir("dir-sync-live");
        let src = dir.join("src");
        let remote = dir.join("remote");
        let dst = dir.join("dst");
        fs::create_dir_all(src.join("nested")).unwrap();

        fs::write(src.join("small.txt"), b"hello wave 2a tiny file").unwrap();
        fs::write(src.join("nested").join("cfg.toml"), b"port = 4433\n").unwrap();
        // Large file >= 64 KiB exercises FileSync large-file transfer via ClientSessionMux.
        let large_data: Vec<u8> = (0..(96 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(src.join("large.bin"), &large_data).unwrap();

        let cfg = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle = NshdHandle::start(cfg).await.expect("start nshd");

        let cli_cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux = ClientSessionMux::new(
            AgileSessionClient::connect(cli_cfg)
                .await
                .expect("connect mux"),
        );

        let opts = DirSyncOptions::default();
        let up_stats = sync_dir_upload(
            Arc::clone(&mux),
            &src,
            remote.to_str().unwrap(),
            &opts,
        )
        .await
        .expect("live dir_sync upload");
        assert_eq!(up_stats.files_transferred, 3);
        assert_eq!(
            fs::read(remote.join("small.txt")).unwrap(),
            b"hello wave 2a tiny file"
        );
        assert_eq!(fs::read(remote.join("large.bin")).unwrap(), large_data);

        let down_stats = sync_dir_download(
            mux.into_dir_sync_client(),
            remote.to_str().unwrap(),
            &dst,
            &opts,
        )
        .await
        .expect("live dir_sync download via MuxDirSyncClient");
        assert_eq!(down_stats.files_transferred, 3);
        assert_eq!(
            fs::read(dst.join("nested").join("cfg.toml")).unwrap(),
            b"port = 4433\n"
        );
        assert_eq!(fs::read(dst.join("large.bin")).unwrap(), large_data);

        mux.close().await;
        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
