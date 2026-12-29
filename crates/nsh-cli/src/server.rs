//! `nshd` Server Engine: dual-stack PQ QUIC + HTTP/2 Extended CONNECT (`AgileServer`)
//! and Day-0 framed `--stdio` (`StdioCarrier`) session server.
//!
//! Handles multiplexed `Pty`, `Exec`, `ExecRpc`, `FileSync` (FastCDC + BLAKE3 delta
//! upload/download with partial-transfer resume), `TcpForward`, `UdpForward`,
//! `UnixForward`, hybrid `ML-KEM-768 + X25519` PQ-PCS rekeying, `DoctorPing`/`DoctorPong`,
//! and Ed25519-signed hash-chained `AuditChain` logging.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use bytes::{Bytes, BytesMut};
use nix::sys::signal::Signal;
use nsh_crypto::{
    AuditChain, AuditEntry, AuditEvent, HostIdentity, PqRatchetState, RekeyOffer,
    generate_session_id,
};
use nsh_proto::{ChannelKind, Frame, KeystrokeDeduplicator, PROTOCOL_VERSION};
use nsh_pty::{
    AdaptiveFloodCoalescer, DEFAULT_MAX_CWD_ENTRIES, FloodAction, PassiveVtObserver,
    PtyReadEvent, ScrollbackRingLog, ServerPty, build_shadow_delta,
};
use nsh_transfer::delta::{
    ChunkProfile, FileManifest, FileSyncChunk, FileSyncComplete, FileSyncManifest,
    FileSyncMessage, FileSyncNeedChunks, apply_chunks_with_plan, compute_delta_plan,
    compute_manifest_with_profile, read_chunk_from_file,
};
use nsh_transport::{
    AgileServer, AgileServerSession, CarrierKind, CarrierMetrics, QuicTransportOptions,
    StdioCarrier,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock, mpsc};
use tracing::{debug, info, warn};

use crate::agent::exec_rpc::{
    AgentBackend, AgentError, DoctorResp, LocalProcessBackend, SessionSnapshotReq,
    SessionSnapshotResp, strip_ansi_escapes,
};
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
#[derive(Debug, Clone, Default)]
pub struct NshdAuthOptions {
    /// Optional one-time hex bearer token required in `SessionInit.term`.
    pub auth_token: Option<String>,
    /// Optional path to an OpenSSH `authorized_keys` file containing allowed `ssh-ed25519` keys.
    pub authorized_keys: Option<PathBuf>,
    /// Ephemeral single-use daemon mode (auto-exits cleanly after idle / session completion).
    pub ephemeral: bool,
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
struct SharedServerState {
    fingerprint: String,
    audit_pubkey: [u8; 32],
    audit_chain: StdMutex<AuditChain>,
    audit_log_path: Option<PathBuf>,
    pty_registry: RwLock<HashMap<(String, u64), Arc<PtyRegistryEntry>>>,
    active_sessions: AtomicUsize,
}

impl SharedServerState {
    fn new(identity: &HostIdentity, audit_log_path: Option<PathBuf>) -> Result<Self> {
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
            active_sessions: AtomicUsize::new(0),
        })
    }

    fn record_audit(&self, event: AuditEvent) {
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
                let keys = crate::auth::load_authorized_keys_file(&path)?;
                if keys.is_empty() && auth_token.is_none() {
                    bail!(
                        "authorized_keys file {} contains no valid unrestricted ssh-ed25519 public keys",
                        path.display()
                    );
                }
                Some(path)
            }
            None => None,
        };

        let auth_hook = crate::auth::build_auth_hook_live(
            auth_token,
            authorized_keys_path,
            fingerprint.clone(),
        );

        let shared = Arc::new(SharedServerState::new(&identity, config.audit_log.clone())?);
        let server = Arc::new(
            AgileServer::bind_with_auth(
                config.quic_listen,
                config.h2_listen,
                &identity,
                &QuicTransportOptions::default(),
                auth_hook,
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

        info!(
            %quic_addr,
            %h2_addr,
            %fingerprint,
            ephemeral = auth_opts.ephemeral,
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
        self.server.shutdown();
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
    let shared = Arc::new(SharedServerState::new(&identity, config.audit_log.clone())?);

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
enum SessionTransport {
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

    async fn send_frame(&self, frame: Frame) -> Result<()> {
        match self {
            SessionTransport::Agile(s) => Ok(s.send_frame(frame).await?),
            SessionTransport::Stdio { carrier, .. } => Ok(carrier.send_frame(frame).await?),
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

    let current_user = std::env::var("USER").unwrap_or_else(|_| "unknown".into());
    shared.record_audit(AuditEvent::SessionStart {
        session_id: sid_hex.clone(),
        user: current_user,
        remote_addr: init_metrics.kind.as_str().to_owned(),
        auth_tier: "pq-tls13".into(),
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
        )
        .await;
    }

    dgram_task.abort();
    channels.lock().await.clear();

    // Clean up any PTY registry entries belonging to this session.
    {
        let mut reg = shared.pty_registry.write().await;
        reg.retain(|(s, _), _| s != &sid_hex);
    }

    shared.active_sessions.fetch_sub(1, Ordering::Relaxed);
    shared.record_audit(AuditEvent::SessionEnd {
        session_id: sid_hex,
        reason: "closed".into(),
        duration_secs: started_at.elapsed().as_secs(),
    });
    transport.close().await;
}

async fn dispatch_session_frame(
    frame: Frame,
    transport: &SessionTransport,
    shared: &Arc<SharedServerState>,
    sid: &[u8; 16],
    sid_hex: &str,
    channels: &Arc<Mutex<HashMap<u64, mpsc::Sender<Frame>>>>,
    ratchet: &Arc<Mutex<PqRatchetState>>,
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
            target,
            ..
        } => {
            let (tx, rx) = mpsc::channel::<Frame>(256);
            channels.lock().await.insert(channel_id, tx);

            let t_clone = transport.clone();
            let s_clone = Arc::clone(shared);
            let ch_map = Arc::clone(channels);
            let sid_str = sid_hex.to_owned();

            tokio::spawn(async move {
                match kind {
                    ChannelKind::Pty => {
                        handle_pty_channel(channel_id, target, rx, t_clone, s_clone, sid_str).await;
                    }
                    ChannelKind::Exec => {
                        handle_exec_channel(channel_id, target, rx, t_clone, s_clone, sid_str)
                            .await;
                    }
                    ChannelKind::ExecRpc => {
                        handle_exec_rpc_channel(channel_id, rx, t_clone, s_clone, sid_str).await;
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

async fn handle_pty_channel(
    channel_id: u64,
    target: String,
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    let (rows, cols, shell) = parse_pty_target(&target);
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());

    let pty = match ServerPty::spawn(
        &shell,
        &[] as &[&str],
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
                                let (action, priority_chunk) = if in_post_interrupt {
                                    // Post-SIGINT priority window: deliver fresh shell prompt bytes
                                    // immediately via priority-100 control stream (PtyCoalescedSnapshot),
                                    // bypassing any stale pre-SIGINT packets still draining on data_send!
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
    let mut dedup = KeystrokeDeduplicator::new();
    let mut last_sigint: Option<Instant> = None;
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
                    Frame::ChannelData { data, .. } => {
                        let seq = input_ack_seq.fetch_add(1, Ordering::Relaxed) + 1;
                        dedup.record_seq(seq);
                        if pty_writer.write_all(&data).await.is_err() {
                            break;
                        }
                        if data.contains(&b'\r') || data.contains(&b'\n') {
                            echo_epoch.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Frame::KeystrokeShadow {
                        base_input_seq,
                        strokes,
                        ..
                    } => {
                        for (seq, stroke) in dedup.accept_shadow(base_input_seq, &strokes) {
                            input_ack_seq.fetch_max(seq, Ordering::Relaxed);
                            if pty_writer.write_all(&stroke).await.is_err() {
                                break;
                            }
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
                            let now = Instant::now();
                            if last_sigint.is_some_and(|t| now.duration_since(t) < Duration::from_millis(80)) {
                                continue;
                            }
                            last_sigint = Some(now);
                            *post_interrupt_until.lock().await =
                                Some(now + Duration::from_millis(200));
                            let _ = pty.send_oob_signal(Signal::SIGINT, true);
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
        AgentRpcRequest::Exec(exec_req) => {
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
                });
            }
            list.sort_by(|a, b| {
                a.session_id
                    .cmp(&b.session_id)
                    .then_with(|| a.channel_id.cmp(&b.channel_id))
            });
            AgentRpcResponse::ListSessions(list)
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
// 4. ChannelKind::FileSync Handler (FastCDC + BLAKE3 Delta Upload & Download)
// ============================================================================

async fn recv_filesync_msg(rx: &mut mpsc::Receiver<Frame>) -> Result<FileSyncMessage> {
    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::FileSyncMsg { payload, .. } => {
                return FileSyncMessage::decode(&payload).context("decode FileSyncMessage");
            }
            Frame::ChannelClose { reason, .. } => {
                bail!("FileSync channel closed: {reason}");
            }
            Frame::ErrorFrame { code, message } => {
                bail!("FileSync remote error ({code}): {message}");
            }
            _ => {}
        }
    }
    bail!("FileSync channel ended unexpectedly")
}

/// Partial-transfer chunk resume cache path in the destination directory.
fn resume_cache_path(dst: &Path, total_hash: &[u8; 32]) -> PathBuf {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let prefix = hex::encode(&total_hash[..8]);
    parent.join(format!(".nsh-resume-{prefix}.chunks"))
}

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
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    let res = if let Some(remote_path) = target.strip_prefix("put:") {
        handle_file_upload(channel_id, Path::new(remote_path), &mut rx, &transport, &shared, &sid_hex).await
    } else if let Some(remote_path) = target.strip_prefix("get:") {
        handle_file_download(channel_id, Path::new(remote_path), &mut rx, &transport, &shared, &sid_hex).await
    } else {
        Err(anyhow!(
            "invalid FileSync target '{target}' (expected 'put:<path>' or 'get:<path>')"
        ))
    };

    match res {
        Ok(()) => {
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(0),
                    reason: "file_sync_ok".into(),
                })
                .await;
        }
        Err(err) => {
            debug!(channel_id, error = %err, "FileSync channel failed");
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(1),
                    reason: err.to_string(),
                })
                .await;
        }
    }
}

async fn handle_file_upload(
    channel_id: u64,
    dst_path: &Path,
    rx: &mut mpsc::Receiver<Frame>,
    transport: &SessionTransport,
    shared: &SharedServerState,
    sid_hex: &str,
) -> Result<()> {
    let hello = match recv_filesync_msg(rx).await? {
        FileSyncMessage::Hello(h) => h,
        other => bail!("expected FileSync Hello, got {other:?}"),
    };
    let profile: ChunkProfile = hello.profile;
    profile.validate()?;

    let src_manifest: FileManifest = match recv_filesync_msg(rx).await? {
        FileSyncMessage::Manifest(FileSyncManifest { manifest }) => manifest,
        other => bail!("expected FileSync Manifest, got {other:?}"),
    };

    let existing_manifest = if dst_path.exists() {
        compute_manifest_with_profile(dst_path, profile).ok()
    } else {
        None
    };

    let cache_path = resume_cache_path(dst_path, &src_manifest.total_hash);
    let mut received_chunks = load_partial_chunks(&cache_path);
    let partial_hashes: HashSet<[u8; 32]> = received_chunks.keys().copied().collect();

    let plan = compute_delta_plan(&src_manifest, existing_manifest.as_ref(), &partial_hashes);

    let need_msg = FileSyncMessage::NeedChunks(FileSyncNeedChunks {
        missing_chunks: plan.missing_chunks.clone(),
    });
    transport
        .send_frame(Frame::FileSyncMsg {
            channel_id,
            payload: need_msg.encode(),
        })
        .await?;

    let mut remaining: HashSet<u32> = plan.missing_chunks.iter().copied().collect();
    let mut wire_bytes_transferred: u64 = 0;
    let mut wire_chunks_sent: u32 = 0;

    while !remaining.is_empty() {
        match recv_filesync_msg(rx).await? {
            FileSyncMessage::Chunk(FileSyncChunk {
                index, hash, data, ..
            }) => {
                let actual = *blake3::hash(&data).as_bytes();
                if actual != hash {
                    bail!(
                        "uploaded chunk {index} BLAKE3 mismatch: expected {}, got {}",
                        hex::encode(hash),
                        hex::encode(actual)
                    );
                }
                append_partial_chunk(&cache_path, &hash, &data);
                wire_bytes_transferred += data.len() as u64;
                wire_chunks_sent += 1;
                received_chunks.insert(hash, data);
                remaining.remove(&index);
            }
            other => bail!("expected FileSync Chunk, got {other:?}"),
        }
    }

    let existing_ref = dst_path.exists().then_some(dst_path);
    let stats = apply_chunks_with_plan(
        dst_path,
        existing_ref,
        &src_manifest,
        &plan,
        &received_chunks,
    )
    .with_context(|| format!("apply chunks to {}", dst_path.display()))?;

    let _ = fs::remove_file(&cache_path);

    let reused_total = (src_manifest.chunks.len() as u32).saturating_sub(wire_chunks_sent);
    let complete = FileSyncMessage::Complete(FileSyncComplete {
        total_hash: src_manifest.total_hash,
        total_bytes: stats.total_bytes,
        bytes_transferred: wire_bytes_transferred,
        chunks_reused: reused_total,
        chunks_sent: wire_chunks_sent,
    });
    transport
        .send_frame(Frame::FileSyncMsg {
            channel_id,
            payload: complete.encode(),
        })
        .await?;

    shared.record_audit(AuditEvent::FileTransfer {
        session_id: sid_hex.to_owned(),
        direction: "upload".into(),
        path: dst_path.to_string_lossy().into_owned(),
        bytes: stats.total_bytes,
        sha256_hex: hex::encode(src_manifest.total_hash),
    });

    Ok(())
}

async fn handle_file_download(
    channel_id: u64,
    src_path: &Path,
    rx: &mut mpsc::Receiver<Frame>,
    transport: &SessionTransport,
    shared: &SharedServerState,
    sid_hex: &str,
) -> Result<()> {
    let hello = match recv_filesync_msg(rx).await? {
        FileSyncMessage::Hello(h) => h,
        other => bail!("expected FileSync Hello, got {other:?}"),
    };
    let profile = hello.profile;
    profile.validate()?;

    let manifest = compute_manifest_with_profile(src_path, profile)
        .with_context(|| format!("compute manifest for {}", src_path.display()))?;

    transport
        .send_frame(Frame::FileSyncMsg {
            channel_id,
            payload: FileSyncMessage::Manifest(FileSyncManifest {
                manifest: manifest.clone(),
            })
            .encode(),
        })
        .await?;

    let need = match recv_filesync_msg(rx).await? {
        FileSyncMessage::NeedChunks(n) => n,
        other => bail!("expected FileSync NeedChunks, got {other:?}"),
    };

    let mut bytes_sent = 0u64;
    for idx in &need.missing_chunks {
        let meta = manifest
            .chunks
            .get(*idx as usize)
            .ok_or_else(|| anyhow!("invalid requested chunk index {idx}"))?;
        let data = read_chunk_from_file(src_path, meta)?;
        bytes_sent += data.len() as u64;
        let msg = FileSyncMessage::Chunk(FileSyncChunk {
            index: meta.index,
            offset: meta.offset,
            hash: meta.hash,
            data,
        });
        transport
            .send_frame(Frame::FileSyncMsg {
                channel_id,
                payload: msg.encode(),
            })
            .await?;
    }

    let complete = FileSyncMessage::Complete(FileSyncComplete {
        total_hash: manifest.total_hash,
        total_bytes: manifest.file_size,
        bytes_transferred: bytes_sent,
        chunks_reused: (manifest.chunks.len() as u32)
            .saturating_sub(need.missing_chunks.len() as u32),
        chunks_sent: need.missing_chunks.len() as u32,
    });
    transport
        .send_frame(Frame::FileSyncMsg {
            channel_id,
            payload: complete.encode(),
        })
        .await?;

    shared.record_audit(AuditEvent::FileTransfer {
        session_id: sid_hex.to_owned(),
        direction: "download".into(),
        path: src_path.to_string_lossy().into_owned(),
        bytes: manifest.file_size,
        sha256_hex: hex::encode(manifest.total_hash),
    });

    Ok(())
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

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
