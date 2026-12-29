//! Carrier-Agile L5.5 Session Transport:
//! - Happy Eyeballs v3 (races QUIC at t=0 vs H2/TCP at t=150ms)
//! - Live mid-session UDP blackhole & grayhole detection + zero-loss migration to H2/TCP
//! - Make-Before-Break background promotion back to QUIC when UDP recovers
//! - Dual-stack `AgileServer` with cryptographic `CarrierAttach` binding MAC verification,
//!   `ZeroRttStrikeRegister` anti-replay, strict monotonic `carrier_epoch`, and zero-mutation
//!   0-RTT frame enforcement.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use nsh_crypto::{
    HostIdentity, ZeroRttStrikeRegister, compute_carrier_binding_mac, generate_session_id,
    verify_carrier_binding_mac,
};
use nsh_proto::{ChannelKind, Frame, PROTOCOL_VERSION, QosTier, SessionState, validate_0rtt_frame};
use tokio::sync::{Mutex, Notify, RwLock, mpsc};

use crate::bulk::{BulkDataStream, BulkStreamHeader, BulkTransferHub, BulkTransportKind};
use crate::carrier::{CarrierConnection, CarrierKind, CarrierMetrics, SecretBytes32};
use crate::error::{Result, TransportError};
use crate::h2_capsule::{H2CapsuleClient, H2CapsuleServer, IncomingTcp};
use crate::quic::{IncomingQuic, QuicClient, QuicServer, QuicTransportOptions};

const CHANNEL_ACK_COALESCE_INTERVAL: Duration = Duration::from_millis(25);
const CHANNEL_ACK_COALESCE_BYTES: u64 = 256 * 1024;
const BULK_THROUGHPUT_GUARD_BPS: f64 = 128.0 * 1024.0;

/// Optional client authentication hook invoked on [`Frame::SessionInit`] before accepting
/// a new L5.5 session.
///
/// Receives `(session_id, term)`. Returning `Err(message)` rejects the session with
/// `Frame::ErrorFrame { code: 401, message }` and closes the carrier.
pub type SessionAuthHook =
    Arc<dyn Fn(&[u8; 16], &str) -> std::result::Result<(), String> + Send + Sync>;

/// Extended client authentication hook that also receives the authenticated transport peer
/// socket address (`Option<SocketAddr>`) for `from="cidr"` enforcement and per-IP rate limiting.
pub type PeerSessionAuthHook = Arc<
    dyn Fn(&[u8; 16], &str, Option<SocketAddr>) -> std::result::Result<(), String> + Send + Sync,
>;

/// Configuration for [`AgileSessionClient`] Happy Eyeballs v3, grayhole detection, and
/// make-before-break QUIC promotion.
#[derive(Debug, Clone)]
pub struct AgileConfig {
    pub quic_addr: SocketAddr,
    pub h2_addr: SocketAddr,
    pub server_name: String,
    pub pinned_fp: Option<String>,
    /// Happy Eyeballs v3 head-start delay for QUIC before starting H2/TCP (default 150 ms).
    pub hev3_delay_ms: u64,
    /// Overall per-attempt connection timeout (default 5000 ms).
    pub connect_timeout_ms: u64,
    /// Interval between active-carrier `DoctorPing` health probes (default 250 ms).
    pub grayhole_probe_interval_ms: u64,
    /// Time without a `DoctorPong` before declaring UDP blackhole (default 1000 ms).
    pub grayhole_timeout_ms: u64,
    /// Interval between background QUIC probes while running on H2/TCP (default 1500 ms).
    pub quic_upgrade_probe_interval_ms: u64,
    /// Requested L5.5 session idle TTL advertised in `SessionInit` (seconds).
    pub idle_ttl_sec: u32,
    /// Terminal type advertised in `SessionInit`.
    pub term: String,
}

impl AgileConfig {
    /// Creates an [`AgileConfig`] with production NSH defaults.
    pub fn new(
        quic_addr: SocketAddr,
        h2_addr: SocketAddr,
        server_name: impl Into<String>,
        pinned_fp: Option<String>,
    ) -> Self {
        Self {
            quic_addr,
            h2_addr,
            server_name: server_name.into(),
            pinned_fp,
            hev3_delay_ms: 150,
            connect_timeout_ms: 5_000,
            grayhole_probe_interval_ms: 250,
            grayhole_timeout_ms: 1_000,
            quic_upgrade_probe_interval_ms: 1_500,
            idle_ttl_sec: 3_600,
            term: "xterm-256color".to_owned(),
        }
    }
}

/// Snapshot of carrier migration statistics on [`AgileSessionClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgileStats {
    pub active_carrier: CarrierKind,
    pub carrier_epoch: u64,
    pub migrations_to_h2: u64,
    pub migrations_to_quic: u64,
}

struct ClientSessionData {
    session: SessionState,
    opened_channels: Vec<Frame>,
    active_carrier: CarrierConnection,
    active_epoch: u64,
    migrations_to_h2: u64,
    migrations_to_quic: u64,
    reader_abort: Option<tokio::task::AbortHandle>,
    ctrl_reader_abort: Option<tokio::task::AbortHandle>,
    dgram_abort: Option<tokio::task::AbortHandle>,
}

struct HealthTracker {
    pending_pings: HashMap<u64, Instant>,
    next_nonce: u64,
    baseline_rtt_ms: Option<f64>,
    latest_rtt_ms: f64,
    last_tcp_rtt_ms: f64,
    probe_outcomes: VecDeque<bool>,
    degraded_strikes: u32,
    prev_sent_packets: u64,
    prev_lost_packets: u64,
    prev_bytes_sent: u64,
    prev_bytes_recv: u64,
    prev_sample_time: Instant,
    last_delta_loss_rate: f64,
    last_throughput_bps: f64,
    last_delta_bytes_recv: u64,
}

impl HealthTracker {
    fn new() -> Self {
        Self {
            pending_pings: HashMap::new(),
            next_nonce: 1,
            baseline_rtt_ms: None,
            latest_rtt_ms: 0.0,
            last_tcp_rtt_ms: 20.0,
            probe_outcomes: VecDeque::with_capacity(8),
            degraded_strikes: 0,
            prev_sent_packets: 0,
            prev_lost_packets: 0,
            prev_bytes_sent: 0,
            prev_bytes_recv: 0,
            prev_sample_time: Instant::now(),
            last_delta_loss_rate: 0.0,
            last_throughput_bps: 0.0,
            last_delta_bytes_recv: 0,
        }
    }

    fn reset_after_migration(&mut self) {
        self.pending_pings.clear();
        self.baseline_rtt_ms = None;
        self.latest_rtt_ms = 0.0;
        self.probe_outcomes.clear();
        self.degraded_strikes = 0;
        self.prev_sent_packets = 0;
        self.prev_lost_packets = 0;
        self.prev_bytes_sent = 0;
        self.prev_bytes_recv = 0;
        self.prev_sample_time = Instant::now();
        self.last_delta_loss_rate = 0.0;
        self.last_throughput_bps = 0.0;
        self.last_delta_bytes_recv = 0;
    }

    fn record_outcome(&mut self, ok: bool) {
        if self.probe_outcomes.len() >= 8 {
            self.probe_outcomes.pop_front();
        }
        self.probe_outcomes.push_back(ok);
    }

    fn probe_loss_rate(&self) -> f64 {
        if self.probe_outcomes.is_empty() {
            return 0.0;
        }
        let lost = self.probe_outcomes.iter().filter(|&&ok| !ok).count();
        lost as f64 / self.probe_outcomes.len() as f64
    }
}

struct AgileClientInner {
    config: AgileConfig,
    session_id: [u8; 16],
    resume_secret: SecretBytes32,
    bulk_tcp_connector: Option<tokio_rustls::TlsConnector>,
    state: Mutex<ClientSessionData>,
    health: Mutex<HealthTracker>,
    migrate_lock: Mutex<()>,
    app_frame_tx: mpsc::Sender<Frame>,
    app_dgram_tx: mpsc::Sender<Bytes>,
    migrate_notify: Notify,
    is_quic_active: AtomicBool,
    closed: AtomicBool,
}

/// Carrier-agile NSH L5.5 client supporting Happy Eyeballs v3, live blackhole/grayhole
/// migration to H2/TCP, and Make-Before-Break QUIC promotion.
pub struct AgileSessionClient {
    inner: Arc<AgileClientInner>,
    app_frame_rx: Mutex<mpsc::Receiver<Frame>>,
    app_dgram_rx: Mutex<mpsc::Receiver<Bytes>>,
    monitor_abort: tokio::task::AbortHandle,
}

impl AgileSessionClient {
    /// Connects to an [`AgileServer`] via Happy Eyeballs v3 (QUIC at t=0, H2/TCP at
    /// `config.hev3_delay_ms`) and establishes a persistent L5.5 session.
    pub async fn connect(config: AgileConfig) -> Result<Self> {
        Self::connect_with_session_id(config, generate_session_id()).await
    }

    /// Connects to an [`AgileServer`] via Happy Eyeballs v3 using a caller-supplied
    /// 128-bit `session_id` (allowing per-session auth proofs to be embedded in `config.term`).
    pub async fn connect_with_session_id(
        config: AgileConfig,
        session_id: [u8; 16],
    ) -> Result<Self> {
        let carrier = happy_eyeballs_v3_connect(&config).await?;
        let resume_secret = carrier.export_session_resume_secret(&session_id)?;

        // Establish L5.5 session on initial carrier (epoch 0).
        carrier
            .send_frame(Frame::SessionInit {
                protocol_version: PROTOCOL_VERSION,
                session_id,
                capabilities: 0,
                idle_ttl_sec: config.idle_ttl_sec,
                term: config.term.clone(),
            })
            .await?;

        let timeout = Duration::from_millis(config.connect_timeout_ms);
        let init_reply = tokio::time::timeout(timeout, carrier.recv_frame())
            .await
            .map_err(|_| TransportError::Timeout("waiting for SessionInit ack".into()))??;

        match init_reply {
            Frame::CarrierAttachOk {
                carrier_epoch: 0, ..
            } => {}
            Frame::ErrorFrame { code, message } => {
                carrier.close();
                return Err(TransportError::CarrierAttachRejected { code, message });
            }
            other => {
                carrier.close();
                return Err(TransportError::HandshakeFailed(format!(
                    "expected CarrierAttachOk(0), got {}",
                    other.type_name()
                )));
            }
        }

        let (app_frame_tx, app_frame_rx) = mpsc::channel::<Frame>(2048);
        let (app_dgram_tx, app_dgram_rx) = mpsc::channel::<Bytes>(256);
        let is_quic = carrier.kind() == CarrierKind::Quic;
        let bulk_tcp_connector =
            H2CapsuleClient::build_bulk_tls_connector(config.pinned_fp.as_deref()).ok();

        let inner = Arc::new(AgileClientInner {
            config,
            session_id,
            resume_secret,
            bulk_tcp_connector,
            state: Mutex::new(ClientSessionData {
                session: SessionState::new(session_id),
                opened_channels: Vec::new(),
                active_carrier: carrier.clone(),
                active_epoch: 0,
                migrations_to_h2: 0,
                migrations_to_quic: 0,
                reader_abort: None,
                ctrl_reader_abort: None,
                dgram_abort: None,
            }),
            health: Mutex::new(HealthTracker::new()),
            migrate_lock: Mutex::new(()),
            app_frame_tx,
            app_dgram_tx,
            migrate_notify: Notify::new(),
            is_quic_active: AtomicBool::new(is_quic),
            closed: AtomicBool::new(false),
        });

        {
            let mut st = inner.state.lock().await;
            let (data_abort, ctrl_abort) =
                spawn_client_frame_readers(Arc::clone(&inner), carrier.clone(), 0);
            st.reader_abort = Some(data_abort);
            st.ctrl_reader_abort = ctrl_abort;
            st.dgram_abort = Some(spawn_client_dgram_reader(Arc::clone(&inner), carrier, 0));
        }

        let monitor_abort = tokio::spawn(client_health_and_migration_loop(Arc::clone(&inner)))
            .abort_handle();

        Ok(Self {
            inner,
            app_frame_rx: Mutex::new(app_frame_rx),
            app_dgram_rx: Mutex::new(app_dgram_rx),
            monitor_abort,
        })
    }

    /// Durable 128-bit L5.5 session ID.
    #[inline]
    pub fn session_id(&self) -> [u8; 16] {
        self.inner.session_id
    }

    /// Current active carrier kind (`Quic` or `H2Tcp`).
    pub async fn active_carrier_kind(&self) -> CarrierKind {
        self.inner.state.lock().await.active_carrier.kind()
    }

    /// Current active monotonic `carrier_epoch`.
    pub async fn carrier_epoch(&self) -> u64 {
        self.inner.state.lock().await.active_epoch
    }

    /// Live migration & carrier statistics snapshot.
    pub async fn stats(&self) -> AgileStats {
        let st = self.inner.state.lock().await;
        AgileStats {
            active_carrier: st.active_carrier.kind(),
            carrier_epoch: st.active_epoch,
            migrations_to_h2: st.migrations_to_h2,
            migrations_to_quic: st.migrations_to_quic,
        }
    }

    /// Live [`CarrierMetrics`] of the currently active carrier.
    pub async fn metrics(&self) -> CarrierMetrics {
        self.inner.state.lock().await.active_carrier.metrics()
    }

    /// Returns `true` if the active carrier is QUIC and supports dedicated raw bulk streams.
    #[inline]
    pub fn has_quic_bulk(&self) -> bool {
        self.inner.is_quic_active.load(Ordering::Acquire)
    }

    /// Returns `true` if this session is open and can dial dedicated PQ-TLS-1.3 TCP bulk streams
    /// (`ALPN = nsh-bulk/1`) on the server's TCP listener (`h2_addr`).
    #[inline]
    pub fn has_tcp_bulk(&self) -> bool {
        !self.inner.closed.load(Ordering::Relaxed)
    }

    /// Returns a live [`quinn::ConnectionStats`] snapshot when the active carrier is QUIC,
    /// or `None` when running over H2/TCP or Stdio.
    pub async fn active_quic_stats(&self) -> Option<quinn::ConnectionStats> {
        let carrier = self.inner.state.lock().await.active_carrier.clone();
        carrier
            .as_quic()
            .map(crate::quic::QuicCarrier::connection_stats)
    }

    /// Opens a dedicated raw PQ-TLS-1.3 (`X25519MLKEM768`) TCP bulk stream (`ALPN = nsh-bulk/1`)
    /// to the server's TCP listener (`config.h2_addr`) with a 5 s timeout.
    pub async fn open_tcp_bulk_stream(&self, header: &BulkStreamHeader) -> Result<BulkDataStream> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        let connector = match &self.inner.bulk_tcp_connector {
            Some(c) => c.clone(),
            None => H2CapsuleClient::build_bulk_tls_connector(
                self.inner.config.pinned_fp.as_deref(),
            )?,
        };
        H2CapsuleClient::connect_bulk_stream_with_connector(
            &connector,
            self.inner.config.h2_addr,
            &self.inner.config.server_name,
            header,
            Duration::from_secs(5),
        )
        .await
    }

    /// Opens a bulk stream using the explicitly requested [`BulkTransportKind`].
    pub async fn open_bulk_stream_with_transport(
        &self,
        header: &BulkStreamHeader,
        transport: BulkTransportKind,
    ) -> Result<BulkDataStream> {
        match transport {
            BulkTransportKind::PqTcp => self.open_tcp_bulk_stream(header).await,
            BulkTransportKind::Quic => self.open_parallel_bulk_stream(header).await,
            BulkTransportKind::L55Fallback => Err(TransportError::InvalidState(
                "L55Fallback does not use dedicated bulk streams".into(),
            )),
        }
    }

    /// Opens a dedicated raw bidirectional QUIC bulk stream (`STREAM_TAG_BULK = 0x02`) on the
    /// active QUIC carrier, or returns [`TransportError::InvalidState`] if not currently on QUIC.
    pub async fn open_bulk_stream(
        &self,
        header: &BulkStreamHeader,
    ) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        let carrier = self.inner.state.lock().await.active_carrier.clone();
        match carrier {
            CarrierConnection::Quic(q) => q.open_bulk_stream(header).await,
            _ => Err(TransportError::InvalidState(
                "bulk QUIC streams require an active QUIC carrier".into(),
            )),
        }
    }

    /// Opens a raw bidirectional QUIC bulk stream (`STREAM_TAG_BULK = 0x02`) using parallel
    /// multi-connection striping:
    /// - `header.stripe_idx == 0` uses the already-warm primary QUIC carrier (0 ms cold start).
    /// - `header.stripe_idx > 0` establishes a dedicated parallel QUIC connection (2 s timeout)
    ///   with its own independent CUBIC congestion window and UDP socket; on any error/timeout,
    ///   seamlessly falls back to the primary QUIC carrier.
    pub async fn open_parallel_bulk_stream(
        &self,
        header: &BulkStreamHeader,
    ) -> Result<BulkDataStream> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        if header.stripe_idx > 0 && self.has_quic_bulk() {
            let connect_res = tokio::time::timeout(
                Duration::from_secs(2),
                QuicClient::connect_bulk_stream(
                    self.inner.config.quic_addr,
                    &self.inner.config.server_name,
                    self.inner.config.pinned_fp.as_deref(),
                    header,
                    &QuicTransportOptions::default(),
                ),
            )
            .await;
            if let Ok(Ok(stream)) = connect_res {
                return Ok(stream);
            }
            tracing::debug!(
                stripe_idx = header.stripe_idx,
                "dedicated parallel QUIC bulk connection failed/timed out; falling back to primary carrier"
            );
        }
        let (send, recv) = self.open_bulk_stream(header).await?;
        Ok(BulkDataStream::from_streams(*header, send, recv))
    }

    /// Opens a logical L5.5 channel and registers it in [`SessionState`].
    pub async fn open_channel(
        &self,
        channel_id: u64,
        kind: ChannelKind,
        qos_tier: QosTier,
        target: impl Into<String>,
    ) -> Result<()> {
        let frame = Frame::ChannelOpen {
            channel_id,
            kind,
            qos_tier,
            target: target.into(),
            resume_offset: 0,
        };
        self.send_frame(frame).await
    }

    /// Sends reliable ordered channel bytes, automatically assigning the next monotonic
    /// L5.5 byte offset and recording them in the bounded replay buffer for zero-loss migration.
    pub async fn send_channel_data(&self, channel_id: u64, data: Bytes) -> Result<u64> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        let (offset, carrier) = {
            let mut st = self.inner.state.lock().await;
            ensure_channel_open(&mut st.session, channel_id);
            let (offset, _) = st.session.record_outbound(channel_id, &data)?;
            (offset, st.active_carrier.clone())
        };

        let frame = Frame::ChannelData {
            channel_id,
            offset,
            data,
        };
        if carrier.send_frame(frame).await.is_err() {
            // Bytes are safely buffered in `SessionState` replay ring; trigger immediate migration.
            self.inner.migrate_notify.notify_one();
        }
        Ok(offset)
    }

    /// Sends an L5.5 frame over the currently active carrier, recording `ChannelOpen` and
    /// `ChannelData` in [`SessionState`] so mid-session carrier swaps never drop bytes.
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }

        let (wire_frame, carrier) = {
            let mut st = self.inner.state.lock().await;
            let wire = match frame {
                Frame::ChannelOpen {
                    channel_id,
                    kind,
                    qos_tier,
                    target,
                    resume_offset,
                } => {
                    let _ = st
                        .session
                        .open_channel(channel_id, kind, qos_tier, target.clone());
                    let open_frame = Frame::ChannelOpen {
                        channel_id,
                        kind,
                        qos_tier,
                        target,
                        resume_offset,
                    };
                    if !st
                        .opened_channels
                        .iter()
                        .any(|f| f.channel_id() == Some(channel_id))
                    {
                        st.opened_channels.push(open_frame.clone());
                    }
                    open_frame
                }
                Frame::ChannelData {
                    channel_id,
                    offset: _,
                    data,
                } => {
                    ensure_channel_open(&mut st.session, channel_id);
                    let (assigned_offset, _) = st.session.record_outbound(channel_id, &data)?;
                    Frame::ChannelData {
                        channel_id,
                        offset: assigned_offset,
                        data,
                    }
                }
                other => other,
            };
            (wire, st.active_carrier.clone())
        };

        if carrier.send_frame(wire_frame).await.is_err() {
            self.inner.migrate_notify.notify_one();
        }
        Ok(())
    }

    /// Pipelined frame send: records `ChannelOpen`/`ChannelData` in [`SessionState`] and queues
    /// the frame into the active carrier without per-frame `oneshot` ack waits.
    pub async fn send_frame_pipelined(&self, frame: Frame, tier: QosTier) -> Result<()> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }

        let (wire_frame, carrier) = {
            let mut st = self.inner.state.lock().await;
            let wire = match frame {
                Frame::ChannelOpen {
                    channel_id,
                    kind,
                    qos_tier,
                    target,
                    resume_offset,
                } => {
                    let _ = st
                        .session
                        .open_channel(channel_id, kind, qos_tier, target.clone());
                    let open_frame = Frame::ChannelOpen {
                        channel_id,
                        kind,
                        qos_tier,
                        target,
                        resume_offset,
                    };
                    if !st
                        .opened_channels
                        .iter()
                        .any(|f| f.channel_id() == Some(channel_id))
                    {
                        st.opened_channels.push(open_frame.clone());
                    }
                    open_frame
                }
                Frame::ChannelData {
                    channel_id,
                    offset: _,
                    data,
                } => {
                    ensure_channel_open(&mut st.session, channel_id);
                    let (assigned_offset, _) = st.session.record_outbound(channel_id, &data)?;
                    Frame::ChannelData {
                        channel_id,
                        offset: assigned_offset,
                        data,
                    }
                }
                other => other,
            };
            (wire, st.active_carrier.clone())
        };

        if carrier.send_frame_pipelined(wire_frame, tier).await.is_err() {
            self.inner.migrate_notify.notify_one();
        }
        Ok(())
    }

    /// Receives the next deduplicated application L5.5 frame across seamless carrier swaps.
    pub async fn recv_frame(&self) -> Result<Frame> {
        let mut rx = self.app_frame_rx.lock().await;
        rx.recv().await.ok_or(TransportError::Closed)
    }

    /// Sends an unreliable datagram on the currently active carrier (RFC 9221 on QUIC,
    /// RFC 9297 `Capsule::datagram` on H2/TCP).
    pub async fn send_datagram(&self, payload: Bytes) -> Result<()> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        let carrier = self.inner.state.lock().await.active_carrier.clone();
        carrier.send_datagram(payload).await
    }

    /// Receives the next unreliable datagram from whichever carrier is active.
    pub async fn recv_datagram(&self) -> Result<Bytes> {
        let mut rx = self.app_dgram_rx.lock().await;
        rx.recv().await.ok_or(TransportError::Closed)
    }

    /// Explicitly requests a manual carrier migration (useful for diagnostics or tests).
    pub async fn trigger_migration(&self, target: CarrierKind) -> Result<()> {
        match target {
            CarrierKind::H2Tcp => migrate_client_to_h2(&self.inner, None).await,
            CarrierKind::Quic => {
                let timeout = Duration::from_millis(self.inner.config.connect_timeout_ms);
                let q = QuicClient::connect_with_timeout(
                    self.inner.config.quic_addr,
                    &self.inner.config.server_name,
                    self.inner.config.pinned_fp.as_deref(),
                    timeout,
                )
                .await?;
                migrate_client_to_quic(&self.inner, q).await
            }
            CarrierKind::Stdio => Err(TransportError::InvalidState(
                "cannot migrate AgileSessionClient to Stdio".into(),
            )),
        }
    }

    /// Gracefully closes the session and stops background monitor tasks.
    pub async fn close(&self) {
        self.inner.closed.store(true, Ordering::Relaxed);
        self.monitor_abort.abort();
        let active = {
            let mut st = self.inner.state.lock().await;
            if let Some(h) = st.reader_abort.take() {
                h.abort();
            }
            if let Some(h) = st.ctrl_reader_abort.take() {
                h.abort();
            }
            if let Some(h) = st.dgram_abort.take() {
                h.abort();
            }
            st.active_carrier.clone()
        };
        // Notify server of explicit graceful session termination (channel_id == 0).
        let _ = tokio::time::timeout(
            Duration::from_millis(50),
            active.send_frame(Frame::ChannelClose {
                channel_id: 0,
                exit_code: Some(0),
                reason: "session_close".into(),
            }),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(15)).await;
        active.close();
    }
}

impl Drop for AgileSessionClient {
    fn drop(&mut self) {
        self.inner.closed.store(true, Ordering::Relaxed);
        self.monitor_abort.abort();
    }
}

async fn happy_eyeballs_v3_connect(config: &AgileConfig) -> Result<CarrierConnection> {
    let timeout = Duration::from_millis(config.connect_timeout_ms);
    let delay = Duration::from_millis(config.hev3_delay_ms);
    let quic_failed = Arc::new(Notify::new());

    let quic_addr = config.quic_addr;
    let h2_addr = config.h2_addr;
    let server_name = config.server_name.clone();
    let pinned_fp = config.pinned_fp.clone();

    let q_notify = Arc::clone(&quic_failed);
    let sn_q = server_name.clone();
    let fp_q = pinned_fp.clone();
    let quic_fut = async move {
        let res = QuicClient::connect_with_timeout(quic_addr, &sn_q, fp_q.as_deref(), timeout)
            .await
            .map(CarrierConnection::Quic);
        if res.is_err() {
            q_notify.notify_one();
        }
        res
    };

    let h2_fut = async move {
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = quic_failed.notified() => {}
        }
        H2CapsuleClient::connect_with_timeout(h2_addr, &server_name, pinned_fp.as_deref(), timeout)
            .await
            .map(CarrierConnection::H2Tcp)
    };

    tokio::pin!(quic_fut);
    tokio::pin!(h2_fut);

    let mut quic_err: Option<TransportError> = None;
    let mut h2_err: Option<TransportError> = None;

    loop {
        tokio::select! {
            res = &mut quic_fut, if quic_err.is_none() => {
                match res {
                    Ok(conn) => return Ok(conn),
                    Err(e) => {
                        tracing::debug!("Happy Eyeballs v3 QUIC attempt failed: {e}");
                        quic_err = Some(e);
                        if h2_err.is_some() {
                            return Err(quic_err.unwrap());
                        }
                    }
                }
            }
            res = &mut h2_fut, if h2_err.is_none() => {
                match res {
                    Ok(conn) => return Ok(conn),
                    Err(e) => {
                        tracing::debug!("Happy Eyeballs v3 H2/TCP attempt failed: {e}");
                        if quic_err.is_some() {
                            return Err(e);
                        }
                        h2_err = Some(e);
                    }
                }
            }
        }
    }
}

fn ensure_channel_open(session: &mut SessionState, channel_id: u64) {
    if session.channel(channel_id).is_none() {
        let _ = session.open_channel(
            channel_id,
            ChannelKind::Pty,
            QosTier::Tier1InteractivePty,
            String::new(),
        );
    }
}

/// Coalesces per-channel `ChannelAck` transmissions so at most one ACK is emitted per
/// 25 ms or 256 KiB per channel (with a 25 ms flush timer for quiet bursts), eliminating
/// per-frame `tokio::spawn` churn and control-stream saturation.
struct AckCoalescer {
    last_sent: HashMap<u64, (Instant, u64)>,
    pending: HashMap<u64, u64>,
}

impl AckCoalescer {
    fn new() -> Self {
        Self {
            last_sent: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    async fn on_rx_offset(&mut self, carrier: &CarrierConnection, channel_id: u64, ack_offset: u64) {
        let should_send_now = match self.last_sent.get(&channel_id) {
            None => true,
            Some(&(t, prev_off)) => {
                ack_offset.saturating_sub(prev_off) >= CHANNEL_ACK_COALESCE_BYTES
                    || t.elapsed() >= CHANNEL_ACK_COALESCE_INTERVAL
            }
        };
        if should_send_now {
            let _ = carrier
                .send_frame_pipelined(
                    Frame::ChannelAck {
                        channel_id,
                        ack_offset,
                    },
                    QosTier::Tier1InteractivePty,
                )
                .await;
            self.last_sent.insert(channel_id, (Instant::now(), ack_offset));
            self.pending.remove(&channel_id);
        } else {
            self.pending.insert(channel_id, ack_offset);
        }
    }

    fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    async fn flush_pending(&mut self, carrier: &CarrierConnection) {
        if self.pending.is_empty() {
            return;
        }
        let now = Instant::now();
        let drained: Vec<(u64, u64)> = self.pending.drain().collect();
        for (channel_id, ack_offset) in drained {
            let _ = carrier
                .send_frame_pipelined(
                    Frame::ChannelAck {
                        channel_id,
                        ack_offset,
                    },
                    QosTier::Tier1InteractivePty,
                )
                .await;
            self.last_sent.insert(channel_id, (now, ack_offset));
        }
    }
}

async fn handle_client_ctrl_frame(
    inner: &Arc<AgileClientInner>,
    carrier: &CarrierConnection,
    frame: Frame,
) -> bool {
    match frame {
        Frame::DoctorPong { nonce, .. } => {
            let mut h = inner.health.lock().await;
            if let Some(sent_at) = h.pending_pings.remove(&nonce) {
                let rtt_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                h.latest_rtt_ms = rtt_ms;
                h.record_outcome(true);
                carrier.record_observed_rtt_ms(rtt_ms);
                if carrier.kind() == CarrierKind::H2Tcp {
                    h.last_tcp_rtt_ms = rtt_ms;
                }
                match h.baseline_rtt_ms {
                    None => h.baseline_rtt_ms = Some(rtt_ms.max(2.0)),
                    Some(base) => {
                        // Only update baseline when RTT is not spiking.
                        if rtt_ms <= base * 2.0 {
                            h.baseline_rtt_ms = Some(base * 0.85 + rtt_ms.max(2.0) * 0.15);
                        }
                    }
                }
            }
            true
        }
        Frame::DoctorPing {
            nonce,
            timestamp_us,
        } => {
            let _ = carrier
                .send_frame_pipelined(
                    Frame::DoctorPong {
                        nonce,
                        client_ts_us: timestamp_us,
                        server_info_json: r#"{"role":"client"}"#.to_owned(),
                    },
                    QosTier::Tier0Control,
                )
                .await;
            true
        }
        Frame::ChannelAck {
            channel_id,
            ack_offset,
        } => {
            let mut st = inner.state.lock().await;
            let _ = st.session.acknowledge_outbound(channel_id, ack_offset);
            true
        }
        Frame::CarrierDrain { .. } => false,
        other => {
            if let Err(tokio::sync::mpsc::error::TrySendError::Full(f)) =
                inner.app_frame_tx.try_send(other)
            {
                let tx = inner.app_frame_tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(f).await;
                });
            }
            true
        }
    }
}

async fn handle_client_data_frame(
    inner: &Arc<AgileClientInner>,
    carrier: &CarrierConnection,
    ack_coalescer: &mut AckCoalescer,
    frame: Frame,
) -> bool {
    match frame {
        Frame::DoctorPong { .. }
        | Frame::DoctorPing { .. }
        | Frame::ChannelAck { .. }
        | Frame::CarrierDrain { .. } => handle_client_ctrl_frame(inner, carrier, frame).await,
        Frame::ChannelOpen {
            channel_id,
            kind,
            qos_tier,
            target,
            resume_offset,
        } => {
            let is_new = {
                let mut st = inner.state.lock().await;
                st.session
                    .open_channel(channel_id, kind, qos_tier, target.clone())
                    .is_ok()
            };
            if is_new {
                let _ = inner
                    .app_frame_tx
                    .send(Frame::ChannelOpen {
                        channel_id,
                        kind,
                        qos_tier,
                        target,
                        resume_offset,
                    })
                    .await;
            }
            true
        }
        Frame::ChannelData {
            channel_id,
            offset,
            data,
        } => {
            let (deliver, ack_offset) = {
                let mut st = inner.state.lock().await;
                ensure_channel_open(&mut st.session, channel_id);
                let new_bytes = st
                    .session
                    .record_inbound(channel_id, offset, data.len())
                    .unwrap_or(0);
                let ack_off = st
                    .session
                    .channel(channel_id)
                    .map(|c| c.rx_offset)
                    .unwrap_or(0);
                if new_bytes == 0 {
                    (None, ack_off)
                } else {
                    let slice = if new_bytes == data.len() {
                        data
                    } else {
                        data.slice(data.len() - new_bytes..)
                    };
                    let deliver_offset = ack_off.saturating_sub(new_bytes as u64);
                    (
                        Some(Frame::ChannelData {
                            channel_id,
                            offset: deliver_offset,
                            data: slice,
                        }),
                        ack_off,
                    )
                }
            };

            if let Some(frame) = deliver {
                let _ = inner.app_frame_tx.send(frame).await;
            }
            ack_coalescer.on_rx_offset(carrier, channel_id, ack_offset).await;
            true
        }
        other => {
            let _ = inner.app_frame_tx.send(other).await;
            true
        }
    }
}

fn spawn_client_frame_readers(
    inner: Arc<AgileClientInner>,
    carrier: CarrierConnection,
    epoch: u64,
) -> (tokio::task::AbortHandle, Option<tokio::task::AbortHandle>) {
    if let CarrierConnection::Quic(quic) = carrier.clone() {
        // Dedicated control-stream reader task: services DoctorPing/DoctorPong/ChannelAck/CarrierDrain
        // without EVER stalling behind `app_frame_tx.send().await` bulk backpressure.
        let inner_ctrl = Arc::clone(&inner);
        let carrier_ctrl = carrier.clone();
        let quic_ctrl = quic.clone();
        let ctrl_abort = tokio::spawn(async move {
            loop {
                match quic_ctrl.recv_ctrl_frame().await {
                    Ok(frame) => {
                        if !handle_client_ctrl_frame(&inner_ctrl, &carrier_ctrl, frame).await {
                            break;
                        }
                    }
                    Err(_) => {
                        let is_active = {
                            let st = inner_ctrl.state.lock().await;
                            st.active_epoch == epoch
                        };
                        if is_active && !inner_ctrl.closed.load(Ordering::Relaxed) {
                            inner_ctrl.migrate_notify.notify_one();
                        }
                        break;
                    }
                }
            }
        })
        .abort_handle();

        // Dedicated data-stream reader task with coalesced ChannelAck flushing.
        let data_abort = tokio::spawn(async move {
            let mut ack_coalescer = AckCoalescer::new();
            loop {
                let res = if ack_coalescer.has_pending() {
                    tokio::select! {
                        biased;
                        r = quic.recv_data_frame() => r,
                        _ = tokio::time::sleep(CHANNEL_ACK_COALESCE_INTERVAL) => {
                            ack_coalescer.flush_pending(&carrier).await;
                            continue;
                        }
                    }
                } else {
                    quic.recv_data_frame().await
                };

                match res {
                    Ok(frame) => {
                        if !handle_client_data_frame(&inner, &carrier, &mut ack_coalescer, frame)
                            .await
                        {
                            break;
                        }
                    }
                    Err(_) => {
                        let is_active = {
                            let st = inner.state.lock().await;
                            st.active_epoch == epoch
                        };
                        if is_active && !inner.closed.load(Ordering::Relaxed) {
                            inner.migrate_notify.notify_one();
                        }
                        break;
                    }
                }
            }
        })
        .abort_handle();

        (data_abort, Some(ctrl_abort))
    } else {
        let data_abort = tokio::spawn(async move {
            let mut ack_coalescer = AckCoalescer::new();
            loop {
                let res = if ack_coalescer.has_pending() {
                    tokio::select! {
                        biased;
                        r = carrier.recv_frame() => r,
                        _ = tokio::time::sleep(CHANNEL_ACK_COALESCE_INTERVAL) => {
                            ack_coalescer.flush_pending(&carrier).await;
                            continue;
                        }
                    }
                } else {
                    carrier.recv_frame().await
                };

                match res {
                    Ok(frame) => {
                        if !handle_client_data_frame(&inner, &carrier, &mut ack_coalescer, frame)
                            .await
                        {
                            break;
                        }
                    }
                    Err(_) => {
                        let is_active = {
                            let st = inner.state.lock().await;
                            st.active_epoch == epoch
                        };
                        if is_active && !inner.closed.load(Ordering::Relaxed) {
                            inner.migrate_notify.notify_one();
                        }
                        break;
                    }
                }
            }
        })
        .abort_handle();

        (data_abort, None)
    }
}

fn spawn_client_dgram_reader(
    inner: Arc<AgileClientInner>,
    carrier: CarrierConnection,
    _epoch: u64,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        while let Ok(payload) = carrier.recv_datagram().await {
            if inner.app_dgram_tx.send(payload).await.is_err() {
                break;
            }
        }
    })
    .abort_handle()
}

async fn client_health_and_migration_loop(inner: Arc<AgileClientInner>) {
    let probe_interval = Duration::from_millis(inner.config.grayhole_probe_interval_ms.max(50));
    let grayhole_timeout = Duration::from_millis(inner.config.grayhole_timeout_ms.max(150));
    let upgrade_interval =
        Duration::from_millis(inner.config.quic_upgrade_probe_interval_ms.max(200));

    let mut last_upgrade_probe = Instant::now();

    while !inner.closed.load(Ordering::Relaxed) {
        tokio::select! {
            _ = tokio::time::sleep(probe_interval) => {}
            _ = inner.migrate_notify.notified() => {}
        }

        if inner.closed.load(Ordering::Relaxed) {
            break;
        }

        let (active_carrier, active_kind) = {
            let st = inner.state.lock().await;
            (st.active_carrier.clone(), st.active_carrier.kind())
        };

        // 1. Send periodic DoctorPing on active carrier.
        let nonce = {
            let mut h = inner.health.lock().await;
            let n = h.next_nonce;
            h.next_nonce = h.next_nonce.wrapping_add(1);
            h.pending_pings.insert(n, Instant::now());
            n
        };

        let ping_send_err = active_carrier
            .send_frame(Frame::DoctorPing {
                nonce,
                timestamp_us: now_micros(),
            })
            .await
            .is_err();

        match active_kind {
            CarrierKind::Quic => {
                // Evaluate blackhole & grayhole conditions on QUIC using delta packet loss,
                // baseline-scaled timeouts, and a bulk-throughput guard to prevent false migrations.
                let metrics = active_carrier.metrics();
                let (sent_pkts, lost_pkts) = active_carrier.path_packet_counts();
                let (blackholed, grayholed, degraded_rtt_ms, effective_delta_loss) = {
                    let mut h = inner.health.lock().await;
                    let now = Instant::now();

                    // Compute delta packet loss & active throughput over >= 50 ms sampling windows.
                    let elapsed_secs = now.saturating_duration_since(h.prev_sample_time).as_secs_f64();
                    if elapsed_secs >= 0.05 {
                        let delta_sent = sent_pkts.saturating_sub(h.prev_sent_packets);
                        let delta_lost = lost_pkts.saturating_sub(h.prev_lost_packets);
                        h.last_delta_loss_rate = if delta_sent >= 20 {
                            (delta_lost as f64 / delta_sent as f64).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };

                        let delta_bytes_sent = metrics.bytes_sent.saturating_sub(h.prev_bytes_sent);
                        let delta_bytes_recv = metrics.bytes_recv.saturating_sub(h.prev_bytes_recv);
                        let delta_bytes = delta_bytes_sent.saturating_add(delta_bytes_recv);
                        h.last_throughput_bps = delta_bytes as f64 / elapsed_secs;
                        h.last_delta_bytes_recv = delta_bytes_recv;

                        h.prev_sent_packets = sent_pkts;
                        h.prev_lost_packets = lost_pkts;
                        h.prev_bytes_sent = metrics.bytes_sent;
                        h.prev_bytes_recv = metrics.bytes_recv;
                        h.prev_sample_time = now;
                    }

                    let delta_loss_rate = h.last_delta_loss_rate;
                    let bulk_active = h.last_throughput_bps >= BULK_THROUGHPUT_GUARD_BPS
                        && h.last_delta_bytes_recv > 0;

                    let effective_blackhole_timeout = match h.baseline_rtt_ms {
                        Some(base_ms) => {
                            grayhole_timeout.max(Duration::from_secs_f64((base_ms / 1000.0) * 6.0))
                        }
                        None => grayhole_timeout,
                    };

                    // Expire timed-out pings and check blackhole condition.
                    let mut expired_nonces = Vec::new();
                    let mut max_pending_age = Duration::ZERO;
                    for (&n, &ts) in &h.pending_pings {
                        let age = now.saturating_duration_since(ts);
                        if age > max_pending_age {
                            max_pending_age = age;
                        }
                        if age >= effective_blackhole_timeout {
                            expired_nonces.push(n);
                        }
                    }
                    let has_timeout = !expired_nonces.is_empty();
                    for n in expired_nonces {
                        h.pending_pings.remove(&n);
                        h.record_outcome(false);
                    }

                    let is_blackhole = ping_send_err
                        || active_carrier.is_closed()
                        || ((has_timeout || max_pending_age >= effective_blackhole_timeout)
                            && !bulk_active);

                    let observed_rtt = h.latest_rtt_ms.max(metrics.rtt_ms);
                    // Never evaluate rtt_spike until baseline_rtt_ms has been measured.
                    let rtt_spike = match h.baseline_rtt_ms {
                        Some(base_ms) => observed_rtt > (base_ms.max(5.0) * 3.0).max(60.0),
                        None => false,
                    };
                    let high_loss = delta_loss_rate > 0.15 || h.probe_loss_rate() > 0.15;

                    if bulk_active {
                        // Active bulk throughput (>= 128 KiB/s with peer traffic/ACKs) proves
                        // UDP is healthy and NOT a 10 kbps grayhole: suppress rtt_spike strikes.
                        h.degraded_strikes = 0;
                    } else if rtt_spike || high_loss {
                        h.degraded_strikes = h.degraded_strikes.saturating_add(1);
                    } else {
                        h.degraded_strikes = 0;
                    }

                    let is_grayhole = !is_blackhole
                        && !bulk_active
                        && (high_loss || h.degraded_strikes >= 2);
                    let eff_loss = delta_loss_rate.max(h.probe_loss_rate());
                    (is_blackhole, is_grayhole, observed_rtt, eff_loss)
                };

                if blackholed {
                    tracing::warn!(
                        "UDP blackhole detected on QUIC; migrating session to Carrier P1 (H2/TCP)"
                    );
                    if let Err(err) = migrate_client_to_h2(&inner, None).await {
                        tracing::debug!("QUIC -> H2 blackhole migration attempt failed: {err}");
                    } else {
                        last_upgrade_probe = Instant::now();
                    }
                } else if grayholed {
                    // Probe H2/TCP to verify it is healthier before migrating away from grayholed QUIC.
                    if let Ok((h2_carrier, tcp_rtt_ms)) =
                        probe_h2_carrier(&inner.config, grayhole_timeout).await
                    {
                        if effective_delta_loss > 0.15 || tcp_rtt_ms < degraded_rtt_ms * 0.7 {
                            tracing::warn!(
                                quic_rtt_ms = degraded_rtt_ms,
                                tcp_rtt_ms,
                                loss = effective_delta_loss,
                                "UDP grayhole detected; migrating session to faster H2/TCP carrier"
                            );
                            if let Err(err) = migrate_client_to_h2(&inner, Some(h2_carrier)).await {
                                tracing::debug!("QUIC -> H2 grayhole migration failed: {err}");
                            } else {
                                last_upgrade_probe = Instant::now();
                            }
                        } else {
                            h2_carrier.close();
                        }
                    }
                }
            }
            CarrierKind::H2Tcp => {
                // While on H2/TCP, periodically probe QUIC for Make-Before-Break promotion!
                if last_upgrade_probe.elapsed() >= upgrade_interval {
                    last_upgrade_probe = Instant::now();
                    let tcp_rtt_ms = {
                        let h = inner.health.lock().await;
                        if h.latest_rtt_ms > 0.0 {
                            h.latest_rtt_ms
                        } else {
                            h.last_tcp_rtt_ms.max(10.0)
                        }
                    };
                    if let Ok((quic_carrier, quic_rtt_ms)) =
                        probe_quic_carrier(&inner.config, grayhole_timeout).await
                    {
                        let q_metrics = quic_carrier.metrics();
                        let healthy_rtt = quic_rtt_ms <= (tcp_rtt_ms * 1.5).max(80.0);
                        let healthy_loss = q_metrics.loss_rate <= 0.05;
                        if healthy_rtt && healthy_loss {
                            tracing::info!(
                                quic_rtt_ms,
                                tcp_rtt_ms,
                                "UDP/QUIC path recovered; performing Make-Before-Break promotion to QUIC"
                            );
                            if let Err(err) = migrate_client_to_quic(&inner, quic_carrier).await {
                                tracing::debug!("H2 -> QUIC Make-Before-Break upgrade failed: {err}");
                            }
                        } else {
                            quic_carrier.close();
                        }
                    }
                }
            }
            CarrierKind::Stdio => {}
        }
    }
}

async fn probe_quic_carrier(
    config: &AgileConfig,
    timeout: Duration,
) -> Result<(crate::quic::QuicCarrier, f64)> {
    let quic = QuicClient::connect_with_timeout(
        config.quic_addr,
        &config.server_name,
        config.pinned_fp.as_deref(),
        timeout,
    )
    .await?;

    let nonce = rand::random::<u64>();
    let start = Instant::now();
    quic.send_frame(Frame::DoctorPing {
        nonce,
        timestamp_us: now_micros(),
    })
    .await?;

    let reply = tokio::time::timeout(timeout, quic.recv_frame())
        .await
        .map_err(|_| TransportError::Timeout("QUIC upgrade probe ping timed out".into()))??;

    match reply {
        Frame::DoctorPong {
            nonce: rx_nonce, ..
        } if rx_nonce == nonce => {
            let rtt_ms = start.elapsed().as_secs_f64() * 1000.0;
            Ok((quic, rtt_ms))
        }
        other => {
            quic.close();
            Err(TransportError::HandshakeFailed(format!(
                "unexpected QUIC probe response: {}",
                other.type_name()
            )))
        }
    }
}

async fn probe_h2_carrier(
    config: &AgileConfig,
    timeout: Duration,
) -> Result<(crate::h2_capsule::H2CapsuleCarrier, f64)> {
    let h2 = H2CapsuleClient::connect_with_timeout(
        config.h2_addr,
        &config.server_name,
        config.pinned_fp.as_deref(),
        timeout,
    )
    .await?;

    let nonce = rand::random::<u64>();
    let start = Instant::now();
    h2.send_frame(Frame::DoctorPing {
        nonce,
        timestamp_us: now_micros(),
    })
    .await?;

    let reply = tokio::time::timeout(timeout, h2.recv_frame())
        .await
        .map_err(|_| TransportError::Timeout("H2 probe ping timed out".into()))??;

    match reply {
        Frame::DoctorPong {
            nonce: rx_nonce, ..
        } if rx_nonce == nonce => {
            let rtt_ms = start.elapsed().as_secs_f64() * 1000.0;
            h2.record_observed_rtt_ms(rtt_ms);
            Ok((h2, rtt_ms))
        }
        other => {
            h2.close();
            Err(TransportError::HandshakeFailed(format!(
                "unexpected H2 probe response: {}",
                other.type_name()
            )))
        }
    }
}

async fn migrate_client_to_h2(
    inner: &Arc<AgileClientInner>,
    preconnected: Option<crate::h2_capsule::H2CapsuleCarrier>,
) -> Result<()> {
    let _guard = inner.migrate_lock.lock().await;
    if inner.closed.load(Ordering::Relaxed) {
        return Err(TransportError::Closed);
    }
    if inner.state.lock().await.active_carrier.kind() == CarrierKind::H2Tcp {
        if let Some(c) = preconnected {
            c.close();
        }
        return Ok(());
    }

    let timeout = Duration::from_millis(inner.config.connect_timeout_ms);
    let h2 = match preconnected {
        Some(c) => c,
        None => {
            H2CapsuleClient::connect_with_timeout(
                inner.config.h2_addr,
                &inner.config.server_name,
                inner.config.pinned_fp.as_deref(),
                timeout,
            )
            .await?
        }
    };

    perform_client_carrier_swap(inner, CarrierConnection::H2Tcp(h2), false).await
}

async fn migrate_client_to_quic(
    inner: &Arc<AgileClientInner>,
    preconnected: crate::quic::QuicCarrier,
) -> Result<()> {
    let _guard = inner.migrate_lock.lock().await;
    if inner.closed.load(Ordering::Relaxed) {
        preconnected.close();
        return Err(TransportError::Closed);
    }
    if inner.state.lock().await.active_carrier.kind() == CarrierKind::Quic {
        preconnected.close();
        return Ok(());
    }

    perform_client_carrier_swap(inner, CarrierConnection::Quic(preconnected), true).await
}

async fn perform_client_carrier_swap(
    inner: &Arc<AgileClientInner>,
    new_carrier: CarrierConnection,
    graceful_drain_old: bool,
) -> Result<()> {
    let (next_epoch, ack_watermarks) = {
        let st = inner.state.lock().await;
        (st.active_epoch + 1, st.session.rx_ack_watermarks())
    };

    let new_carrier_secret = new_carrier.export_carrier_secret(&inner.session_id)?;
    let binding_mac = compute_carrier_binding_mac(
        &inner.resume_secret,
        &inner.session_id,
        next_epoch,
        &new_carrier_secret,
    );

    new_carrier
        .send_frame(Frame::CarrierAttach {
            session_id: inner.session_id,
            carrier_epoch: next_epoch,
            binding_mac,
            ack_watermarks,
        })
        .await?;

    let attach_timeout = Duration::from_millis(inner.config.connect_timeout_ms);
    let reply = tokio::time::timeout(attach_timeout, new_carrier.recv_frame())
        .await
        .map_err(|_| TransportError::Timeout("waiting for CarrierAttachOk".into()))??;

    let server_ack_watermarks = match reply {
        Frame::CarrierAttachOk {
            carrier_epoch,
            server_ack_watermarks,
            ..
        } if carrier_epoch == next_epoch => server_ack_watermarks,
        Frame::ErrorFrame { code, message } => {
            new_carrier.close();
            return Err(TransportError::CarrierAttachRejected { code, message });
        }
        other => {
            new_carrier.close();
            return Err(TransportError::HandshakeFailed(format!(
                "expected CarrierAttachOk({next_epoch}), got {}",
                other.type_name()
            )));
        }
    };

    // Atomically swap active carrier & prepare exact unacked outbound replay frames.
    let (old_carrier, old_epoch, replay_frames) = {
        let mut st = inner.state.lock().await;
        let server_acks: BTreeMap<u64, u64> = server_ack_watermarks.iter().copied().collect();

        for (&ch_id, &ack_off) in &server_acks {
            let _ = st.session.acknowledge_outbound(ch_id, ack_off);
        }

        let mut replay = Vec::new();
        // Replay any ChannelOpen not yet reflected in server_ack_watermarks.
        for open_frame in &st.opened_channels {
            if let Some(ch_id) = open_frame.channel_id()
                && !server_acks.contains_key(&ch_id)
            {
                replay.push(open_frame.clone());
            }
        }

        // Collect unacked bytes from every channel's replay buffer.
        let ch_ids: Vec<u64> = st
            .opened_channels
            .iter()
            .filter_map(Frame::channel_id)
            .chain(server_acks.keys().copied())
            .collect();
        let mut seen = std::collections::HashSet::new();
        for ch_id in ch_ids {
            if !seen.insert(ch_id) {
                continue;
            }
            if let Some(ch) = st.session.channel(ch_id) {
                let from_off = server_acks
                    .get(&ch_id)
                    .copied()
                    .unwrap_or_else(|| ch.tx_replay.ack_offset());
                let slice = ch.tx_replay.unacked_slice(from_off);
                if !slice.data.is_empty() {
                    replay.push(Frame::ChannelData {
                        channel_id: ch_id,
                        offset: slice.start_offset,
                        data: slice.data,
                    });
                }
            }
        }

        if let Some(old_r) = st.reader_abort.take() {
            old_r.abort();
        }
        if let Some(old_c) = st.ctrl_reader_abort.take() {
            old_c.abort();
        }
        if let Some(old_d) = st.dgram_abort.take() {
            old_d.abort();
        }

        let old_epoch = st.active_epoch;
        let old_carrier = std::mem::replace(&mut st.active_carrier, new_carrier.clone());
        st.active_epoch = next_epoch;
        inner
            .is_quic_active
            .store(new_carrier.kind() == CarrierKind::Quic, Ordering::Release);

        match new_carrier.kind() {
            CarrierKind::H2Tcp => st.migrations_to_h2 += 1,
            CarrierKind::Quic => st.migrations_to_quic += 1,
            CarrierKind::Stdio => {}
        }

        let (data_abort, ctrl_abort) =
            spawn_client_frame_readers(Arc::clone(inner), new_carrier.clone(), next_epoch);
        st.reader_abort = Some(data_abort);
        st.ctrl_reader_abort = ctrl_abort;
        st.dgram_abort = Some(spawn_client_dgram_reader(
            Arc::clone(inner),
            new_carrier.clone(),
            next_epoch,
        ));

        (old_carrier, old_epoch, replay)
    };

    // Reset health monitor state for the newly attached carrier.
    inner.health.lock().await.reset_after_migration();

    // Immediately replay all unacknowledged outbound frames on the new carrier!
    for frame in replay_frames {
        new_carrier.send_frame(frame).await?;
    }

    // Make-Before-Break graceful drain of the old carrier.
    if graceful_drain_old {
        let _ = tokio::time::timeout(
            Duration::from_millis(150),
            old_carrier.send_frame(Frame::CarrierDrain {
                carrier_epoch: old_epoch,
            }),
        )
        .await;
    }
    old_carrier.close();

    Ok(())
}

// ============================================================================
// Dual-Stack AgileServer (QUIC + H2/TCP + Shared Session Table + Anti-Replay)
// ============================================================================

struct ServerSessionData {
    session: SessionState,
    active_carrier: CarrierConnection,
    active_epoch: u64,
    reader_abort: Option<tokio::task::AbortHandle>,
    ctrl_reader_abort: Option<tokio::task::AbortHandle>,
    dgram_abort: Option<tokio::task::AbortHandle>,
}

struct LiveServerSession {
    session_id: [u8; 16],
    resume_secret: SecretBytes32,
    state: Mutex<ServerSessionData>,
    bulk_hub: BulkTransferHub,
    app_frame_tx: mpsc::Sender<Frame>,
    app_dgram_tx: mpsc::Sender<Bytes>,
    is_quic_active: AtomicBool,
    closed: AtomicBool,
    closed_notify: Arc<Notify>,
}

/// Server-side handle to a persistent L5.5 session that seamlessly survives mid-session
/// carrier swaps (`QUIC <-> H2Tcp`) with zero dropped channels or bytes.
pub struct AgileServerSession {
    live: Arc<LiveServerSession>,
    app_frame_rx: Mutex<mpsc::Receiver<Frame>>,
    app_dgram_rx: Mutex<mpsc::Receiver<Bytes>>,
}

impl AgileServerSession {
    /// Durable 128-bit L5.5 session ID.
    #[inline]
    pub fn session_id(&self) -> [u8; 16] {
        self.live.session_id
    }

    /// Current active carrier kind serving this session.
    pub async fn active_carrier_kind(&self) -> CarrierKind {
        self.live.state.lock().await.active_carrier.kind()
    }

    /// Current active monotonic `carrier_epoch`.
    pub async fn carrier_epoch(&self) -> u64 {
        self.live.state.lock().await.active_epoch
    }

    /// Live [`CarrierMetrics`] of the active carrier.
    pub async fn metrics(&self) -> CarrierMetrics {
        self.live.state.lock().await.active_carrier.metrics()
    }

    /// Returns `true` if this server session's active carrier is QUIC and supports raw bulk streams.
    #[inline]
    pub fn has_quic_bulk(&self) -> bool {
        self.live.is_quic_active.load(Ordering::Acquire)
    }

    /// Returns `true` if this server session is open and can accept dedicated PQ-TLS-1.3 TCP bulk
    /// streams (`ALPN = nsh-bulk/1`) on the server's TCP listener.
    #[inline]
    pub fn has_tcp_bulk(&self) -> bool {
        !self.live.closed.load(Ordering::Relaxed)
    }

    /// Registers a `transfer_id` and 128-bit `stream_token` in the server-wide [`BulkTransferHub`]
    /// to receive authenticated incoming raw bulk streams arriving on QUIC (primary or dedicated
    /// parallel connections) or PQ-TLS-1.3 TCP (`ALPN = nsh-bulk/1`).
    pub async fn register_bulk_transfer(
        &self,
        transfer_id: u64,
        stream_token: [u8; 16],
    ) -> Result<mpsc::Receiver<BulkDataStream>> {
        if self.live.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        Ok(self.live.bulk_hub.register(transfer_id, stream_token).await)
    }

    /// Unregisters a previously registered `transfer_id` from the server-wide [`BulkTransferHub`].
    pub async fn unregister_bulk_transfer(&self, transfer_id: u64) {
        self.live.bulk_hub.unregister(transfer_id).await;
    }

    /// Sends reliable ordered channel data from server to client, buffering unacknowledged
    /// bytes in [`SessionState`] for automatic zero-loss replay across carrier swaps.
    pub async fn send_channel_data(&self, channel_id: u64, data: Bytes) -> Result<u64> {
        if self.live.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        let (offset, carrier) = {
            let mut st = self.live.state.lock().await;
            ensure_channel_open(&mut st.session, channel_id);
            let (offset, _) = st.session.record_outbound(channel_id, &data)?;
            (offset, st.active_carrier.clone())
        };
        let _ = carrier
            .send_frame(Frame::ChannelData {
                channel_id,
                offset,
                data,
            })
            .await;
        Ok(offset)
    }

    /// Sends an L5.5 frame from server to client over the currently active carrier.
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        if self.live.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        let (wire_frame, carrier) = {
            let mut st = self.live.state.lock().await;
            let wire = match frame {
                Frame::ChannelOpen {
                    channel_id,
                    kind,
                    qos_tier,
                    target,
                    resume_offset,
                } => {
                    let _ = st
                        .session
                        .open_channel(channel_id, kind, qos_tier, target.clone());
                    Frame::ChannelOpen {
                        channel_id,
                        kind,
                        qos_tier,
                        target,
                        resume_offset,
                    }
                }
                Frame::ChannelData {
                    channel_id,
                    offset: _,
                    data,
                } => {
                    ensure_channel_open(&mut st.session, channel_id);
                    let (offset, _) = st.session.record_outbound(channel_id, &data)?;
                    Frame::ChannelData {
                        channel_id,
                        offset,
                        data,
                    }
                }
                other => other,
            };
            (wire, st.active_carrier.clone())
        };

        // Best-effort send; if carrier just blackholed, unacked data lives in `tx_replay`
        // and will be replayed atomically on the client's next `CarrierAttach`.
        let _ = carrier.send_frame(wire_frame).await;
        Ok(())
    }

    /// Pipelined send from server to client without per-frame `oneshot` ack waits.
    pub async fn send_frame_pipelined(&self, frame: Frame, tier: QosTier) -> Result<()> {
        if self.live.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        let (wire_frame, carrier) = {
            let mut st = self.live.state.lock().await;
            let wire = match frame {
                Frame::ChannelOpen {
                    channel_id,
                    kind,
                    qos_tier,
                    target,
                    resume_offset,
                } => {
                    let _ = st
                        .session
                        .open_channel(channel_id, kind, qos_tier, target.clone());
                    Frame::ChannelOpen {
                        channel_id,
                        kind,
                        qos_tier,
                        target,
                        resume_offset,
                    }
                }
                Frame::ChannelData {
                    channel_id,
                    offset: _,
                    data,
                } => {
                    ensure_channel_open(&mut st.session, channel_id);
                    let (offset, _) = st.session.record_outbound(channel_id, &data)?;
                    Frame::ChannelData {
                        channel_id,
                        offset,
                        data,
                    }
                }
                other => other,
            };
            (wire, st.active_carrier.clone())
        };

        let _ = carrier.send_frame_pipelined(wire_frame, tier).await;
        Ok(())
    }

    /// Receives the next deduplicated L5.5 frame from the client across carrier swaps.
    pub async fn recv_frame(&self) -> Result<Frame> {
        if self.live.closed.load(Ordering::Relaxed) {
            return Err(TransportError::Closed);
        }
        let mut rx = self.app_frame_rx.lock().await;
        tokio::select! {
            biased;
            maybe = rx.recv() => maybe.ok_or(TransportError::Closed),
            _ = self.live.closed_notify.notified() => Err(TransportError::Closed),
        }
    }

    /// Sends an unreliable datagram to the client on the currently active carrier.
    pub async fn send_datagram(&self, payload: Bytes) -> Result<()> {
        let carrier = self.live.state.lock().await.active_carrier.clone();
        carrier.send_datagram(payload).await
    }

    /// Receives the next unreliable datagram from the client.
    pub async fn recv_datagram(&self) -> Result<Bytes> {
        let mut rx = self.app_dgram_rx.lock().await;
        rx.recv().await.ok_or(TransportError::Closed)
    }

    /// Closes this server session and its active carrier.
    pub async fn close(&self) {
        self.live.closed.store(true, Ordering::Relaxed);
        self.live.closed_notify.notify_waiters();
        let mut st = self.live.state.lock().await;
        if let Some(h) = st.reader_abort.take() {
            h.abort();
        }
        if let Some(h) = st.ctrl_reader_abort.take() {
            h.abort();
        }
        if let Some(h) = st.dgram_abort.take() {
            h.abort();
        }
        st.active_carrier.close();
    }
}

struct AgileServerShared {
    sessions: RwLock<HashMap<[u8; 16], Arc<LiveServerSession>>>,
    strike_register: Mutex<ZeroRttStrikeRegister>,
    bulk_hub: BulkTransferHub,
    new_session_tx: mpsc::Sender<AgileServerSession>,
    auth_hook: Option<PeerSessionAuthHook>,
    total_accepted_sessions: AtomicU64,
    shutdown: AtomicBool,
}

/// Dual-stack NSH server listening simultaneously on Carrier P0 (QUIC/UDP) and
/// Carrier P1 (H2/TCP), sharing one persistent L5.5 session table and 0-RTT strike register.
pub struct AgileServer {
    quic_addr: SocketAddr,
    h2_addr: SocketAddr,
    shared: Arc<AgileServerShared>,
    new_session_rx: Mutex<mpsc::Receiver<AgileServerSession>>,
    quic_server: Arc<QuicServer>,
    quic_task: tokio::task::AbortHandle,
    h2_task: tokio::task::AbortHandle,
}

impl AgileServer {
    /// Binds both QUIC (UDP) and HTTP/2 Extended CONNECT (TCP) listeners using `identity`.
    pub async fn bind(
        quic_addr: SocketAddr,
        h2_addr: SocketAddr,
        identity: &HostIdentity,
    ) -> Result<Self> {
        Self::bind_with_auth(
            quic_addr,
            h2_addr,
            identity,
            &QuicTransportOptions::default(),
            None,
        )
        .await
    }

    /// Binds both listeners with explicit [`QuicTransportOptions`].
    pub async fn bind_with_quic_options(
        quic_addr: SocketAddr,
        h2_addr: SocketAddr,
        identity: &HostIdentity,
        quic_opts: &QuicTransportOptions,
    ) -> Result<Self> {
        Self::bind_with_auth(quic_addr, h2_addr, identity, quic_opts, None).await
    }

    /// Binds both listeners with explicit [`QuicTransportOptions`] and an optional
    /// [`SessionAuthHook`] evaluated on every incoming [`Frame::SessionInit`].
    pub async fn bind_with_auth(
        quic_addr: SocketAddr,
        h2_addr: SocketAddr,
        identity: &HostIdentity,
        quic_opts: &QuicTransportOptions,
        auth_hook: Option<SessionAuthHook>,
    ) -> Result<Self> {
        let peer_hook: Option<PeerSessionAuthHook> = auth_hook.map(|hook| {
            Arc::new(move |sid: &[u8; 16], term: &str, _peer: Option<SocketAddr>| hook(sid, term))
                as PeerSessionAuthHook
        });
        Self::bind_with_peer_auth(quic_addr, h2_addr, identity, quic_opts, peer_hook).await
    }

    /// Binds both listeners with explicit [`QuicTransportOptions`] and an optional
    /// [`PeerSessionAuthHook`] that receives the client's transport peer address.
    pub async fn bind_with_peer_auth(
        quic_addr: SocketAddr,
        h2_addr: SocketAddr,
        identity: &HostIdentity,
        quic_opts: &QuicTransportOptions,
        auth_hook: Option<PeerSessionAuthHook>,
    ) -> Result<Self> {
        let quic_server = Arc::new(QuicServer::bind_with_options(quic_addr, identity, quic_opts)?);
        let h2_server = H2CapsuleServer::bind(h2_addr, identity).await?;

        let actual_quic_addr = quic_server.local_addr()?;
        let actual_h2_addr = h2_server.local_addr()?;

        let (new_session_tx, new_session_rx) = mpsc::channel::<AgileServerSession>(128);
        let shared = Arc::new(AgileServerShared {
            sessions: RwLock::new(HashMap::new()),
            strike_register: Mutex::new(ZeroRttStrikeRegister::with_defaults()),
            bulk_hub: BulkTransferHub::new(),
            new_session_tx,
            auth_hook,
            total_accepted_sessions: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
        });

        // Spawn QUIC accept loop.
        let q_srv = Arc::clone(&quic_server);
        let q_shared = Arc::clone(&shared);
        let quic_task = tokio::spawn(async move {
            while !q_shared.shutdown.load(Ordering::Relaxed) {
                let Some(incoming) = q_srv.accept_incoming().await else {
                    break;
                };
                let shared_c = Arc::clone(&q_shared);
                let hub_c = q_shared.bulk_hub.clone();
                tokio::spawn(async move {
                    match QuicServer::upgrade_incoming_with_hub(incoming, hub_c).await {
                        Ok(IncomingQuic::Session(carrier)) => {
                            handle_incoming_carrier(shared_c, CarrierConnection::Quic(carrier))
                                .await;
                        }
                        Ok(IncomingQuic::BulkHandled) => {}
                        Err(err) => {
                            tracing::debug!("QUIC incoming handshake failed: {err}");
                        }
                    }
                });
            }
        })
        .abort_handle();

        // Spawn H2/TCP accept loop (multiplexes H2 Extended CONNECT + ALPN `nsh-bulk/1`).
        let h2_shared = Arc::clone(&shared);
        let h2_task = tokio::spawn(async move {
            let acceptor = h2_server.acceptor();
            while !h2_shared.shutdown.load(Ordering::Relaxed) {
                let Ok((tcp, peer_addr)) = h2_server.accept_tcp().await else {
                    break;
                };
                let acc = acceptor.clone();
                let shared_c = Arc::clone(&h2_shared);
                let hub_c = h2_shared.bulk_hub.clone();
                tokio::spawn(async move {
                    match H2CapsuleServer::upgrade_tcp_with_hub(acc, tcp, peer_addr, hub_c).await {
                        Ok(IncomingTcp::H2(carrier)) => {
                            handle_incoming_carrier(shared_c, CarrierConnection::H2Tcp(carrier))
                                .await;
                        }
                        Ok(IncomingTcp::BulkHandled) => {}
                        Err(err) => {
                            tracing::debug!("H2/TCP incoming handshake failed: {err}");
                        }
                    }
                });
            }
        })
        .abort_handle();

        Ok(Self {
            quic_addr: actual_quic_addr,
            h2_addr: actual_h2_addr,
            shared,
            new_session_rx: Mutex::new(new_session_rx),
            quic_server,
            quic_task,
            h2_task,
        })
    }

    /// Actual bound QUIC/UDP listening address.
    #[inline]
    pub fn quic_addr(&self) -> SocketAddr {
        self.quic_addr
    }

    /// Actual bound H2/TCP listening address.
    #[inline]
    pub fn h2_addr(&self) -> SocketAddr {
        self.h2_addr
    }

    /// Accepts the next newly created persistent L5.5 [`AgileServerSession`].
    pub async fn accept_session(&self) -> Result<AgileServerSession> {
        let mut rx = self.new_session_rx.lock().await;
        rx.recv().await.ok_or(TransportError::Closed)
    }

    /// Returns the number of active L5.5 sessions in the shared session table.
    pub async fn active_session_count(&self) -> usize {
        self.shared.sessions.read().await.len()
    }

    /// Returns the cumulative number of L5.5 sessions accepted by this server since startup.
    #[inline]
    pub fn total_accepted_sessions(&self) -> u64 {
        self.shared.total_accepted_sessions.load(Ordering::Relaxed)
    }

    /// Enforces the strict NSH zero-mutation 0-RTT frame policy (§3.3).
    ///
    /// Permits ONLY `Frame::CarrierAttach` and `Frame::DoctorPing`; every mutating frame
    /// returns `Err(TransportError::Protocol(ProtocolError::ForbiddenIn0Rtt { .. }))`.
    pub fn validate_0rtt_frame(&self, frame: &Frame) -> Result<()> {
        validate_0rtt_frame(frame)?;
        Ok(())
    }

    /// Shuts down both QUIC and H2/TCP listeners.
    pub fn shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Relaxed);
        self.quic_task.abort();
        self.h2_task.abort();
        self.quic_server.close();
    }
}

impl Drop for AgileServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn send_error_and_close(carrier: &CarrierConnection, code: u16, message: String) {
    let _ = carrier
        .send_frame(Frame::ErrorFrame { code, message })
        .await;
    // Allow QUIC/H2 packet pacing to flush the ErrorFrame before CONNECTION_CLOSE.
    tokio::time::sleep(Duration::from_millis(25)).await;
    carrier.close();
}

async fn handle_incoming_carrier(shared: Arc<AgileServerShared>, carrier: CarrierConnection) {
    loop {
        let frame = match carrier.recv_frame().await {
            Ok(f) => f,
            Err(_) => {
                carrier.close();
                return;
            }
        };

        match frame {
            Frame::DoctorPing {
                nonce,
                timestamp_us,
            } => {
                // Idempotent health/reachability probe (allowed before SessionInit or in 0-RTT).
                let m = carrier.metrics();
                let info = format!(
                    r#"{{"carrier":"{}","pq_suite":"0x{:04x}","kx":"{}"}}"#,
                    m.kind, m.pq_suite_id, m.kx_group
                );
                if carrier
                    .send_frame(Frame::DoctorPong {
                        nonce,
                        client_ts_us: timestamp_us,
                        server_info_json: info,
                    })
                    .await
                    .is_err()
                {
                    carrier.close();
                    return;
                }
            }
            Frame::SessionInit {
                protocol_version,
                session_id,
                term,
                ..
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    send_error_and_close(
                        &carrier,
                        400,
                        format!("unsupported protocol version {protocol_version}"),
                    )
                    .await;
                    return;
                }

                if let Some(ref hook) = shared.auth_hook
                    && let Err(msg) = hook(&session_id, &term, carrier.peer_addr())
                {
                    send_error_and_close(&carrier, 401, msg).await;
                    return;
                }

                let resume_secret = match carrier.export_session_resume_secret(&session_id) {
                    Ok(s) => s,
                    Err(e) => {
                        send_error_and_close(&carrier, 500, format!("TLS exporter failed: {e}"))
                            .await;
                        return;
                    }
                };

                let (app_frame_tx, app_frame_rx) = mpsc::channel::<Frame>(2048);
                let (app_dgram_tx, app_dgram_rx) = mpsc::channel::<Bytes>(256);
                let is_quic = carrier.kind() == CarrierKind::Quic;

                let live = Arc::new(LiveServerSession {
                    session_id,
                    resume_secret,
                    state: Mutex::new(ServerSessionData {
                        session: SessionState::new(session_id),
                        active_carrier: carrier.clone(),
                        active_epoch: 0,
                        reader_abort: None,
                        ctrl_reader_abort: None,
                        dgram_abort: None,
                    }),
                    bulk_hub: shared.bulk_hub.clone(),
                    app_frame_tx,
                    app_dgram_tx,
                    is_quic_active: AtomicBool::new(is_quic),
                    closed: AtomicBool::new(false),
                    closed_notify: Arc::new(Notify::new()),
                });

                {
                    let mut map = shared.sessions.write().await;
                    if map.contains_key(&session_id) {
                        drop(map);
                        send_error_and_close(&carrier, 409, "session_id already active".into())
                            .await;
                        return;
                    }
                    map.insert(session_id, Arc::clone(&live));
                }

                if carrier
                    .send_frame(Frame::CarrierAttachOk {
                        carrier_epoch: 0,
                        server_ack_watermarks: Vec::new(),
                        replay_start_offsets: Vec::new(),
                        resync_needed: false,
                    })
                    .await
                    .is_err()
                {
                    shared.sessions.write().await.remove(&session_id);
                    carrier.close();
                    return;
                }

                shared
                    .total_accepted_sessions
                    .fetch_add(1, Ordering::Relaxed);

                {
                    let mut st = live.state.lock().await;
                    let (data_abort, ctrl_abort) = spawn_server_frame_readers(
                        Arc::clone(&shared),
                        Arc::clone(&live),
                        carrier.clone(),
                        0,
                    );
                    st.reader_abort = Some(data_abort);
                    st.ctrl_reader_abort = ctrl_abort;
                    st.dgram_abort = Some(spawn_server_dgram_reader(Arc::clone(&live), carrier));
                }

                let handle = AgileServerSession {
                    live,
                    app_frame_rx: Mutex::new(app_frame_rx),
                    app_dgram_rx: Mutex::new(app_dgram_rx),
                };
                let _ = shared.new_session_tx.send(handle).await;
                return;
            }
            Frame::CarrierAttach {
                session_id,
                carrier_epoch,
                binding_mac,
                ack_watermarks,
            } => {
                // 1. Lookup existing logical session.
                let live = {
                    let map = shared.sessions.read().await;
                    map.get(&session_id).cloned()
                };
                let Some(live) = live else {
                    send_error_and_close(&carrier, 404, "unknown session_id".into()).await;
                    return;
                };

                // 2. Verify cryptographic carrier binding MAC against the new carrier's TLS exporter!
                let server_carrier_secret = match carrier.export_carrier_secret(&session_id) {
                    Ok(s) => s,
                    Err(e) => {
                        send_error_and_close(
                            &carrier,
                            500,
                            format!("carrier exporter failed: {e}"),
                        )
                        .await;
                        return;
                    }
                };

                if !verify_carrier_binding_mac(
                    &live.resume_secret,
                    &session_id,
                    carrier_epoch,
                    &server_carrier_secret,
                    &binding_mac,
                ) {
                    send_error_and_close(&carrier, 401, "invalid carrier binding MAC".into()).await;
                    return;
                }

                // 3. Enforce bounded 0-RTT strike register + strict monotonic carrier_epoch!
                {
                    let mut reg = shared.strike_register.lock().await;
                    if let Err(err) =
                        reg.check_and_record(session_id, carrier_epoch, binding_mac, now_unix())
                    {
                        drop(reg);
                        send_error_and_close(
                            &carrier,
                            409,
                            format!("stale or replayed carrier_epoch: {err}"),
                        )
                        .await;
                        return;
                    }
                }

                // 4. Atomically update SessionState, swap carrier, and compute unacked replay frames!
                let plan = {
                    let mut st = live.state.lock().await;
                    match st
                        .session
                        .handle_carrier_attach(session_id, carrier_epoch, &ack_watermarks)
                    {
                        Ok(plan) => {
                            if let Some(old_r) = st.reader_abort.take() {
                                old_r.abort();
                            }
                            if let Some(old_c) = st.ctrl_reader_abort.take() {
                                old_c.abort();
                            }
                            if let Some(old_d) = st.dgram_abort.take() {
                                old_d.abort();
                            }
                            let _old_carrier =
                                std::mem::replace(&mut st.active_carrier, carrier.clone());
                            st.active_epoch = carrier_epoch;
                            live.is_quic_active
                                .store(carrier.kind() == CarrierKind::Quic, Ordering::Release);
                            let (data_abort, ctrl_abort) = spawn_server_frame_readers(
                                Arc::clone(&shared),
                                Arc::clone(&live),
                                carrier.clone(),
                                carrier_epoch,
                            );
                            st.reader_abort = Some(data_abort);
                            st.ctrl_reader_abort = ctrl_abort;
                            st.dgram_abort =
                                Some(spawn_server_dgram_reader(Arc::clone(&live), carrier.clone()));
                            plan
                        }
                        Err(err) => {
                            drop(st);
                            send_error_and_close(
                                &carrier,
                                409,
                                format!("carrier attach rejected: {err}"),
                            )
                            .await;
                            return;
                        }
                    }
                };

                // 5. Transmit CarrierAttachOk followed by all unacknowledged replay frames!
                if carrier.send_frame(plan.attach_ok).await.is_err() {
                    carrier.close();
                    return;
                }
                for replay_frame in plan.replay_frames {
                    if carrier.send_frame(replay_frame).await.is_err() {
                        carrier.close();
                        return;
                    }
                }
                return;
            }
            other => {
                // Any non-SessionInit, non-CarrierAttach, non-DoctorPing frame on an unattached
                // carrier violates the strict 0-RTT zero-mutation invariant!
                let msg = match validate_0rtt_frame(&other) {
                    Err(err) => err.to_string(),
                    Ok(()) => format!("unexpected frame `{}`", other.type_name()),
                };
                send_error_and_close(&carrier, 403, msg).await;
                return;
            }
        }
    }
}

async fn handle_server_ctrl_frame(
    shared: &Arc<AgileServerShared>,
    live: &Arc<LiveServerSession>,
    carrier: &CarrierConnection,
    frame: Frame,
) -> bool {
    match frame {
        Frame::DoctorPing {
            nonce,
            timestamp_us,
        } => {
            let m = carrier.metrics();
            let info = format!(
                r#"{{"carrier":"{}","pq_suite":"0x{:04x}","kx":"{}"}}"#,
                m.kind, m.pq_suite_id, m.kx_group
            );
            let _ = carrier
                .send_frame_pipelined(
                    Frame::DoctorPong {
                        nonce,
                        client_ts_us: timestamp_us,
                        server_info_json: info,
                    },
                    QosTier::Tier0Control,
                )
                .await;
            true
        }
        Frame::DoctorPong { .. } => true,
        Frame::CarrierDrain { .. } => {
            carrier.close();
            false
        }
        Frame::ChannelClose { channel_id: 0, .. } => {
            // Explicit graceful session close from client.
            live.closed.store(true, Ordering::Relaxed);
            shared.sessions.write().await.remove(&live.session_id);
            live.closed_notify.notify_waiters();
            carrier.close();
            false
        }
        Frame::ChannelAck {
            channel_id,
            ack_offset,
        } => {
            {
                let mut st = live.state.lock().await;
                let _ = st.session.acknowledge_outbound(channel_id, ack_offset);
            }
            // Forward real client ACK watermarks to channel handlers (e.g., PTY flood coalescer).
            let _ = live.app_frame_tx.try_send(Frame::ChannelAck {
                channel_id,
                ack_offset,
            });
            true
        }
        other => {
            if let Err(tokio::sync::mpsc::error::TrySendError::Full(f)) =
                live.app_frame_tx.try_send(other)
            {
                let tx = live.app_frame_tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(f).await;
                });
            }
            true
        }
    }
}

async fn handle_server_data_frame(
    shared: &Arc<AgileServerShared>,
    live: &Arc<LiveServerSession>,
    carrier: &CarrierConnection,
    ack_coalescer: &mut AckCoalescer,
    frame: Frame,
) -> bool {
    match frame {
        Frame::DoctorPing { .. }
        | Frame::DoctorPong { .. }
        | Frame::CarrierDrain { .. }
        | Frame::ChannelClose { channel_id: 0, .. }
        | Frame::ChannelAck { .. } => handle_server_ctrl_frame(shared, live, carrier, frame).await,
        Frame::ChannelOpen {
            channel_id,
            kind,
            qos_tier,
            target,
            resume_offset,
        } => {
            let is_new = {
                let mut st = live.state.lock().await;
                st.session
                    .open_channel(channel_id, kind, qos_tier, target.clone())
                    .is_ok()
            };
            if is_new {
                let _ = live
                    .app_frame_tx
                    .send(Frame::ChannelOpen {
                        channel_id,
                        kind,
                        qos_tier,
                        target,
                        resume_offset,
                    })
                    .await;
            }
            true
        }
        Frame::ChannelData {
            channel_id,
            offset,
            data,
        } => {
            let (deliver, ack_offset) = {
                let mut st = live.state.lock().await;
                ensure_channel_open(&mut st.session, channel_id);
                let new_bytes = st
                    .session
                    .record_inbound(channel_id, offset, data.len())
                    .unwrap_or(0);
                let ack_off = st
                    .session
                    .channel(channel_id)
                    .map(|c| c.rx_offset)
                    .unwrap_or(0);
                if new_bytes == 0 {
                    (None, ack_off)
                } else {
                    let slice = if new_bytes == data.len() {
                        data
                    } else {
                        data.slice(data.len() - new_bytes..)
                    };
                    let deliver_offset = ack_off.saturating_sub(new_bytes as u64);
                    (
                        Some(Frame::ChannelData {
                            channel_id,
                            offset: deliver_offset,
                            data: slice,
                        }),
                        ack_off,
                    )
                }
            };

            if let Some(frame) = deliver {
                let _ = live.app_frame_tx.send(frame).await;
            }
            ack_coalescer.on_rx_offset(carrier, channel_id, ack_offset).await;
            true
        }
        other => {
            let _ = live.app_frame_tx.send(other).await;
            true
        }
    }
}

fn spawn_server_frame_readers(
    shared: Arc<AgileServerShared>,
    live: Arc<LiveServerSession>,
    carrier: CarrierConnection,
    _epoch: u64,
) -> (tokio::task::AbortHandle, Option<tokio::task::AbortHandle>) {
    if let CarrierConnection::Quic(quic) = carrier.clone() {
        // Dedicated QUIC control-stream reader task on server: DoctorPing/DoctorPong/ChannelAck
        // are ALWAYS serviced immediately regardless of app_frame_tx bulk backpressure.
        let shared_ctrl = Arc::clone(&shared);
        let live_ctrl = Arc::clone(&live);
        let carrier_ctrl = carrier.clone();
        let quic_ctrl = quic.clone();
        let ctrl_abort = tokio::spawn(async move {
            while let Ok(frame) = quic_ctrl.recv_ctrl_frame().await {
                if !handle_server_ctrl_frame(&shared_ctrl, &live_ctrl, &carrier_ctrl, frame).await {
                    break;
                }
            }
        })
        .abort_handle();

        // Dedicated QUIC data-stream reader task with coalesced ChannelAck flushing.
        let data_abort = tokio::spawn(async move {
            let mut ack_coalescer = AckCoalescer::new();
            loop {
                let res = if ack_coalescer.has_pending() {
                    tokio::select! {
                        biased;
                        r = quic.recv_data_frame() => r,
                        _ = tokio::time::sleep(CHANNEL_ACK_COALESCE_INTERVAL) => {
                            ack_coalescer.flush_pending(&carrier).await;
                            continue;
                        }
                    }
                } else {
                    quic.recv_data_frame().await
                };

                match res {
                    Ok(frame) => {
                        if !handle_server_data_frame(
                            &shared,
                            &live,
                            &carrier,
                            &mut ack_coalescer,
                            frame,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .abort_handle();

        (data_abort, Some(ctrl_abort))
    } else {
        let data_abort = tokio::spawn(async move {
            let mut ack_coalescer = AckCoalescer::new();
            loop {
                let res = if ack_coalescer.has_pending() {
                    tokio::select! {
                        biased;
                        r = carrier.recv_frame() => r,
                        _ = tokio::time::sleep(CHANNEL_ACK_COALESCE_INTERVAL) => {
                            ack_coalescer.flush_pending(&carrier).await;
                            continue;
                        }
                    }
                } else {
                    carrier.recv_frame().await
                };

                match res {
                    Ok(frame) => {
                        if !handle_server_data_frame(
                            &shared,
                            &live,
                            &carrier,
                            &mut ack_coalescer,
                            frame,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .abort_handle();

        (data_abort, None)
    }
}

fn spawn_server_dgram_reader(
    live: Arc<LiveServerSession>,
    carrier: CarrierConnection,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        while let Ok(payload) = carrier.recv_datagram().await {
            if live.app_dgram_tx.send(payload).await.is_err() {
                break;
            }
        }
    })
    .abort_handle()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}
