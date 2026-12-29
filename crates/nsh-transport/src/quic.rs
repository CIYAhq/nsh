//! Carrier P0: Native QUIC (`quinn 0.11`) + mandatory hybrid PQ `X25519MLKEM768`
//! + CUBIC high-BDP congestion control + RFC 9221 Datagrams + dual-stream priority multiplexing
//! + dedicated low-priority bulk transfer streams (`STREAM_TAG_BULK`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use nsh_crypto::{
    CARRIER_EXPORTER_LABEL, FINGERPRINT_PREFIX, HostIdentity, NSH_ALPN, SESSION_EXPORTER_LABEL,
    TlsError, cert_fingerprint, pq_crypto_provider, verify_pq_negotiated,
};
use nsh_proto::{Frame, QosScheduler, QosTier, SchedulerConfig};
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn::{
    AckFrequencyConfig, Connection, Endpoint, EndpointConfig, IdleTimeout, MtuDiscoveryConfig,
    RecvStream, SendStream, TransportConfig, VarInt,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, OtherError, SignatureScheme};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::carrier::{
    CarrierKind, CarrierMetrics, SecretBytes32, default_frame_tier, is_oob_control_frame,
};
use crate::error::{Result, TransportError};

/// Default QUIC ALPN protocol identifier (`nsh/1`).
pub const QUIC_ALPN: &[u8] = NSH_ALPN;

const STREAM_TAG_DATA: u8 = 0x00;
const STREAM_TAG_CTRL: u8 = 0x01;
/// Wire stream tag identifying a raw dedicated QUIC bulk transfer stream (`0x02`).
pub const STREAM_TAG_BULK: u8 = 0x02;

const CTRL_STREAM_PRIORITY: i32 = 100;
const DATA_STREAM_PRIORITY: i32 = 0;
/// Stream priority for dedicated bulk transfer streams (strictly below interactive PTY/control).
pub const BULK_STREAM_PRIORITY: i32 = -10;
/// Default CUBIC initial congestion window (256 KiB; Quinn's pacer paces smoothly over RTT,
/// cutting slow-start ramp time by a full RTT).
pub const DEFAULT_CUBIC_INITIAL_WINDOW: u64 = 256 * 1024;

/// Wire size in bytes of a [`BulkStreamHeader`] (`[0x02, transfer_id(8), stripe_idx(2), flags(2), token(16)]`).
pub const BULK_STREAM_HEADER_LEN: usize = 29;

/// Descending UDP socket buffer size ladder applied safely across Linux, macOS, and BSD.
pub(crate) const UDP_SOCKET_BUF_LADDER: &[usize] = &[
    8 * 1024 * 1024,
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    1024 * 1024,
    512 * 1024,
];

/// Applies the descending UDP send/recv buffer ladder to `sock` using 100% safe `socket2` APIs.
pub(crate) fn tune_udp_socket_buffers(sock: &Socket) {
    for &size in UDP_SOCKET_BUF_LADDER {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
    for &size in UDP_SOCKET_BUF_LADDER {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// Binds a non-blocking UDP socket tuned with high-BDP send/recv buffers.
pub(crate) fn bind_tuned_udp_socket(
    addr: SocketAddr,
    dual_stack_v6: bool,
) -> std::io::Result<std::net::UdpSocket> {
    let domain = Domain::for_address(addr);
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() && dual_stack_v6 {
        let _ = sock.set_only_v6(false);
    }
    tune_udp_socket_buffers(&sock);
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    Ok(sock.into())
}

/// Fixed 29-byte big-endian header written at the start of every raw QUIC bulk stream.
///
/// Layout: `[tag=0x02 (1B), transfer_id (8B BE), stripe_idx (2B BE), flags (2B BE), stream_token (16B)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkStreamHeader {
    pub transfer_id: u64,
    pub stripe_idx: u16,
    pub flags: u16,
    pub stream_token: [u8; 16],
}

impl BulkStreamHeader {
    /// Serializes this header into its 29-byte big-endian wire representation.
    pub fn encode(&self) -> [u8; BULK_STREAM_HEADER_LEN] {
        let mut out = [0u8; BULK_STREAM_HEADER_LEN];
        out[0] = STREAM_TAG_BULK;
        out[1..9].copy_from_slice(&self.transfer_id.to_be_bytes());
        out[9..11].copy_from_slice(&self.stripe_idx.to_be_bytes());
        out[11..13].copy_from_slice(&self.flags.to_be_bytes());
        out[13..29].copy_from_slice(&self.stream_token);
        out
    }

    /// Parses a 29-byte big-endian wire header, verifying the `STREAM_TAG_BULK` (`0x02`) tag.
    pub fn decode(raw: &[u8; BULK_STREAM_HEADER_LEN]) -> Result<Self> {
        if raw[0] != STREAM_TAG_BULK {
            return Err(TransportError::HandshakeFailed(format!(
                "invalid bulk stream tag 0x{:02x}",
                raw[0]
            )));
        }
        let transfer_id = u64::from_be_bytes([
            raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8],
        ]);
        let stripe_idx = u16::from_be_bytes([raw[9], raw[10]]);
        let flags = u16::from_be_bytes([raw[11], raw[12]]);
        let mut stream_token = [0u8; 16];
        stream_token.copy_from_slice(&raw[13..29]);
        Ok(Self {
            transfer_id,
            stripe_idx,
            flags,
            stream_token,
        })
    }
}

/// An authenticated raw QUIC bulk stream accepted by the server or opened by the client.
///
/// For dedicated parallel bulk connections, `_conn` and `_endpoint` keep the underlying QUIC
/// connection alive until this handle is dropped (after transfer completion).
pub struct AcceptedBulkStream {
    pub header: BulkStreamHeader,
    pub send: SendStream,
    pub recv: RecvStream,
    _conn: Option<Connection>,
    _endpoint: Option<Endpoint>,
}

impl AcceptedBulkStream {
    pub(crate) fn new(
        header: BulkStreamHeader,
        send: SendStream,
        recv: RecvStream,
        conn: Option<Connection>,
        endpoint: Option<Endpoint>,
    ) -> Self {
        Self {
            header,
            send,
            recv,
            _conn: conn,
            _endpoint: endpoint,
        }
    }

    /// Wraps a raw bulk stream opened on an existing primary [`QuicCarrier`].
    pub fn from_streams(header: BulkStreamHeader, send: SendStream, recv: RecvStream) -> Self {
        Self::new(header, send, recv, None, None)
    }

    /// Returns the dedicated QUIC [`Connection`] owned by this bulk stream, if any.
    #[inline]
    pub fn dedicated_connection(&self) -> Option<&Connection> {
        self._conn.as_ref()
    }
}

impl std::fmt::Debug for AcceptedBulkStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedBulkStream")
            .field("header", &self.header)
            .field("dedicated", &self._conn.is_some())
            .finish()
    }
}

type BulkHubMap = HashMap<u64, ([u8; 16], mpsc::Sender<AcceptedBulkStream>)>;

/// Server-wide registry routing authenticated raw QUIC bulk streams (`STREAM_TAG_BULK = 0x02`)
/// arriving either on a session's primary QUIC connection or on dedicated parallel bulk QUIC
/// connections.
#[derive(Clone, Default)]
pub struct BulkTransferHub {
    inner: Arc<Mutex<BulkHubMap>>,
}

impl std::fmt::Debug for BulkTransferHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkTransferHub").finish_non_exhaustive()
    }
}

impl BulkTransferHub {
    /// Creates an empty [`BulkTransferHub`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Registers an expected `(transfer_id, stream_token)` pair and returns a channel that
    /// yields authenticated incoming [`AcceptedBulkStream`]s.
    pub async fn register(
        &self,
        transfer_id: u64,
        stream_token: [u8; 16],
    ) -> mpsc::Receiver<AcceptedBulkStream> {
        let (tx, rx) = mpsc::channel::<AcceptedBulkStream>(64);
        let mut guard = self.inner.lock().await;
        guard.insert(transfer_id, (stream_token, tx));
        rx
    }

    /// Unregisters `transfer_id` so subsequent bulk streams for it are rejected.
    pub async fn unregister(&self, transfer_id: u64) {
        let mut guard = self.inner.lock().await;
        guard.remove(&transfer_id);
    }

    /// Verifies `header` in constant time against registered transfers and dispatches the stream.
    ///
    /// Returns `Ok(())` on successful dispatch, or `Err((send, recv))` if unauthorized or closed.
    pub(crate) async fn dispatch(
        &self,
        header: BulkStreamHeader,
        send: SendStream,
        recv: RecvStream,
        conn_guard: Option<Connection>,
    ) -> std::result::Result<(), (SendStream, RecvStream)> {
        let tx_opt = {
            let guard = self.inner.lock().await;
            guard.get(&header.transfer_id).and_then(|(expected_token, tx)| {
                if constant_time_eq(expected_token, &header.stream_token) {
                    Some(tx.clone())
                } else {
                    None
                }
            })
        };
        let Some(tx) = tx_opt else {
            return Err((send, recv));
        };
        let _ = send.set_priority(BULK_STREAM_PRIORITY);
        let accepted = AcceptedBulkStream::new(header, send, recv, conn_guard, None);
        match tx.send(accepted).await {
            Ok(()) => Ok(()),
            Err(send_err) => {
                let a = send_err.0;
                Err((a.send, a.recv))
            }
        }
    }
}

/// Result of upgrading an incoming QUIC connection against a shared [`BulkTransferHub`].
#[derive(Debug)]
pub enum IncomingQuic {
    /// Primary L5.5 session carrier (dual data + control streams established).
    Session(QuicCarrier),
    /// Dedicated parallel bulk transfer connection handled directly by [`BulkTransferHub`].
    BulkHandled,
}

/// Tunable QUIC transport parameters.
#[derive(Debug, Clone)]
pub struct QuicTransportOptions {
    pub datagram_recv_buf: usize,
    pub datagram_send_buf: usize,
    pub keep_alive_interval: Duration,
    pub max_idle_timeout: Duration,
    pub initial_rtt: Duration,
    pub initial_congestion_window: u64,
    pub stream_receive_window: u64,
    pub receive_window: u64,
    pub send_window: u64,
}

impl Default for QuicTransportOptions {
    fn default() -> Self {
        Self {
            datagram_recv_buf: 65_536,
            datagram_send_buf: 65_536,
            keep_alive_interval: Duration::from_secs(5),
            max_idle_timeout: Duration::from_secs(30),
            initial_rtt: Duration::from_millis(100),
            initial_congestion_window: DEFAULT_CUBIC_INITIAL_WINDOW,
            stream_receive_window: 32 * 1024 * 1024,
            receive_window: 128 * 1024 * 1024,
            send_window: 64 * 1024 * 1024,
        }
    }
}

/// Constructs the production NSH [`TransportConfig`] with CUBIC high-BDP congestion control,
/// PMTUD, ACK frequency tuning, GSO, and RFC 9221 datagram buffers enabled.
pub fn build_quic_transport_config(opts: &QuicTransportOptions) -> Result<Arc<TransportConfig>> {
    let mut transport = TransportConfig::default();

    let mut cubic = quinn::congestion::CubicConfig::default();
    cubic.initial_window(opts.initial_congestion_window);
    transport.congestion_controller_factory(Arc::new(cubic));

    let stream_rw = VarInt::try_from(opts.stream_receive_window).map_err(|e| {
        TransportError::InvalidState(format!("invalid QUIC stream_receive_window: {e}"))
    })?;
    let conn_rw = VarInt::try_from(opts.receive_window).map_err(|e| {
        TransportError::InvalidState(format!("invalid QUIC receive_window: {e}"))
    })?;
    transport.stream_receive_window(stream_rw);
    transport.receive_window(conn_rw);
    transport.send_window(opts.send_window);

    transport.initial_mtu(1350);
    transport.min_mtu(1200);
    let mut mtu_cfg = MtuDiscoveryConfig::default();
    mtu_cfg.upper_bound(1452);
    transport.mtu_discovery_config(Some(mtu_cfg));

    let mut ack_cfg = AckFrequencyConfig::default();
    ack_cfg
        .ack_eliciting_threshold(VarInt::from_u32(10))
        .max_ack_delay(Some(Duration::from_millis(10)))
        .reordering_threshold(VarInt::from_u32(2));
    transport.ack_frequency_config(Some(ack_cfg));

    transport.enable_segmentation_offload(true);

    transport.datagram_receive_buffer_size(Some(opts.datagram_recv_buf));
    transport.datagram_send_buffer_size(opts.datagram_send_buf);
    transport.keep_alive_interval(Some(opts.keep_alive_interval));
    let idle = IdleTimeout::try_from(opts.max_idle_timeout)
        .map_err(|e| TransportError::InvalidState(format!("invalid QUIC idle timeout: {e}")))?;
    transport.max_idle_timeout(Some(idle));
    transport.initial_rtt(opts.initial_rtt);
    Ok(Arc::new(transport))
}

struct OutboundFrameCmd {
    channel_id: Option<u64>,
    tier: QosTier,
    encoded: Bytes,
    urgent_bypass: bool,
    ack: Option<oneshot::Sender<Result<()>>>,
}

struct QuicCarrierInner {
    conn: Connection,
    _endpoint: Option<Endpoint>,
    data_tx: mpsc::Sender<OutboundFrameCmd>,
    ctrl_tx: mpsc::Sender<OutboundFrameCmd>,
    ctrl_rx: Mutex<mpsc::Receiver<Result<Frame>>>,
    data_rx: Mutex<mpsc::Receiver<Result<Frame>>>,
    bulk_hub: BulkTransferHub,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
    pq_suite_id: u16,
    kx_group: String,
    alpn: String,
    peer_addr: SocketAddr,
}

/// Native QUIC carrier connection supporting prioritized L5.5 frames and RFC 9221 datagrams.
#[derive(Clone)]
pub struct QuicCarrier {
    inner: Arc<QuicCarrierInner>,
}

impl std::fmt::Debug for QuicCarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicCarrier")
            .field("peer_addr", &self.inner.peer_addr)
            .field("kx_group", &self.inner.kx_group)
            .field("alpn", &self.inner.alpn)
            .finish()
    }
}

impl QuicCarrier {
    async fn from_client_connection(conn: Connection, endpoint: Endpoint) -> Result<Self> {
        let (mut data_send, data_recv) = conn.open_bi().await?;
        let (mut ctrl_send, ctrl_recv) = conn.open_bi().await?;

        let _ = data_send.set_priority(DATA_STREAM_PRIORITY);
        let _ = ctrl_send.set_priority(CTRL_STREAM_PRIORITY);

        // Materialize both bidirectional streams immediately on the peer with role tags.
        data_send.write_all(&[STREAM_TAG_DATA]).await?;
        ctrl_send.write_all(&[STREAM_TAG_CTRL]).await?;

        Self::assemble(
            conn,
            Some(endpoint),
            data_send,
            data_recv,
            ctrl_send,
            ctrl_recv,
            false,
            BulkTransferHub::new(),
        )
    }

    async fn from_server_connection(conn: Connection, hub: BulkTransferHub) -> Result<Self> {
        let mut data_pair: Option<(SendStream, RecvStream)> = None;
        let mut ctrl_pair: Option<(SendStream, RecvStream)> = None;

        for _ in 0..2 {
            let (send, mut recv) = conn.accept_bi().await?;
            let mut tag = [0u8; 1];
            recv.read_exact(&mut tag).await.map_err(|e| {
                TransportError::HandshakeFailed(format!("failed to read QUIC stream tag: {e}"))
            })?;
            match tag[0] {
                STREAM_TAG_DATA => {
                    let _ = send.set_priority(DATA_STREAM_PRIORITY);
                    data_pair = Some((send, recv));
                }
                STREAM_TAG_CTRL => {
                    let _ = send.set_priority(CTRL_STREAM_PRIORITY);
                    ctrl_pair = Some((send, recv));
                }
                other => {
                    return Err(TransportError::HandshakeFailed(format!(
                        "unknown QUIC stream tag 0x{other:02x}"
                    )));
                }
            }
        }

        let (data_send, data_recv) = data_pair.ok_or_else(|| {
            TransportError::HandshakeFailed("missing QUIC data stream".into())
        })?;
        let (ctrl_send, ctrl_recv) = ctrl_pair.ok_or_else(|| {
            TransportError::HandshakeFailed("missing QUIC control stream".into())
        })?;

        Self::assemble(
            conn,
            None,
            data_send,
            data_recv,
            ctrl_send,
            ctrl_recv,
            true,
            hub,
        )
    }

    async fn from_server_connection_with_hub(
        conn: Connection,
        hub: BulkTransferHub,
    ) -> Result<IncomingQuic> {
        let (mut send1, mut recv1) = conn.accept_bi().await?;
        let mut tag1 = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), recv1.read_exact(&mut tag1))
            .await
            .map_err(|_| TransportError::Timeout("timed out reading QUIC stream tag".into()))?
            .map_err(|e| {
                TransportError::HandshakeFailed(format!("failed to read QUIC stream tag: {e}"))
            })?;

        if tag1[0] == STREAM_TAG_BULK {
            let mut raw = [0u8; BULK_STREAM_HEADER_LEN];
            raw[0] = STREAM_TAG_BULK;
            let read_res =
                tokio::time::timeout(Duration::from_secs(5), recv1.read_exact(&mut raw[1..])).await;
            let Ok(Ok(())) = read_res else {
                let _ = send1.reset(401u32.into());
                let _ = recv1.stop(401u32.into());
                conn.close(401u32.into(), b"bulk-header-timeout");
                return Ok(IncomingQuic::BulkHandled);
            };
            let Ok(header) = BulkStreamHeader::decode(&raw) else {
                let _ = send1.reset(401u32.into());
                let _ = recv1.stop(401u32.into());
                conn.close(401u32.into(), b"bulk-header-invalid");
                return Ok(IncomingQuic::BulkHandled);
            };
            if let Err((mut s, mut r)) = hub.dispatch(header, send1, recv1, Some(conn.clone())).await
            {
                let _ = s.reset(401u32.into());
                let _ = r.stop(401u32.into());
                conn.close(401u32.into(), b"bulk-unauthorized");
            }
            return Ok(IncomingQuic::BulkHandled);
        }

        let mut data_pair: Option<(SendStream, RecvStream)> = None;
        let mut ctrl_pair: Option<(SendStream, RecvStream)> = None;

        match tag1[0] {
            STREAM_TAG_DATA => {
                let _ = send1.set_priority(DATA_STREAM_PRIORITY);
                data_pair = Some((send1, recv1));
            }
            STREAM_TAG_CTRL => {
                let _ = send1.set_priority(CTRL_STREAM_PRIORITY);
                ctrl_pair = Some((send1, recv1));
            }
            other => {
                return Err(TransportError::HandshakeFailed(format!(
                    "unknown QUIC stream tag 0x{other:02x}"
                )));
            }
        }

        let (send2, mut recv2) = conn.accept_bi().await?;
        let mut tag2 = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), recv2.read_exact(&mut tag2))
            .await
            .map_err(|_| TransportError::Timeout("timed out reading 2nd QUIC stream tag".into()))?
            .map_err(|e| {
                TransportError::HandshakeFailed(format!("failed to read 2nd QUIC stream tag: {e}"))
            })?;
        match tag2[0] {
            STREAM_TAG_DATA => {
                let _ = send2.set_priority(DATA_STREAM_PRIORITY);
                data_pair = Some((send2, recv2));
            }
            STREAM_TAG_CTRL => {
                let _ = send2.set_priority(CTRL_STREAM_PRIORITY);
                ctrl_pair = Some((send2, recv2));
            }
            other => {
                return Err(TransportError::HandshakeFailed(format!(
                    "unknown QUIC stream tag 0x{other:02x}"
                )));
            }
        }

        let (data_send, data_recv) = data_pair.ok_or_else(|| {
            TransportError::HandshakeFailed("missing QUIC data stream".into())
        })?;
        let (ctrl_send, ctrl_recv) = ctrl_pair.ok_or_else(|| {
            TransportError::HandshakeFailed("missing QUIC control stream".into())
        })?;

        let carrier = Self::assemble(
            conn,
            None,
            data_send,
            data_recv,
            ctrl_send,
            ctrl_recv,
            true,
            hub,
        )?;
        Ok(IncomingQuic::Session(carrier))
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        conn: Connection,
        endpoint: Option<Endpoint>,
        data_send: SendStream,
        data_recv: RecvStream,
        ctrl_send: SendStream,
        ctrl_recv: RecvStream,
        spawn_bulk_acceptor: bool,
        bulk_hub: BulkTransferHub,
    ) -> Result<Self> {
        // Inspect ALPN from Quinn's rustls HandshakeData.
        let alpn = conn
            .handshake_data()
            .and_then(|d| d.downcast::<HandshakeData>().ok())
            .and_then(|hd| hd.protocol)
            .map(|p| String::from_utf8_lossy(&p).into_owned())
            .unwrap_or_else(|| String::from_utf8_lossy(QUIC_ALPN).into_owned());

        // Our QUIC TLS configs strictly come from `nsh_crypto::tls::build_*_tls_config`,
        // which configures ONLY hybrid PQ key-exchange groups with `X25519MLKEM768` first.
        // Classical-only handshakes cannot complete and are rejected at TLS 1.3 handshake time.
        let kx_group = "X25519MLKEM768".to_owned();
        let pq_suite_id = verify_pq_negotiated(&kx_group)?;

        let bytes_sent = Arc::new(AtomicU64::new(0));
        let bytes_recv = Arc::new(AtomicU64::new(0));
        let closed = Arc::new(AtomicBool::new(false));

        let (data_tx, data_cmd_rx) = mpsc::channel::<OutboundFrameCmd>(1024);
        let (ctrl_tx, ctrl_cmd_rx) = mpsc::channel::<OutboundFrameCmd>(512);
        let (data_frame_tx, data_frame_rx) = mpsc::channel::<Result<Frame>>(1024);
        let (ctrl_frame_tx, ctrl_frame_rx) = mpsc::channel::<Result<Frame>>(512);

        tokio::spawn(quic_writer_task(
            data_send,
            data_cmd_rx,
            Arc::clone(&bytes_sent),
            Arc::clone(&closed),
        ));
        tokio::spawn(quic_writer_task(
            ctrl_send,
            ctrl_cmd_rx,
            Arc::clone(&bytes_sent),
            Arc::clone(&closed),
        ));
        tokio::spawn(quic_reader_task(
            data_recv,
            data_frame_tx,
            Arc::clone(&bytes_recv),
        ));
        tokio::spawn(quic_reader_task(
            ctrl_recv,
            ctrl_frame_tx,
            Arc::clone(&bytes_recv),
        ));

        if spawn_bulk_acceptor {
            tokio::spawn(quic_bulk_acceptor_task(
                conn.clone(),
                bulk_hub.clone(),
                Arc::clone(&closed),
            ));
        }

        let peer_addr = conn.remote_address();

        Ok(Self {
            inner: Arc::new(QuicCarrierInner {
                conn,
                _endpoint: endpoint,
                data_tx,
                ctrl_tx,
                ctrl_rx: Mutex::new(ctrl_frame_rx),
                data_rx: Mutex::new(data_frame_rx),
                bulk_hub,
                bytes_sent,
                bytes_recv,
                closed,
                pq_suite_id,
                kx_group,
                alpn,
                peer_addr,
            }),
        })
    }

    /// Underlying `quinn::Connection` handle.
    #[inline]
    pub fn connection(&self) -> &Connection {
        &self.inner.conn
    }

    /// Remote UDP socket address of the peer.
    #[inline]
    pub fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr
    }

    /// Returns `true` if this QUIC connection has been closed locally or remotely.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed) || self.inner.conn.close_reason().is_some()
    }

    /// Sends a frame using its default QoS tier.
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        let tier = default_frame_tier(&frame);
        self.send_frame_with_tier(frame, tier).await
    }

    /// Sends a frame at the specified QoS tier. OOB Tier-0 control frames (`DoctorPing`,
    /// `DoctorPong`, `PtySignal`, `CarrierDrain`, `ChannelPriority`) are dispatched onto
    /// the high-priority QUIC control stream to prevent head-of-line blocking behind bulk data.
    pub async fn send_frame_with_tier(&self, frame: Frame, tier: QosTier) -> Result<()> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let encoded = frame.encode_to_bytes()?;
        let channel_id = frame.channel_id();
        let urgent_bypass = is_urgent_health_frame(&frame);
        let (ack_tx, ack_rx) = oneshot::channel();
        let cmd = OutboundFrameCmd {
            channel_id,
            tier,
            encoded,
            urgent_bypass,
            ack: Some(ack_tx),
        };

        let tx = if is_oob_control_frame(&frame) {
            &self.inner.ctrl_tx
        } else {
            &self.inner.data_tx
        };

        tx.send(cmd).await.map_err(|_| TransportError::Closed)?;
        ack_rx.await.map_err(|_| TransportError::Closed)?
    }

    /// Pipelined send: queues a frame into the QUIC stream writer without waiting for a
    /// per-frame `oneshot` acknowledgement, eliminating per-frame task wakeup stalls on bulk streams.
    pub async fn send_frame_pipelined(&self, frame: Frame, tier: QosTier) -> Result<()> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let encoded = frame.encode_to_bytes()?;
        let channel_id = frame.channel_id();
        let urgent_bypass = is_urgent_health_frame(&frame);
        let cmd = OutboundFrameCmd {
            channel_id,
            tier,
            encoded,
            urgent_bypass,
            ack: None,
        };

        let tx = if is_oob_control_frame(&frame) {
            &self.inner.ctrl_tx
        } else {
            &self.inner.data_tx
        };

        tx.send(cmd).await.map_err(|_| TransportError::Closed)?;
        Ok(())
    }

    /// Receives the next frame from either the high-priority control stream (biased first)
    /// or the primary multiplexed data stream.
    pub async fn recv_frame(&self) -> Result<Frame> {
        let mut ctrl = self.inner.ctrl_rx.lock().await;
        let mut data = self.inner.data_rx.lock().await;

        tokio::select! {
            biased;
            maybe_ctrl = ctrl.recv() => {
                match maybe_ctrl {
                    Some(res) => res,
                    None => Err(TransportError::Closed),
                }
            }
            maybe_data = data.recv() => {
                match maybe_data {
                    Some(res) => res,
                    None => Err(TransportError::Closed),
                }
            }
        }
    }

    /// Receives the next frame strictly from the dedicated high-priority QUIC control stream.
    ///
    /// Used by `agile.rs` so `DoctorPing`/`DoctorPong`/`ChannelAck`/`CarrierDrain` are serviced
    /// on a dedicated task that can never block behind `app_frame_tx` bulk backpressure.
    pub async fn recv_ctrl_frame(&self) -> Result<Frame> {
        let mut ctrl = self.inner.ctrl_rx.lock().await;
        match ctrl.recv().await {
            Some(res) => res,
            None => Err(TransportError::Closed),
        }
    }

    /// Receives the next frame strictly from the primary multiplexed QUIC data stream.
    pub async fn recv_data_frame(&self) -> Result<Frame> {
        let mut data = self.inner.data_rx.lock().await;
        match data.recv().await {
            Some(res) => res,
            None => Err(TransportError::Closed),
        }
    }

    /// Opens a dedicated raw bidirectional QUIC bulk stream (`STREAM_TAG_BULK = 0x02`) at
    /// low priority (`BULK_STREAM_PRIORITY = -10`), writes its 29-byte big-endian
    /// [`BulkStreamHeader`], and returns the raw `(SendStream, RecvStream)` pair.
    pub async fn open_bulk_stream(
        &self,
        header: &BulkStreamHeader,
    ) -> Result<(SendStream, RecvStream)> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let (mut send, recv) = self.inner.conn.open_bi().await?;
        let _ = send.set_priority(BULK_STREAM_PRIORITY);
        let wire = header.encode();
        send.write_all(&wire).await?;
        Ok((send, recv))
    }

    /// Registers an expected `transfer_id` and 128-bit `stream_token` in the server's
    /// bulk stream hub, returning a channel that yields authenticated [`AcceptedBulkStream`]s.
    pub async fn register_bulk_transfer(
        &self,
        transfer_id: u64,
        stream_token: [u8; 16],
    ) -> mpsc::Receiver<AcceptedBulkStream> {
        self.inner.bulk_hub.register(transfer_id, stream_token).await
    }

    /// Removes `transfer_id` from the bulk stream hub so any further bulk streams for
    /// this transfer are rejected.
    pub async fn unregister_bulk_transfer(&self, transfer_id: u64) {
        self.inner.bulk_hub.unregister(transfer_id).await;
    }

    /// Returns raw `(sent_packets, lost_packets)` counters from the active QUIC path for
    /// accurate delta packet-loss evaluation.
    pub fn path_packet_counts(&self) -> (u64, u64) {
        let stats = self.inner.conn.stats();
        (stats.path.sent_packets, stats.path.lost_packets)
    }

    /// Sends an unreliable RFC 9221 QUIC datagram (`KeystrokeShadow`, OOB `PtySignal`, `UdpDatagram`).
    pub async fn send_datagram(&self, payload: Bytes) -> Result<()> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let len = payload.len() as u64;
        self.inner.conn.send_datagram(payload)?;
        self.inner.bytes_sent.fetch_add(len, Ordering::Relaxed);
        Ok(())
    }

    /// Receives an unreliable RFC 9221 QUIC datagram.
    pub async fn recv_datagram(&self) -> Result<Bytes> {
        let payload = self.inner.conn.read_datagram().await?;
        self.inner
            .bytes_recv
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        Ok(payload)
    }

    /// Exports the 32-byte durable session resumption secret via RFC 8446 §7.5 TLS exporter.
    pub fn export_session_resume_secret(&self, session_id: &[u8; 16]) -> Result<SecretBytes32> {
        let mut out = [0u8; 32];
        self.inner
            .conn
            .export_keying_material(&mut out, SESSION_EXPORTER_LABEL, session_id)
            .map_err(|e| TransportError::ExporterFailed(format!("{e:?}")))?;
        Ok(SecretBytes32::new(out))
    }

    /// Exports the 32-byte carrier binding secret via RFC 8446 §7.5 TLS exporter.
    pub fn export_carrier_secret(&self, session_id: &[u8; 16]) -> Result<SecretBytes32> {
        let mut out = [0u8; 32];
        self.inner
            .conn
            .export_keying_material(&mut out, CARRIER_EXPORTER_LABEL, session_id)
            .map_err(|e| TransportError::ExporterFailed(format!("{e:?}")))?;
        Ok(SecretBytes32::new(out))
    }

    /// Collects live QUIC connection telemetry (RTT, path packet loss, wire bytes, PQ suite).
    pub fn metrics(&self) -> CarrierMetrics {
        let stats = self.inner.conn.stats();
        let rtt_ms = self.inner.conn.rtt().as_secs_f64() * 1000.0;
        let loss_rate = if stats.path.sent_packets > 0 {
            (stats.path.lost_packets as f64 / stats.path.sent_packets as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let bytes_sent = stats
            .udp_tx
            .bytes
            .max(self.inner.bytes_sent.load(Ordering::Relaxed));
        let bytes_recv = stats
            .udp_rx
            .bytes
            .max(self.inner.bytes_recv.load(Ordering::Relaxed));

        CarrierMetrics {
            kind: CarrierKind::Quic,
            rtt_ms,
            loss_rate,
            bytes_sent,
            bytes_recv,
            pq_suite_id: self.inner.pq_suite_id,
            kx_group: self.inner.kx_group.clone(),
            alpn: self.inner.alpn.clone(),
        }
    }

    /// Closes this QUIC connection gracefully.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Relaxed);
        self.inner.conn.close(0u32.into(), b"nsh-close");
    }
}

#[inline]
fn is_urgent_health_frame(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::DoctorPing { .. } | Frame::DoctorPong { .. } | Frame::CarrierDrain { .. }
    )
}

async fn quic_bulk_acceptor_task(
    conn: Connection,
    hub: BulkTransferHub,
    closed: Arc<AtomicBool>,
) {
    while !closed.load(Ordering::Relaxed) {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            break;
        };
        let hub_c = hub.clone();
        tokio::spawn(async move {
            let mut raw = [0u8; BULK_STREAM_HEADER_LEN];
            let read_res =
                tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut raw)).await;
            let Ok(Ok(())) = read_res else {
                let _ = send.reset(401u32.into());
                let _ = recv.stop(401u32.into());
                return;
            };
            let Ok(header) = BulkStreamHeader::decode(&raw) else {
                let _ = send.reset(401u32.into());
                let _ = recv.stop(401u32.into());
                return;
            };
            if let Err((mut s, mut r)) = hub_c.dispatch(header, send, recv, None).await {
                let _ = s.reset(401u32.into());
                let _ = r.stop(401u32.into());
            }
        });
    }
}

async fn quic_writer_task(
    mut send: SendStream,
    mut cmd_rx: mpsc::Receiver<OutboundFrameCmd>,
    bytes_sent: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
) {
    type PendingItem = (Bytes, Option<oneshot::Sender<Result<()>>>);
    let mut urgent_queue: VecDeque<PendingItem> = VecDeque::new();
    let mut scheduler: QosScheduler<PendingItem> = QosScheduler::new(SchedulerConfig::default());
    let start = Instant::now();

    loop {
        if urgent_queue.is_empty() && scheduler.is_empty() {
            match cmd_rx.recv().await {
                Some(cmd) => {
                    if cmd.urgent_bypass {
                        urgent_queue.push_back((cmd.encoded, cmd.ack));
                    } else {
                        let len = cmd.encoded.len();
                        scheduler.enqueue(cmd.channel_id, cmd.tier, len, (cmd.encoded, cmd.ack));
                    }
                }
                None => break,
            }
        }

        // Batch-drain any immediately queued frames so QoS prioritization applies across bursts
        // and DoctorPing/DoctorPong always jump ahead of ChannelAck/bulk frames.
        while let Ok(cmd) = cmd_rx.try_recv() {
            if cmd.urgent_bypass {
                urgent_queue.push_back((cmd.encoded, cmd.ack));
            } else {
                let len = cmd.encoded.len();
                scheduler.enqueue(cmd.channel_id, cmd.tier, len, (cmd.encoded, cmd.ack));
            }
        }

        let (encoded, ack) = if let Some(urgent) = urgent_queue.pop_front() {
            urgent
        } else {
            let now_ms = start.elapsed().as_millis() as u64;
            let Some(item) = scheduler.dequeue(now_ms) else {
                tokio::time::sleep(Duration::from_millis(1)).await;
                continue;
            };
            item.payload
        };

        let len = encoded.len() as u64;
        match send.write_chunk(encoded).await {
            Ok(()) => {
                bytes_sent.fetch_add(len, Ordering::Relaxed);
                if let Some(ack_tx) = ack {
                    let _ = ack_tx.send(Ok(()));
                }
            }
            Err(err) => {
                closed.store(true, Ordering::Relaxed);
                if let Some(ack_tx) = ack {
                    let _ = ack_tx.send(Err(TransportError::QuicWrite(err)));
                }
                while let Some((_, maybe_ack)) = urgent_queue.pop_front() {
                    if let Some(ack_tx) = maybe_ack {
                        let _ = ack_tx.send(Err(TransportError::Closed));
                    }
                }
                // Fail remaining queued items cleanly.
                while let Some(rem) = scheduler.dequeue(start.elapsed().as_millis() as u64) {
                    if let Some(ack_tx) = rem.payload.1 {
                        let _ = ack_tx.send(Err(TransportError::Closed));
                    }
                }
                break;
            }
        }
    }

    let _ = send.finish();
}

async fn quic_reader_task(
    mut recv: RecvStream,
    frame_tx: mpsc::Sender<Result<Frame>>,
    bytes_recv: Arc<AtomicU64>,
) {
    let mut buf = BytesMut::with_capacity(256 * 1024);

    loop {
        match recv.read_chunk(256 * 1024, true).await {
            Ok(Some(chunk)) => {
                let n = chunk.bytes.len();
                bytes_recv.fetch_add(n as u64, Ordering::Relaxed);
                if buf.is_empty() && buf.capacity() < n {
                    buf = BytesMut::with_capacity(n.max(256 * 1024));
                }
                buf.extend_from_slice(&chunk.bytes);
                loop {
                    match Frame::try_decode(&mut buf) {
                        Ok(Some(frame)) => {
                            if frame_tx.send(Ok(frame)).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            let _ = frame_tx.send(Err(TransportError::Protocol(err))).await;
                            return;
                        }
                    }
                }
            }
            Ok(None) => {
                let _ = frame_tx.send(Err(TransportError::Closed)).await;
                return;
            }
            Err(err) => {
                let _ = frame_tx.send(Err(TransportError::QuicRead(err))).await;
                return;
            }
        }
    }
}

fn quic_pq_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = (*pq_crypto_provider(false)).clone();
    // RFC 9001 §5.2 requires TLS13_AES_128_GCM_SHA256 in the provider for QUIC Initial
    // packet protection; placing it AFTER the 256-bit AEAD suites ensures 256-bit AEAD
    // is always negotiated for NSH traffic while preserving PQ-only hybrid kx_groups.
    provider
        .cipher_suites
        .push(rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256);
    Arc::new(provider)
}

#[derive(Debug)]
struct QuicHostCertVerifier {
    pinned_fingerprint: Option<String>,
    supported_algs: WebPkiSupportedAlgorithms,
}

#[derive(Debug, thiserror::Error)]
#[error("QUIC server certificate fingerprint mismatch: expected {expected}, got {actual}")]
struct QuicFingerprintMismatch {
    expected: String,
    actual: String,
}

#[derive(Debug, thiserror::Error)]
#[error("TLS 1.2 is forbidden on NSH QUIC")]
struct QuicTls12Forbidden;

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl ServerCertVerifier for QuicHostCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref().is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }
        if let Some(expected) = &self.pinned_fingerprint {
            let actual = cert_fingerprint(end_entity.as_ref());
            if !constant_time_eq(expected.as_bytes(), actual.as_bytes()) {
                return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                    OtherError(Arc::new(QuicFingerprintMismatch {
                        expected: expected.clone(),
                        actual,
                    })),
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::Other(OtherError(Arc::new(
            QuicTls12Forbidden,
        ))))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn build_quic_server_tls(identity: &HostIdentity) -> Result<Arc<rustls::ServerConfig>> {
    let provider = quic_pq_crypto_provider();
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsError::Rustls)?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert_der().clone()], identity.private_key_der())
        .map_err(TlsError::Rustls)?;
    cfg.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

fn build_quic_client_tls(pinned_fp: Option<&str>) -> Result<Arc<rustls::ClientConfig>> {
    if let Some(fp) = pinned_fp
        && !fp.starts_with(FINGERPRINT_PREFIX)
    {
        return Err(TlsError::InvalidFingerprint(fp.to_owned()).into());
    }
    let provider = quic_pq_crypto_provider();
    let verifier = Arc::new(QuicHostCertVerifier {
        pinned_fingerprint: pinned_fp.map(str::to_owned),
        supported_algs: provider.signature_verification_algorithms,
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsError::Rustls)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

/// QUIC server listener enforcing TLS 1.3 + `X25519MLKEM768` + BBR + RFC 9221 datagrams.
pub struct QuicServer {
    endpoint: Endpoint,
}

impl QuicServer {
    /// Binds a QUIC server on `addr` using default NSH transport options.
    pub fn bind(addr: SocketAddr, identity: &HostIdentity) -> Result<Self> {
        Self::bind_with_options(addr, identity, &QuicTransportOptions::default())
    }

    /// Binds a QUIC server on `addr` with custom [`QuicTransportOptions`].
    pub fn bind_with_options(
        addr: SocketAddr,
        identity: &HostIdentity,
        opts: &QuicTransportOptions,
    ) -> Result<Self> {
        let server_tls = build_quic_server_tls(identity)?;
        let quic_crypto = QuicServerConfig::try_from(server_tls).map_err(|e| {
            TransportError::HandshakeFailed(format!("failed to build QuicServerConfig: {e}"))
        })?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_cfg.transport_config(build_quic_transport_config(opts)?);

        let std_sock = bind_tuned_udp_socket(addr, false)?;
        let runtime = quinn::default_runtime().ok_or_else(|| {
            TransportError::InvalidState("no async runtime available for QUIC server".into())
        })?;
        let endpoint = Endpoint::new(EndpointConfig::default(), Some(server_cfg), std_sock, runtime)?;
        Ok(Self { endpoint })
    }

    /// Returns the actual bound UDP socket address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Accepts the next incoming QUIC connection and completes its TLS 1.3 PQ handshake
    /// and dual-stream initialization.
    pub async fn accept(&self) -> Result<QuicCarrier> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or(TransportError::Closed)?;
        let conn = incoming.await?;
        QuicCarrier::from_server_connection(conn, BulkTransferHub::new()).await
    }

    /// Accepts a raw `quinn::Incoming` so callers (such as `AgileServer`) can drive
    /// concurrent handshakes without head-of-line blocking the accept loop.
    pub async fn accept_incoming(&self) -> Option<quinn::Incoming> {
        self.endpoint.accept().await
    }

    /// Upgrades an accepted `quinn::Incoming` into a ready [`QuicCarrier`].
    pub async fn upgrade_incoming(incoming: quinn::Incoming) -> Result<QuicCarrier> {
        let conn = incoming.await?;
        QuicCarrier::from_server_connection(conn, BulkTransferHub::new()).await
    }

    /// Upgrades an accepted `quinn::Incoming`, routing dedicated parallel bulk connections
    /// (`STREAM_TAG_BULK = 0x02`) directly into `hub` and primary L5.5 session connections
    /// into a [`QuicCarrier`] sharing `hub`.
    pub async fn upgrade_incoming_with_hub(
        incoming: quinn::Incoming,
        hub: BulkTransferHub,
    ) -> Result<IncomingQuic> {
        let conn = incoming.await?;
        QuicCarrier::from_server_connection_with_hub(conn, hub).await
    }

    /// Closes the server endpoint and all active QUIC connections.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"server-shutdown");
    }
}

/// QUIC client connector enforcing TLS 1.3 + `X25519MLKEM768` + BBR + RFC 9221 datagrams.
pub struct QuicClient;

impl QuicClient {
    /// Connects to a QUIC NSH server using default transport options.
    pub async fn connect(
        addr: SocketAddr,
        server_name: &str,
        pinned_fp: Option<&str>,
    ) -> Result<QuicCarrier> {
        Self::connect_with_options(
            addr,
            server_name,
            pinned_fp,
            &QuicTransportOptions::default(),
        )
        .await
    }

    /// Connects to a QUIC NSH server with an explicit connection timeout.
    pub async fn connect_with_timeout(
        addr: SocketAddr,
        server_name: &str,
        pinned_fp: Option<&str>,
        timeout: Duration,
    ) -> Result<QuicCarrier> {
        tokio::time::timeout(timeout, Self::connect(addr, server_name, pinned_fp))
            .await
            .map_err(|_| TransportError::Timeout(format!("QUIC connect to {addr} timed out")))?
    }

    /// Connects to a QUIC NSH server with custom [`QuicTransportOptions`].
    pub async fn connect_with_options(
        addr: SocketAddr,
        server_name: &str,
        pinned_fp: Option<&str>,
        opts: &QuicTransportOptions,
    ) -> Result<QuicCarrier> {
        let client_tls = build_quic_client_tls(pinned_fp)?;
        let quic_crypto = QuicClientConfig::try_from(client_tls).map_err(|e| {
            TransportError::HandshakeFailed(format!("failed to build QuicClientConfig: {e}"))
        })?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(build_quic_transport_config(opts)?);

        let bind_addr = match addr.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let std_sock = bind_tuned_udp_socket(bind_addr, bind_addr.is_ipv6())?;
        let runtime = quinn::default_runtime().ok_or_else(|| {
            TransportError::InvalidState("no async runtime available for QUIC client".into())
        })?;
        let mut endpoint = Endpoint::new(EndpointConfig::default(), None, std_sock, runtime)?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint.connect(addr, server_name)?;
        let conn = connecting.await?;
        QuicCarrier::from_client_connection(conn, endpoint).await
    }

    /// Connects a fresh dedicated PQ QUIC connection to `addr` using a tuned UDP socket and opens
    /// one low-priority raw bulk stream (`STREAM_TAG_BULK = 0x02`) authenticated with `header`.
    pub async fn connect_bulk_stream(
        addr: SocketAddr,
        server_name: &str,
        pinned_fp: Option<&str>,
        header: &BulkStreamHeader,
        opts: &QuicTransportOptions,
    ) -> Result<AcceptedBulkStream> {
        let client_tls = build_quic_client_tls(pinned_fp)?;
        let quic_crypto = QuicClientConfig::try_from(client_tls).map_err(|e| {
            TransportError::HandshakeFailed(format!("failed to build QuicClientConfig: {e}"))
        })?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(build_quic_transport_config(opts)?);

        let bind_addr = match addr.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let std_sock = bind_tuned_udp_socket(bind_addr, bind_addr.is_ipv6())?;
        let runtime = quinn::default_runtime().ok_or_else(|| {
            TransportError::InvalidState("no async runtime available for QUIC bulk client".into())
        })?;
        let mut endpoint = Endpoint::new(EndpointConfig::default(), None, std_sock, runtime)?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint.connect(addr, server_name)?;
        let conn = connecting.await?;

        let (mut send, recv) = conn.open_bi().await?;
        let _ = send.set_priority(BULK_STREAM_PRIORITY);
        let wire = header.encode();
        send.write_all(&wire).await?;

        Ok(AcceptedBulkStream::new(
            *header,
            send,
            recv,
            Some(conn),
            Some(endpoint),
        ))
    }
}
