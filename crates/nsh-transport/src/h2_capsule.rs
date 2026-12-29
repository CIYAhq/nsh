//! Carrier P1: HTTP/2 Extended CONNECT (RFC 8441) + TLS 1.3 `X25519MLKEM768`
//! + RFC 9297 Capsules + anti-bufferbloat (`TCP_NODELAY` & `TCP_NOTSENT_LOWAT`).

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use h2::ext::Protocol;
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode};
use nsh_crypto::{
    HostIdentity, NSH_ALPN, build_client_tls_config, build_server_tls_config,
    export_carrier_secret, export_session_resume_secret, verify_connection_pq,
};
use nsh_proto::{CAPSULE_DATAGRAM, CAPSULE_NSH_FRAME, Capsule, Frame, QosScheduler, QosTier, SchedulerConfig};
use rustls::pki_types::ServerName;
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::bulk::{
    BULK_STREAM_HEADER_LEN, BULK_TCP_ALPN, BULK_TCP_READ_BUF_BYTES, BULK_TLS_SEND_BUF_LIMIT,
    BulkDataStream, BulkStreamHeader, BulkTcpReader, BulkTransferHub, configure_tcp_bulk_streaming,
};
use crate::carrier::{CarrierKind, CarrierMetrics, SecretBytes32, default_frame_tier};
use crate::error::{Result, TransportError};

/// HTTP/2 ALPN identifier.
pub const H2_ALPN: &[u8] = b"h2";

/// RFC 8441 `:protocol` value for NSH capsule tunnels.
pub const NSH_CAPSULE_PROTOCOL: &str = "nsh-capsule";

/// Anti-bufferbloat `TCP_NOTSENT_LOWAT` threshold (16 KiB).
pub const DEFAULT_TCP_NOTSENT_LOWAT: u32 = 16 * 1024;

/// Applies low-latency anti-bufferbloat TCP socket options (`TCP_NODELAY` + `TCP_NOTSENT_LOWAT`).
pub fn configure_tcp_low_latency(stream: &TcpStream) -> io::Result<()> {
    let sock = SockRef::from(stream);
    sock.set_tcp_nodelay(true)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Err(err) = sock.set_tcp_notsent_lowat(DEFAULT_TCP_NOTSENT_LOWAT) {
            tracing::debug!("TCP_NOTSENT_LOWAT unsupported on this socket: {err}");
        }
    }
    Ok(())
}

/// Reads the current `TCP_NOTSENT_LOWAT` value on supported kernels (for diagnostics/tests).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn tcp_notsent_lowat(stream: &TcpStream) -> io::Result<u32> {
    SockRef::from(stream).tcp_notsent_lowat()
}

/// Thread-safe `AsyncRead + AsyncWrite` wrapper around a `tokio_rustls::TlsStream` that keeps
/// access to `rustls::ConnectionCommon::export_keying_material` alive while `h2::Connection`
/// drives the stream in a background task.
struct ExportableTlsStream<S> {
    inner: Arc<StdMutex<S>>,
}

impl<S> Clone for ExportableTlsStream<S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ExportableTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut guard = self.inner.lock().expect("TLS stream mutex poisoned");
        Pin::new(&mut *guard).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ExportableTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self.inner.lock().expect("TLS stream mutex poisoned");
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.inner.lock().expect("TLS stream mutex poisoned");
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.inner.lock().expect("TLS stream mutex poisoned");
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}

#[derive(Clone)]
enum TlsExporterHandle {
    Client(Arc<StdMutex<tokio_rustls::client::TlsStream<TcpStream>>>),
    Server(Arc<StdMutex<tokio_rustls::server::TlsStream<BulkTcpReader>>>),
}

impl TlsExporterHandle {
    fn export_session_resume(&self, session_id: &[u8; 16]) -> Result<SecretBytes32> {
        let z = match self {
            TlsExporterHandle::Client(s) => {
                let guard = s.lock().expect("client TLS mutex poisoned");
                export_session_resume_secret(guard.get_ref().1, session_id)?
            }
            TlsExporterHandle::Server(s) => {
                let guard = s.lock().expect("server TLS mutex poisoned");
                export_session_resume_secret(guard.get_ref().1, session_id)?
            }
        };
        Ok(SecretBytes32::new(*z))
    }

    fn export_carrier(&self, session_id: &[u8; 16]) -> Result<SecretBytes32> {
        let z = match self {
            TlsExporterHandle::Client(s) => {
                let guard = s.lock().expect("client TLS mutex poisoned");
                export_carrier_secret(guard.get_ref().1, session_id)?
            }
            TlsExporterHandle::Server(s) => {
                let guard = s.lock().expect("server TLS mutex poisoned");
                export_carrier_secret(guard.get_ref().1, session_id)?
            }
        };
        Ok(SecretBytes32::new(*z))
    }
}

struct OutboundCapsuleCmd {
    channel_id: Option<u64>,
    tier: QosTier,
    encoded: Bytes,
    ack: Option<oneshot::Sender<Result<()>>>,
}

struct H2CapsuleInner {
    exporter: TlsExporterHandle,
    tx: mpsc::Sender<OutboundCapsuleCmd>,
    frame_rx: Mutex<mpsc::Receiver<Result<Frame>>>,
    dgram_rx: Mutex<mpsc::Receiver<Result<Bytes>>>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    rtt_us: AtomicU64,
    closed: Arc<AtomicBool>,
    pq_suite_id: u16,
    kx_group: String,
    alpn: String,
    peer_addr: SocketAddr,
    driver_abort: StdMutex<Option<tokio::task::AbortHandle>>,
}

/// Carrier P1 connection carrying RFC 9297 Capsules over HTTP/2 Extended CONNECT + PQ TLS 1.3.
#[derive(Clone)]
pub struct H2CapsuleCarrier {
    inner: Arc<H2CapsuleInner>,
}

impl std::fmt::Debug for H2CapsuleCarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2CapsuleCarrier")
            .field("peer_addr", &self.inner.peer_addr)
            .field("kx_group", &self.inner.kx_group)
            .field("alpn", &self.inner.alpn)
            .finish()
    }
}

impl H2CapsuleCarrier {
    #[allow(clippy::too_many_arguments)]
    fn assemble(
        exporter: TlsExporterHandle,
        send_stream: SendStream<Bytes>,
        recv_stream: RecvStream,
        pq_suite_id: u16,
        kx_group: String,
        alpn: String,
        peer_addr: SocketAddr,
        initial_rtt_us: u64,
        driver_abort: tokio::task::AbortHandle,
    ) -> Self {
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let bytes_recv = Arc::new(AtomicU64::new(0));
        let closed = Arc::new(AtomicBool::new(false));

        let (cmd_tx, cmd_rx) = mpsc::channel::<OutboundCapsuleCmd>(1024);
        let (frame_tx, frame_rx) = mpsc::channel::<Result<Frame>>(1024);
        let (dgram_tx, dgram_rx) = mpsc::channel::<Result<Bytes>>(256);

        tokio::spawn(h2_writer_task(
            send_stream,
            cmd_rx,
            Arc::clone(&bytes_sent),
            Arc::clone(&closed),
        ));
        tokio::spawn(h2_reader_task(
            recv_stream,
            frame_tx,
            dgram_tx,
            Arc::clone(&bytes_recv),
            Arc::clone(&closed),
        ));

        Self {
            inner: Arc::new(H2CapsuleInner {
                exporter,
                tx: cmd_tx,
                frame_rx: Mutex::new(frame_rx),
                dgram_rx: Mutex::new(dgram_rx),
                bytes_sent,
                bytes_recv,
                rtt_us: AtomicU64::new(initial_rtt_us),
                closed,
                pq_suite_id,
                kx_group,
                alpn,
                peer_addr,
                driver_abort: StdMutex::new(Some(driver_abort)),
            }),
        }
    }

    /// Remote TCP socket address.
    #[inline]
    pub fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr
    }

    /// Returns `true` if this H2 carrier has closed.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed)
    }

    /// Updates observed application-level RTT in milliseconds (e.g. from `DoctorPong`).
    pub fn record_observed_rtt_ms(&self, rtt_ms: f64) {
        let us = (rtt_ms.max(0.0) * 1000.0) as u64;
        self.inner.rtt_us.store(us, Ordering::Relaxed);
    }

    /// Sends an NSH frame wrapped in an RFC 9297 `CAPSULE_NSH_FRAME` (`0x4E53`) capsule.
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        let tier = default_frame_tier(&frame);
        self.send_frame_with_tier(frame, tier).await
    }

    /// Sends an NSH frame at an explicit QoS tier wrapped in an RFC 9297 capsule.
    pub async fn send_frame_with_tier(&self, frame: Frame, tier: QosTier) -> Result<()> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let capsule = Capsule::from_frame(&frame)?;
        let encoded = capsule.encode_to_bytes()?;
        let (ack_tx, ack_rx) = oneshot::channel();
        let cmd = OutboundCapsuleCmd {
            channel_id: frame.channel_id(),
            tier,
            encoded,
            ack: Some(ack_tx),
        };
        self.inner
            .tx
            .send(cmd)
            .await
            .map_err(|_| TransportError::Closed)?;
        ack_rx.await.map_err(|_| TransportError::Closed)?
    }

    /// Pipelined send: queues an RFC 9297 capsule into the H2 stream writer without waiting
    /// for a per-frame `oneshot` acknowledgement.
    pub async fn send_frame_pipelined(&self, frame: Frame, tier: QosTier) -> Result<()> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let capsule = Capsule::from_frame(&frame)?;
        let encoded = capsule.encode_to_bytes()?;
        let cmd = OutboundCapsuleCmd {
            channel_id: frame.channel_id(),
            tier,
            encoded,
            ack: None,
        };
        self.inner
            .tx
            .send(cmd)
            .await
            .map_err(|_| TransportError::Closed)?;
        Ok(())
    }

    /// Receives the next NSH frame decoded from incoming RFC 9297 capsules.
    pub async fn recv_frame(&self) -> Result<Frame> {
        let mut rx = self.inner.frame_rx.lock().await;
        match rx.recv().await {
            Some(res) => res,
            None => Err(TransportError::Closed),
        }
    }

    /// Sends an unreliable datagram payload wrapped in an RFC 9297 `Capsule::datagram` (`0x00`).
    pub async fn send_datagram(&self, payload: Bytes) -> Result<()> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let capsule = Capsule::datagram(payload);
        let encoded = capsule.encode_to_bytes()?;
        let (ack_tx, ack_rx) = oneshot::channel();
        let cmd = OutboundCapsuleCmd {
            channel_id: None,
            tier: QosTier::Tier0Control,
            encoded,
            ack: Some(ack_tx),
        };
        self.inner
            .tx
            .send(cmd)
            .await
            .map_err(|_| TransportError::Closed)?;
        ack_rx.await.map_err(|_| TransportError::Closed)?
    }

    /// Receives the next datagram payload from an incoming RFC 9297 `CAPSULE_DATAGRAM` (`0x00`).
    pub async fn recv_datagram(&self) -> Result<Bytes> {
        let mut rx = self.inner.dgram_rx.lock().await;
        match rx.recv().await {
            Some(res) => res,
            None => Err(TransportError::Closed),
        }
    }

    /// Exports the 32-byte durable session resumption secret via RFC 8446 §7.5 TLS exporter.
    pub fn export_session_resume_secret(&self, session_id: &[u8; 16]) -> Result<SecretBytes32> {
        self.inner.exporter.export_session_resume(session_id)
    }

    /// Exports the 32-byte carrier binding secret via RFC 8446 §7.5 TLS exporter.
    pub fn export_carrier_secret(&self, session_id: &[u8; 16]) -> Result<SecretBytes32> {
        self.inner.exporter.export_carrier(session_id)
    }

    /// Returns a live [`CarrierMetrics`] snapshot for this H2/TCP carrier.
    pub fn metrics(&self) -> CarrierMetrics {
        CarrierMetrics {
            kind: CarrierKind::H2Tcp,
            rtt_ms: self.inner.rtt_us.load(Ordering::Relaxed) as f64 / 1000.0,
            loss_rate: 0.0,
            bytes_sent: self.inner.bytes_sent.load(Ordering::Relaxed),
            bytes_recv: self.inner.bytes_recv.load(Ordering::Relaxed),
            pq_suite_id: self.inner.pq_suite_id,
            kx_group: self.inner.kx_group.clone(),
            alpn: self.inner.alpn.clone(),
        }
    }

    /// Closes the HTTP/2 capsule tunnel and aborts the background connection driver.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.inner.driver_abort.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }
}

async fn write_h2_chunked(send: &mut SendStream<Bytes>, mut data: Bytes) -> Result<()> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or(TransportError::Closed)??;
        if cap == 0 {
            continue;
        }
        let chunk = data.split_to(cap.min(data.len()));
        send.send_data(chunk, false)?;
    }
    Ok(())
}

async fn h2_writer_task(
    mut send: SendStream<Bytes>,
    mut cmd_rx: mpsc::Receiver<OutboundCapsuleCmd>,
    bytes_sent: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
) {
    let mut scheduler: QosScheduler<(Bytes, Option<oneshot::Sender<Result<()>>>)> =
        QosScheduler::new(SchedulerConfig::default());
    let start = Instant::now();

    loop {
        if scheduler.is_empty() {
            match cmd_rx.recv().await {
                Some(cmd) => {
                    let len = cmd.encoded.len();
                    scheduler.enqueue(cmd.channel_id, cmd.tier, len, (cmd.encoded, cmd.ack));
                }
                None => break,
            }
        }

        while let Ok(cmd) = cmd_rx.try_recv() {
            let len = cmd.encoded.len();
            scheduler.enqueue(cmd.channel_id, cmd.tier, len, (cmd.encoded, cmd.ack));
        }

        let now_ms = start.elapsed().as_millis() as u64;
        let Some(item) = scheduler.dequeue(now_ms) else {
            tokio::time::sleep(Duration::from_millis(1)).await;
            continue;
        };

        let (encoded, ack) = item.payload;
        let len = encoded.len() as u64;
        match write_h2_chunked(&mut send, encoded).await {
            Ok(()) => {
                bytes_sent.fetch_add(len, Ordering::Relaxed);
                if let Some(ack_tx) = ack {
                    let _ = ack_tx.send(Ok(()));
                }
            }
            Err(err) => {
                closed.store(true, Ordering::Relaxed);
                if let Some(ack_tx) = ack {
                    let _ = ack_tx.send(Err(err));
                }
                while let Some(rem) = scheduler.dequeue(start.elapsed().as_millis() as u64) {
                    if let Some(ack_tx) = rem.payload.1 {
                        let _ = ack_tx.send(Err(TransportError::Closed));
                    }
                }
                break;
            }
        }
    }

    let _ = send.send_data(Bytes::new(), true);
}

async fn h2_reader_task(
    mut recv: RecvStream,
    frame_tx: mpsc::Sender<Result<Frame>>,
    dgram_tx: mpsc::Sender<Result<Bytes>>,
    bytes_recv: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
) {
    let mut buf = BytesMut::with_capacity(256 * 1024);

    while let Some(next) = recv.data().await {
        match next {
            Ok(chunk) => {
                let len = chunk.len();
                bytes_recv.fetch_add(len as u64, Ordering::Relaxed);
                let _ = recv.flow_control().release_capacity(len);
                if buf.is_empty() && buf.capacity() < len {
                    buf = BytesMut::with_capacity(len.max(256 * 1024));
                }
                buf.extend_from_slice(&chunk);

                loop {
                    match Capsule::try_decode(&mut buf) {
                        Ok(Some(capsule)) => match capsule.capsule_type {
                            CAPSULE_NSH_FRAME => match capsule.to_frame() {
                                Ok(frame) => {
                                    if frame_tx.send(Ok(frame)).await.is_err() {
                                        return;
                                    }
                                }
                                Err(err) => {
                                    let _ = frame_tx.send(Err(TransportError::Protocol(err))).await;
                                    return;
                                }
                            },
                            CAPSULE_DATAGRAM => {
                                if dgram_tx.send(Ok(capsule.value)).await.is_err() {
                                    return;
                                }
                            }
                            other => {
                                // RFC 9297 §3.2: unknown capsule types are safely ignored.
                                tracing::trace!("ignoring unknown RFC 9297 capsule type 0x{other:x}");
                            }
                        },
                        Ok(None) => break,
                        Err(err) => {
                            let _ = frame_tx.send(Err(TransportError::Protocol(err))).await;
                            return;
                        }
                    }
                }
            }
            Err(err) => {
                closed.store(true, Ordering::Relaxed);
                let _ = frame_tx.send(Err(TransportError::H2(err))).await;
                return;
            }
        }
    }

    closed.store(true, Ordering::Relaxed);
    let _ = frame_tx.send(Err(TransportError::Closed)).await;
    let _ = dgram_tx.send(Err(TransportError::Closed)).await;
}

/// Result of upgrading an incoming TCP connection on [`H2CapsuleServer`] against a shared
/// [`BulkTransferHub`].
#[derive(Debug)]
pub enum IncomingTcp {
    /// Normal HTTP/2 Extended CONNECT (`nsh-capsule`) L5.5 session carrier.
    H2(H2CapsuleCarrier),
    /// Dedicated raw PQ-TLS-1.3 TCP bulk stream (`ALPN = nsh-bulk/1`) dispatched to [`BulkTransferHub`].
    BulkHandled,
}

/// HTTP/2 Extended CONNECT (`nsh-capsule`) + PQ TLS 1.3 server listener.
///
/// Also multiplexes dedicated raw PQ-TLS-1.3 TCP bulk streams (`ALPN = nsh-bulk/1`) on the same
/// listening port via [`H2CapsuleServer::upgrade_tcp_with_hub`].
pub struct H2CapsuleServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

impl H2CapsuleServer {
    /// Binds an H2 Capsule TLS 1.3 server enforcing `X25519MLKEM768` on `addr`.
    pub async fn bind(addr: SocketAddr, identity: &HostIdentity) -> Result<Self> {
        let server_tls = build_server_tls_config(
            identity,
            vec![H2_ALPN.to_vec(), NSH_ALPN.to_vec(), BULK_TCP_ALPN.to_vec()],
        )?;
        let server_tls = match Arc::try_unwrap(server_tls) {
            Ok(mut cfg) => {
                // Disable unsolicited post-handshake TLS 1.3 NewSessionTickets so upload-only
                // TCP bulk clients closing their socket after `finish_with_sentinel` never have
                // unread server bytes in their kernel recv buffer (which would emit TCP RST).
                cfg.send_tls13_tickets = 0;
                Arc::new(cfg)
            }
            Err(arc) => arc,
        };
        let acceptor = TlsAcceptor::from(server_tls);
        let listener = TcpListener::bind(addr).await?;
        Ok(Self { listener, acceptor })
    }

    /// Returns the actual bound TCP socket address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// Clones the internal `TlsAcceptor` so callers can upgrade accepted TCP streams concurrently.
    pub fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }

    /// Accepts a raw TCP stream without blocking on TLS/H2 handshake.
    pub async fn accept_tcp(&self) -> Result<(TcpStream, SocketAddr)> {
        Ok(self.listener.accept().await?)
    }

    /// Accepts the next incoming TCP connection and completes PQ TLS 1.3 + HTTP/2 Extended CONNECT.
    pub async fn accept(&self) -> Result<H2CapsuleCarrier> {
        let (tcp, peer_addr) = self.listener.accept().await?;
        Self::upgrade_tcp(self.acceptor.clone(), tcp, peer_addr).await
    }

    /// Upgrades an accepted `TcpStream` into a verified PQ TLS 1.3 + RFC 8441 Extended CONNECT
    /// [`H2CapsuleCarrier`].
    pub async fn upgrade_tcp(
        acceptor: TlsAcceptor,
        tcp: TcpStream,
        peer_addr: SocketAddr,
    ) -> Result<H2CapsuleCarrier> {
        match Self::upgrade_tcp_with_hub(acceptor, tcp, peer_addr, BulkTransferHub::new()).await? {
            IncomingTcp::H2(carrier) => Ok(carrier),
            IncomingTcp::BulkHandled => Err(TransportError::HandshakeFailed(
                "unexpected bulk TCP ALPN stream on H2-only endpoint".into(),
            )),
        }
    }

    /// Upgrades an accepted `TcpStream`, multiplexing dedicated PQ-TLS-1.3 TCP bulk streams
    /// (`ALPN = nsh-bulk/1`) directly into `hub` and normal HTTP/2 Extended CONNECT connections
    /// into [`IncomingTcp::H2`].
    pub async fn upgrade_tcp_with_hub(
        acceptor: TlsAcceptor,
        tcp: TcpStream,
        peer_addr: SocketAddr,
        hub: BulkTransferHub,
    ) -> Result<IncomingTcp> {
        // Use TCP_NODELAY during the 1-RTT PQ TLS 1.3 handshake for minimal handshake latency.
        tcp.set_nodelay(true)?;
        let buffered_tcp = BufReader::with_capacity(BULK_TCP_READ_BUF_BYTES, tcp);
        let hs_start = Instant::now();
        let mut tls_stream = acceptor.accept(buffered_tcp).await?;
        let hs_us = hs_start.elapsed().as_micros() as u64;

        let (pq_suite_id, kx_group, alpn_bytes) = {
            let conn = tls_stream.get_ref().1;
            let suite = verify_connection_pq(conn)?;
            let kx = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()))
                .unwrap_or_default();
            let alpn = conn.alpn_protocol().map(|b| b.to_vec());
            (suite, kx, alpn)
        };

        if alpn_bytes.as_deref() == Some(BULK_TCP_ALPN) {
            configure_tcp_bulk_streaming(tls_stream.get_ref().0.get_ref())?;
            tls_stream
                .get_mut()
                .1
                .set_buffer_limit(Some(BULK_TLS_SEND_BUF_LIMIT));

            let mut raw = [0u8; BULK_STREAM_HEADER_LEN];
            let read_res =
                tokio::time::timeout(Duration::from_secs(5), tls_stream.read_exact(&mut raw)).await;
            let Ok(Ok(_)) = read_res else {
                drop(tls_stream);
                return Ok(IncomingTcp::BulkHandled);
            };
            let Ok(header) = BulkStreamHeader::decode(&raw) else {
                drop(tls_stream);
                return Ok(IncomingTcp::BulkHandled);
            };
            let _ = hub.dispatch_tcp(header, tls_stream, peer_addr).await;
            return Ok(IncomingTcp::BulkHandled);
        }

        configure_tcp_low_latency(tls_stream.get_ref().0.get_ref())?;
        let alpn = alpn_bytes
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();

        let shared = Arc::new(StdMutex::new(tls_stream));
        let exporter = TlsExporterHandle::Server(Arc::clone(&shared));
        let io = ExportableTlsStream { inner: shared };

        let mut h2_conn = h2::server::Builder::new()
            .enable_connect_protocol()
            .initial_window_size(16 * 1024 * 1024)
            .initial_connection_window_size(32 * 1024 * 1024)
            .max_frame_size(256 * 1024)
            .max_send_buffer_size(4 * 1024 * 1024)
            .handshake(io)
            .await?;

        let (req, mut respond) = h2_conn
            .accept()
            .await
            .ok_or_else(|| TransportError::HandshakeFailed("H2 closed before CONNECT".into()))??;

        let proto_ok = req.method() == Method::CONNECT
            && req
                .extensions()
                .get::<Protocol>()
                .is_some_and(|p| p.as_str() == NSH_CAPSULE_PROTOCOL);

        if !proto_ok {
            let resp = Response::builder().status(StatusCode::BAD_REQUEST).body(())?;
            let _ = respond.send_response(resp, true);
            return Err(TransportError::HandshakeFailed(
                "expected RFC 8441 Extended CONNECT with :protocol = nsh-capsule".into(),
            ));
        }

        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("capsule-protocol", "?1")
            .body(())?;
        let send_stream = respond.send_response(resp, false)?;
        let recv_stream = req.into_body();

        let driver = tokio::spawn(async move {
            while let Some(res) = h2_conn.accept().await {
                if res.is_err() {
                    break;
                }
            }
        });

        Ok(IncomingTcp::H2(H2CapsuleCarrier::assemble(
            exporter,
            send_stream,
            recv_stream,
            pq_suite_id,
            kx_group,
            alpn,
            peer_addr,
            hs_us,
            driver.abort_handle(),
        )))
    }
}

/// HTTP/2 Extended CONNECT (`nsh-capsule`) + PQ TLS 1.3 client connector.
pub struct H2CapsuleClient;

impl H2CapsuleClient {
    /// Connects to an H2 Capsule NSH server over TCP + TLS 1.3 `X25519MLKEM768`.
    pub async fn connect(
        addr: SocketAddr,
        server_name: &str,
        pinned_fp: Option<&str>,
    ) -> Result<H2CapsuleCarrier> {
        let client_tls =
            build_client_tls_config(pinned_fp, vec![H2_ALPN.to_vec(), NSH_ALPN.to_vec()])?;
        let connector = TlsConnector::from(client_tls);

        let tcp = TcpStream::connect(addr).await?;
        configure_tcp_low_latency(&tcp)?;
        let peer_addr = tcp.peer_addr().unwrap_or(addr);

        let sni = ServerName::try_from(server_name.to_owned()).map_err(|e| {
            TransportError::HandshakeFailed(format!("invalid server name `{server_name}`: {e}"))
        })?;

        let hs_start = Instant::now();
        let tls_stream = connector.connect(sni, tcp).await?;
        let hs_us = hs_start.elapsed().as_micros() as u64;

        let (pq_suite_id, kx_group, alpn) = {
            let conn = tls_stream.get_ref().1;
            let suite = verify_connection_pq(conn)?;
            let kx = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()))
                .unwrap_or_default();
            let alpn = conn
                .alpn_protocol()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            (suite, kx, alpn)
        };

        let shared = Arc::new(StdMutex::new(tls_stream));
        let exporter = TlsExporterHandle::Client(Arc::clone(&shared));
        let io = ExportableTlsStream { inner: shared };

        let (send_request, h2_conn) = h2::client::Builder::new()
            .enable_push(false)
            .initial_window_size(16 * 1024 * 1024)
            .initial_connection_window_size(32 * 1024 * 1024)
            .max_frame_size(256 * 1024)
            .max_send_buffer_size(4 * 1024 * 1024)
            .handshake(io)
            .await?;

        let driver = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // Wait for the server's initial SETTINGS frame advertising ENABLE_CONNECT_PROTOCOL.
        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while !send_request.is_extended_connect_protocol_enabled() {
            if Instant::now() >= wait_deadline {
                driver.abort();
                return Err(TransportError::HandshakeFailed(
                    "peer did not advertise RFC 8441 SETTINGS_ENABLE_CONNECT_PROTOCOL".into(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        let mut ready_req = send_request.ready().await?;
        let authority = if server_name.is_empty() {
            "localhost"
        } else {
            server_name
        };
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri(format!("https://{authority}/nsh/v1/capsule"))
            .header("capsule-protocol", "?1")
            .body(())?;
        req.extensions_mut()
            .insert(Protocol::from_static(NSH_CAPSULE_PROTOCOL));

        let (resp_fut, send_stream) = ready_req.send_request(req, false)?;
        let resp = resp_fut.await?;
        if resp.status() != StatusCode::OK {
            driver.abort();
            return Err(TransportError::HandshakeFailed(format!(
                "H2 Extended CONNECT rejected with HTTP {}",
                resp.status()
            )));
        }
        let recv_stream = resp.into_body();

        Ok(H2CapsuleCarrier::assemble(
            exporter,
            send_stream,
            recv_stream,
            pq_suite_id,
            kx_group,
            alpn,
            peer_addr,
            hs_us,
            driver.abort_handle(),
        ))
    }

    /// Connects to an H2 Capsule NSH server with an explicit connection timeout.
    pub async fn connect_with_timeout(
        addr: SocketAddr,
        server_name: &str,
        pinned_fp: Option<&str>,
        timeout: Duration,
    ) -> Result<H2CapsuleCarrier> {
        tokio::time::timeout(timeout, Self::connect(addr, server_name, pinned_fp))
            .await
            .map_err(|_| TransportError::Timeout(format!("H2/TCP connect to {addr} timed out")))?
    }

    /// Builds a reusable PQ-TLS-1.3 (`X25519MLKEM768`) [`TlsConnector`] advertising
    /// `ALPN = nsh-bulk/1` for dedicated TCP bulk streams.
    pub fn build_bulk_tls_connector(pinned_fp: Option<&str>) -> Result<TlsConnector> {
        let client_tls = build_client_tls_config(pinned_fp, vec![BULK_TCP_ALPN.to_vec()])?;
        Ok(TlsConnector::from(client_tls))
    }

    /// Connects a dedicated raw PQ-TLS-1.3 (`X25519MLKEM768`) TCP bulk stream (`ALPN = nsh-bulk/1`)
    /// using a pre-built [`TlsConnector`], authenticates with the 29-byte `header`, and configures
    /// high-BDP streaming buffers (256 KiB `BufReader`, 256 KiB `rustls` send buffer coalescing).
    pub async fn connect_bulk_stream_with_connector(
        connector: &TlsConnector,
        addr: SocketAddr,
        server_name: &str,
        header: &BulkStreamHeader,
        timeout: Duration,
    ) -> Result<BulkDataStream> {
        let fut = async {
            let tcp = TcpStream::connect(addr).await?;
            // Enable TCP_NODELAY during the 1-RTT PQ TLS 1.3 handshake + 29-byte header flush.
            tcp.set_nodelay(true)?;
            let peer_addr = tcp.peer_addr().unwrap_or(addr);
            let buffered_tcp = BufReader::with_capacity(BULK_TCP_READ_BUF_BYTES, tcp);

            let sni = ServerName::try_from(server_name.to_owned()).map_err(|e| {
                TransportError::HandshakeFailed(format!("invalid server name `{server_name}`: {e}"))
            })?;

            let mut tls_stream = connector.connect(sni, buffered_tcp).await?;
            {
                let conn = tls_stream.get_ref().1;
                let _ = verify_connection_pq(conn)?;
                if conn.alpn_protocol() != Some(BULK_TCP_ALPN) {
                    return Err(TransportError::HandshakeFailed(format!(
                        "bulk TCP server negotiated unexpected ALPN {:?}",
                        conn.alpn_protocol()
                            .map(|b| String::from_utf8_lossy(b).into_owned())
                    )));
                }
            }

            tls_stream
                .get_mut()
                .1
                .set_buffer_limit(Some(BULK_TLS_SEND_BUF_LIMIT));

            let wire = header.encode();
            tls_stream.write_all(&wire).await?;
            tls_stream.flush().await?;

            configure_tcp_bulk_streaming(tls_stream.get_ref().0.get_ref())?;

            Ok(BulkDataStream::from_tcp_client(*header, tls_stream, peer_addr))
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| {
                TransportError::Timeout(format!("PQ-TCP bulk stream connect to {addr} timed out"))
            })?
    }
}
