//! Unified high-throughput bulk transfer streams across native QUIC (`STREAM_TAG_BULK = 0x02`)
//! and dedicated raw PQ-TLS-1.3 (`X25519MLKEM768`) TCP streams (`ALPN = nsh-bulk/1`),
//! plus per-transfer QUIC `ConnectionStats` aggregation.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use quinn::{Connection, ConnectionStats, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc};

use crate::error::{Result, TransportError};

/// Wire stream tag identifying a raw dedicated bulk transfer stream (`0x02`).
pub const STREAM_TAG_BULK: u8 = 0x02;

/// Stream priority for dedicated QUIC bulk transfer streams (strictly below interactive PTY/control).
pub const BULK_STREAM_PRIORITY: i32 = -10;

/// Wire size in bytes of a [`BulkStreamHeader`] (`[0x02, transfer_id(8), stripe_idx(2), flags(2), token(16)]`).
pub const BULK_STREAM_HEADER_LEN: usize = 29;

/// ALPN identifier for dedicated raw PQ-TLS-1.3 TCP bulk transfer streams multiplexed on port 4434.
pub const BULK_TCP_ALPN: &[u8] = b"nsh-bulk/1";

/// `rustls` send buffer limit (256 KiB) enabling large `writev` TLS record coalescing on TCP bulk streams.
pub const BULK_TLS_SEND_BUF_LIMIT: usize = 256 * 1024;

/// `BufReader` capacity (256 KiB) batching `recv` syscalls underneath `tokio_rustls` on TCP bulk streams.
pub const BULK_TCP_READ_BUF_BYTES: usize = 256 * 1024;

/// Buffered TCP stream wrapper used beneath `tokio_rustls` for high-throughput bulk transfers.
pub type BulkTcpReader = BufReader<TcpStream>;

/// Bulk data plane transport selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BulkTransportKind {
    /// Raw QUIC bulk streams (`STREAM_TAG_BULK = 0x02`), optionally striped across parallel QUIC connections.
    Quic,
    /// Dedicated raw PQ-TLS-1.3 (`X25519MLKEM768`) TCP bulk streams (`ALPN = nsh-bulk/1`).
    PqTcp,
    /// Fallback multiplexed over L5.5 `Frame::FileSyncMsg` frames.
    L55Fallback,
}

impl BulkTransportKind {
    /// Canonical lowercase identifier for logs and telemetry.
    #[inline]
    pub const fn as_str(&self) -> &'static str {
        match self {
            BulkTransportKind::Quic => "quic",
            BulkTransportKind::PqTcp => "pq-tcp",
            BulkTransportKind::L55Fallback => "l55-fallback",
        }
    }
}

impl fmt::Display for BulkTransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configures an established TCP bulk stream for high-BDP throughput streaming.
///
/// Clears `TCP_NODELAY` (allowing kernel Nagle/TSO coalescing during bulk streaming) and
/// intentionally avoids `TCP_NOTSENT_LOWAT` and fixed `SO_SNDBUF`/`SO_RCVBUF` caps so OS TCP
/// autotuning scales freely across high-BDP links.
pub fn configure_tcp_bulk_streaming(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(false)
}

/// Fixed 29-byte big-endian header written at the start of every raw QUIC or PQ-TCP bulk stream.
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

enum BulkStreamIo {
    Quic {
        send: SendStream,
        recv: RecvStream,
        conn: Option<Connection>,
        _endpoint: Option<Endpoint>,
    },
    TcpClient {
        stream: Box<tokio_rustls::client::TlsStream<BulkTcpReader>>,
        peer_addr: SocketAddr,
    },
    TcpServer {
        stream: Box<tokio_rustls::server::TlsStream<BulkTcpReader>>,
        peer_addr: SocketAddr,
    },
}

/// Unified authenticated bulk transfer stream backed by either QUIC (`STREAM_TAG_BULK = 0x02`)
/// or a dedicated raw PQ-TLS-1.3 TCP stream (`ALPN = nsh-bulk/1`).
pub struct BulkDataStream {
    pub header: BulkStreamHeader,
    io: BulkStreamIo,
}

/// Backwards-compatible alias for [`BulkDataStream`].
pub type AcceptedBulkStream = BulkDataStream;

impl BulkDataStream {
    /// Constructs a [`BulkDataStream`] from a QUIC stream pair and optional dedicated connection guard.
    pub fn from_quic(
        header: BulkStreamHeader,
        send: SendStream,
        recv: RecvStream,
        conn: Option<Connection>,
        endpoint: Option<Endpoint>,
    ) -> Self {
        Self {
            header,
            io: BulkStreamIo::Quic {
                send,
                recv,
                conn,
                _endpoint: endpoint,
            },
        }
    }

    /// Wraps a raw bulk stream opened on an existing primary `QuicCarrier`.
    pub fn from_streams(header: BulkStreamHeader, send: SendStream, recv: RecvStream) -> Self {
        Self::from_quic(header, send, recv, None, None)
    }

    /// Wraps an authenticated client-side PQ-TLS-1.3 TCP bulk stream (`ALPN = nsh-bulk/1`).
    pub fn from_tcp_client(
        header: BulkStreamHeader,
        stream: tokio_rustls::client::TlsStream<BulkTcpReader>,
        peer_addr: SocketAddr,
    ) -> Self {
        Self {
            header,
            io: BulkStreamIo::TcpClient {
                stream: Box::new(stream),
                peer_addr,
            },
        }
    }

    /// Wraps an authenticated server-side PQ-TLS-1.3 TCP bulk stream (`ALPN = nsh-bulk/1`).
    pub fn from_tcp_server(
        header: BulkStreamHeader,
        stream: tokio_rustls::server::TlsStream<BulkTcpReader>,
        peer_addr: SocketAddr,
    ) -> Self {
        Self {
            header,
            io: BulkStreamIo::TcpServer {
                stream: Box::new(stream),
                peer_addr,
            },
        }
    }

    /// Returns the underlying bulk transport kind (`Quic` or `PqTcp`).
    #[inline]
    pub fn transport_kind(&self) -> BulkTransportKind {
        match &self.io {
            BulkStreamIo::Quic { .. } => BulkTransportKind::Quic,
            BulkStreamIo::TcpClient { .. } | BulkStreamIo::TcpServer { .. } => {
                BulkTransportKind::PqTcp
            }
        }
    }

    /// Returns the dedicated QUIC [`Connection`] owned by this bulk stream, if any.
    #[inline]
    pub fn dedicated_connection(&self) -> Option<&Connection> {
        match &self.io {
            BulkStreamIo::Quic { conn, .. } => conn.as_ref(),
            BulkStreamIo::TcpClient { .. } | BulkStreamIo::TcpServer { .. } => None,
        }
    }

    /// Returns [`ConnectionStats`] ONLY when this stream owns a dedicated QUIC connection
    /// (avoiding double-counting the session's primary QUIC connection).
    #[inline]
    pub fn quic_connection_stats(&self) -> Option<ConnectionStats> {
        self.dedicated_connection().map(Connection::stats)
    }

    /// Writes a zero-copy [`Bytes`] chunk onto the underlying bulk stream.
    pub async fn write_chunk(&mut self, data: Bytes) -> Result<()> {
        match &mut self.io {
            BulkStreamIo::Quic { send, .. } => {
                send.write_chunk(data).await?;
                Ok(())
            }
            BulkStreamIo::TcpClient { stream, .. } => {
                stream.write_all(&data).await?;
                Ok(())
            }
            BulkStreamIo::TcpServer { stream, .. } => {
                stream.write_all(&data).await?;
                Ok(())
            }
        }
    }

    /// Writes an entire byte slice onto the underlying bulk stream.
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        match &mut self.io {
            BulkStreamIo::Quic { send, .. } => {
                send.write_all(buf).await?;
                Ok(())
            }
            BulkStreamIo::TcpClient { stream, .. } => {
                stream.write_all(buf).await?;
                Ok(())
            }
            BulkStreamIo::TcpServer { stream, .. } => {
                stream.write_all(buf).await?;
                Ok(())
            }
        }
    }

    /// Reads the exact number of bytes required to fill `buf`.
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        match &mut self.io {
            BulkStreamIo::Quic { recv, .. } => recv.read_exact(buf).await.map_err(|e| match e {
                quinn::ReadExactError::FinishedEarly(_) => TransportError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "QUIC bulk stream finished early",
                )),
                quinn::ReadExactError::ReadError(err) => TransportError::QuicRead(err),
            }),
            BulkStreamIo::TcpClient { stream, .. } => {
                stream.read_exact(buf).await?;
                Ok(())
            }
            BulkStreamIo::TcpServer { stream, .. } => {
                stream.read_exact(buf).await?;
                Ok(())
            }
        }
    }

    /// Writes an optional trailing `sentinel` (e.g., end-of-stripe marker) and cleanly finishes
    /// the outbound direction of the stream.
    ///
    /// On TCP bulk streams, re-enables `TCP_NODELAY = true` before sending the final sentinel,
    /// flushes TLS buffers, and shuts down the write half so the peer observes EOF immediately.
    pub async fn finish_with_sentinel(&mut self, sentinel: &[u8]) -> Result<()> {
        match &mut self.io {
            BulkStreamIo::Quic { send, .. } => {
                if !sentinel.is_empty() {
                    send.write_chunk(Bytes::copy_from_slice(sentinel)).await?;
                }
                send.finish().map_err(|_| TransportError::Closed)?;
                Ok(())
            }
            BulkStreamIo::TcpClient { stream, .. } => {
                let _ = stream.get_ref().0.get_ref().set_nodelay(true);
                if !sentinel.is_empty() {
                    stream.write_all(sentinel).await?;
                }
                stream.flush().await?;
                stream.shutdown().await?;
                Ok(())
            }
            BulkStreamIo::TcpServer { stream, .. } => {
                let _ = stream.get_ref().0.get_ref().set_nodelay(true);
                if !sentinel.is_empty() {
                    stream.write_all(sentinel).await?;
                }
                stream.flush().await?;
                stream.shutdown().await?;
                Ok(())
            }
        }
    }

    /// Finishes/flushes the send direction after writing the stream header (used by download
    /// receivers that only send the header and then read payload bytes).
    pub async fn half_close_send_after_header(&mut self) -> Result<()> {
        match &mut self.io {
            BulkStreamIo::Quic { send, .. } => {
                send.finish().map_err(|_| TransportError::Closed)?;
                Ok(())
            }
            BulkStreamIo::TcpClient { stream, .. } => {
                stream.flush().await?;
                Ok(())
            }
            BulkStreamIo::TcpServer { stream, .. } => {
                stream.flush().await?;
                Ok(())
            }
        }
    }

    /// Consumes this handle and returns the underlying raw QUIC `(SendStream, RecvStream)` pair,
    /// or [`TransportError::InvalidState`] if backed by TCP.
    pub fn into_quic_parts(self) -> Result<(SendStream, RecvStream)> {
        match self.io {
            BulkStreamIo::Quic { send, recv, .. } => Ok((send, recv)),
            BulkStreamIo::TcpClient { .. } | BulkStreamIo::TcpServer { .. } => {
                Err(TransportError::InvalidState(
                    "into_quic_parts called on non-QUIC bulk stream".into(),
                ))
            }
        }
    }
}

impl fmt::Debug for BulkDataStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("BulkDataStream");
        ds.field("header", &self.header)
            .field("transport", &self.transport_kind());
        match &self.io {
            BulkStreamIo::Quic { conn, .. } => {
                ds.field("dedicated", &conn.is_some());
            }
            BulkStreamIo::TcpClient { peer_addr, .. }
            | BulkStreamIo::TcpServer { peer_addr, .. } => {
                ds.field("peer_addr", peer_addr);
            }
        }
        ds.finish()
    }
}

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

type BulkHubMap = HashMap<u64, ([u8; 16], mpsc::Sender<BulkDataStream>)>;

/// Server-wide registry routing authenticated raw bulk streams arriving over:
/// - a session's primary QUIC connection (`STREAM_TAG_BULK = 0x02`),
/// - dedicated parallel bulk QUIC connections (`STREAM_TAG_BULK = 0x02`), or
/// - dedicated raw PQ-TLS-1.3 TCP bulk streams (`ALPN = nsh-bulk/1`) on port 4434.
#[derive(Clone, Default)]
pub struct BulkTransferHub {
    inner: Arc<Mutex<BulkHubMap>>,
}

impl fmt::Debug for BulkTransferHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

    /// Registers an expected `(transfer_id, stream_token)` pair and returns a channel yielding
    /// authenticated incoming [`BulkDataStream`]s.
    pub async fn register(
        &self,
        transfer_id: u64,
        stream_token: [u8; 16],
    ) -> mpsc::Receiver<BulkDataStream> {
        let (tx, rx) = mpsc::channel::<BulkDataStream>(64);
        let mut guard = self.inner.lock().await;
        guard.insert(transfer_id, (stream_token, tx));
        rx
    }

    /// Unregisters `transfer_id` so subsequent bulk streams for it are rejected.
    pub async fn unregister(&self, transfer_id: u64) {
        let mut guard = self.inner.lock().await;
        guard.remove(&transfer_id);
    }

    /// Verifies `header` in constant time against registered transfers and dispatches a QUIC bulk stream.
    ///
    /// Returns `Ok(())` on successful dispatch, or `Err((send, recv))` if unauthorized or closed.
    pub(crate) async fn dispatch_quic(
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
        let accepted = BulkDataStream::from_quic(header, send, recv, conn_guard, None);
        match tx.send(accepted).await {
            Ok(()) => Ok(()),
            Err(send_err) => match send_err.0.io {
                BulkStreamIo::Quic { send, recv, .. } => Err((send, recv)),
                _ => unreachable!("dispatched QUIC stream must hold QUIC IO"),
            },
        }
    }

    /// Verifies `header` in constant time against registered transfers and dispatches a PQ-TLS-1.3
    /// TCP bulk stream (`ALPN = nsh-bulk/1`).
    ///
    /// On token mismatch, unregistered `transfer_id`, or closed receiver, immediately drops
    /// `tls_stream` and returns `Err(())`.
    pub(crate) async fn dispatch_tcp(
        &self,
        header: BulkStreamHeader,
        tls_stream: tokio_rustls::server::TlsStream<BulkTcpReader>,
        peer_addr: SocketAddr,
    ) -> std::result::Result<(), ()> {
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
            drop(tls_stream);
            return Err(());
        };
        let accepted = BulkDataStream::from_tcp_server(header, tls_stream, peer_addr);
        tx.send(accepted).await.map_err(|_| ())
    }
}

/// Aggregated per-transfer QUIC transport diagnostics across the primary connection delta and
/// any dedicated parallel bulk connections.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct QuicConnStatsAgg {
    pub quic_connections: usize,
    pub udp_tx_ios: u64,
    pub udp_tx_datagrams: u64,
    pub udp_tx_bytes: u64,
    pub avg_tx_batch: f64,
    pub udp_rx_ios: u64,
    pub udp_rx_datagrams: u64,
    pub udp_rx_bytes: u64,
    pub avg_rx_batch: f64,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub loss_pct: f64,
    pub congestion_events: u64,
    pub cwnd_bytes: u64,
    pub rtt_ms: f64,
    pub min_rtt_ms: f64,
    pub current_mtu: u16,
}

impl QuicConnStatsAgg {
    /// Aggregates per-transfer QUIC metrics from an optional primary connection before/after
    /// snapshot pair plus any dedicated parallel bulk connection snapshots.
    pub fn from_primary_delta_and_dedicated(
        primary_before: Option<ConnectionStats>,
        primary_after: Option<ConnectionStats>,
        dedicated: &[ConnectionStats],
    ) -> Self {
        let mut agg = Self::default();
        let mut rtt_sum_ms = 0.0_f64;
        let mut rtt_count = 0usize;
        let mut min_rtt_ms: Option<f64> = None;

        let mut record_path_gauges = |s: &ConnectionStats| {
            agg.cwnd_bytes = agg.cwnd_bytes.saturating_add(s.path.cwnd);
            let rtt = s.path.rtt.as_secs_f64() * 1000.0;
            if rtt > 0.0 {
                rtt_sum_ms += rtt;
                rtt_count += 1;
            }
            let mrtt = s.path.min_rtt.as_secs_f64() * 1000.0;
            if mrtt > 0.0 {
                min_rtt_ms = Some(match min_rtt_ms {
                    Some(prev) => prev.min(mrtt),
                    None => mrtt,
                });
            }
            if s.path.current_mtu > 0 {
                agg.current_mtu = if agg.current_mtu == 0 {
                    s.path.current_mtu
                } else {
                    agg.current_mtu.min(s.path.current_mtu)
                };
            }
        };

        if let Some(after) = primary_after {
            agg.quic_connections += 1;
            if let Some(before) = primary_before {
                agg.udp_tx_ios = agg
                    .udp_tx_ios
                    .saturating_add(after.udp_tx.ios.saturating_sub(before.udp_tx.ios));
                agg.udp_tx_datagrams = agg.udp_tx_datagrams.saturating_add(
                    after.udp_tx.datagrams.saturating_sub(before.udp_tx.datagrams),
                );
                agg.udp_tx_bytes = agg
                    .udp_tx_bytes
                    .saturating_add(after.udp_tx.bytes.saturating_sub(before.udp_tx.bytes));
                agg.udp_rx_ios = agg
                    .udp_rx_ios
                    .saturating_add(after.udp_rx.ios.saturating_sub(before.udp_rx.ios));
                agg.udp_rx_datagrams = agg.udp_rx_datagrams.saturating_add(
                    after.udp_rx.datagrams.saturating_sub(before.udp_rx.datagrams),
                );
                agg.udp_rx_bytes = agg
                    .udp_rx_bytes
                    .saturating_add(after.udp_rx.bytes.saturating_sub(before.udp_rx.bytes));
                agg.sent_packets = agg.sent_packets.saturating_add(
                    after
                        .path
                        .sent_packets
                        .saturating_sub(before.path.sent_packets),
                );
                agg.lost_packets = agg.lost_packets.saturating_add(
                    after
                        .path
                        .lost_packets
                        .saturating_sub(before.path.lost_packets),
                );
                agg.lost_bytes = agg
                    .lost_bytes
                    .saturating_add(after.path.lost_bytes.saturating_sub(before.path.lost_bytes));
                agg.congestion_events = agg.congestion_events.saturating_add(
                    after
                        .path
                        .congestion_events
                        .saturating_sub(before.path.congestion_events),
                );
            } else {
                agg.udp_tx_ios = agg.udp_tx_ios.saturating_add(after.udp_tx.ios);
                agg.udp_tx_datagrams = agg.udp_tx_datagrams.saturating_add(after.udp_tx.datagrams);
                agg.udp_tx_bytes = agg.udp_tx_bytes.saturating_add(after.udp_tx.bytes);
                agg.udp_rx_ios = agg.udp_rx_ios.saturating_add(after.udp_rx.ios);
                agg.udp_rx_datagrams = agg.udp_rx_datagrams.saturating_add(after.udp_rx.datagrams);
                agg.udp_rx_bytes = agg.udp_rx_bytes.saturating_add(after.udp_rx.bytes);
                agg.sent_packets = agg.sent_packets.saturating_add(after.path.sent_packets);
                agg.lost_packets = agg.lost_packets.saturating_add(after.path.lost_packets);
                agg.lost_bytes = agg.lost_bytes.saturating_add(after.path.lost_bytes);
                agg.congestion_events = agg
                    .congestion_events
                    .saturating_add(after.path.congestion_events);
            }
            record_path_gauges(&after);
        }

        for s in dedicated {
            agg.quic_connections += 1;
            agg.udp_tx_ios = agg.udp_tx_ios.saturating_add(s.udp_tx.ios);
            agg.udp_tx_datagrams = agg.udp_tx_datagrams.saturating_add(s.udp_tx.datagrams);
            agg.udp_tx_bytes = agg.udp_tx_bytes.saturating_add(s.udp_tx.bytes);
            agg.udp_rx_ios = agg.udp_rx_ios.saturating_add(s.udp_rx.ios);
            agg.udp_rx_datagrams = agg.udp_rx_datagrams.saturating_add(s.udp_rx.datagrams);
            agg.udp_rx_bytes = agg.udp_rx_bytes.saturating_add(s.udp_rx.bytes);
            agg.sent_packets = agg.sent_packets.saturating_add(s.path.sent_packets);
            agg.lost_packets = agg.lost_packets.saturating_add(s.path.lost_packets);
            agg.lost_bytes = agg.lost_bytes.saturating_add(s.path.lost_bytes);
            agg.congestion_events = agg
                .congestion_events
                .saturating_add(s.path.congestion_events);
            record_path_gauges(s);
        }

        agg.avg_tx_batch = if agg.udp_tx_ios > 0 {
            agg.udp_tx_datagrams as f64 / agg.udp_tx_ios as f64
        } else {
            0.0
        };
        agg.avg_rx_batch = if agg.udp_rx_ios > 0 {
            agg.udp_rx_datagrams as f64 / agg.udp_rx_ios as f64
        } else {
            0.0
        };
        agg.loss_pct = if agg.sent_packets > 0 {
            (agg.lost_packets as f64 / agg.sent_packets as f64) * 100.0
        } else {
            0.0
        };
        agg.rtt_ms = if rtt_count > 0 {
            rtt_sum_ms / rtt_count as f64
        } else {
            0.0
        };
        agg.min_rtt_ms = min_rtt_ms.unwrap_or(0.0);

        agg
    }
}
