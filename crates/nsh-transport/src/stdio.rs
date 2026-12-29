//! Carrier P3: Framed Stdio Carrier for Day-0 SSH-2.0 unprivileged bootstrap and
//! OpenSSH `Subsystem nsh` pipes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use nsh_proto::{Frame, QosScheduler, QosTier, SchedulerConfig, VARINT_MAX};

const STDIO_DATAGRAM_FLOW_ID: u64 = VARINT_MAX;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::carrier::{CarrierKind, CarrierMetrics, SecretBytes32, default_frame_tier};
use crate::error::{Result, TransportError};

struct OutboundStdioCmd {
    channel_id: Option<u64>,
    tier: QosTier,
    encoded: Bytes,
    ack: oneshot::Sender<Result<()>>,
}

struct StdioCarrierInner {
    tx: mpsc::Sender<OutboundStdioCmd>,
    frame_rx: Mutex<mpsc::Receiver<Result<Frame>>>,
    dgram_rx: Mutex<mpsc::Receiver<Result<Bytes>>>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
}

/// Framed carrier wrapping any `AsyncRead` + `AsyncWrite` pair (such as stdin/stdout,
/// `tokio::io::DuplexStream`, or an OpenSSH subprocess pipe) carrying self-delimiting
/// length-prefixed `nsh_proto::Frame`s.
#[derive(Clone)]
pub struct StdioCarrier {
    inner: Arc<StdioCarrierInner>,
}

impl std::fmt::Debug for StdioCarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StdioCarrier")
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl StdioCarrier {
    /// Creates a framed carrier over arbitrary async reader and writer halves.
    pub fn new<R, W>(reader: R, writer: W) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let bytes_recv = Arc::new(AtomicU64::new(0));
        let closed = Arc::new(AtomicBool::new(false));

        let (cmd_tx, cmd_rx) = mpsc::channel::<OutboundStdioCmd>(256);
        let (frame_tx, frame_rx) = mpsc::channel::<Result<Frame>>(256);
        let (dgram_tx, dgram_rx) = mpsc::channel::<Result<Bytes>>(256);

        tokio::spawn(stdio_writer_task(
            writer,
            cmd_rx,
            Arc::clone(&bytes_sent),
            Arc::clone(&closed),
        ));
        tokio::spawn(stdio_reader_task(
            reader,
            frame_tx,
            dgram_tx,
            Arc::clone(&bytes_recv),
            Arc::clone(&closed),
        ));

        Self {
            inner: Arc::new(StdioCarrierInner {
                tx: cmd_tx,
                frame_rx: Mutex::new(frame_rx),
                dgram_rx: Mutex::new(dgram_rx),
                bytes_sent,
                bytes_recv,
                closed,
            }),
        }
    }

    /// Creates a framed carrier from a single bidirectional stream (`tokio::io::DuplexStream`,
    /// Unix domain socket, pipe, etc.).
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (r, w) = tokio::io::split(stream);
        Self::new(r, w)
    }

    /// Creates a framed carrier directly bound to this process's `stdin` and `stdout`
    /// (for OpenSSH `Subsystem nsh` or `ssh host nsh-agent --stdio`).
    pub fn from_stdio() -> Self {
        Self::new(tokio::io::stdin(), tokio::io::stdout())
    }

    /// Returns `true` if the underlying pipe has closed.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed)
    }

    /// Sends an NSH frame using its default QoS tier.
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        let tier = default_frame_tier(&frame);
        self.send_frame_with_tier(frame, tier).await
    }

    /// Sends an NSH frame at an explicit QoS tier.
    pub async fn send_frame_with_tier(&self, frame: Frame, tier: QosTier) -> Result<()> {
        if self.is_closed() {
            return Err(TransportError::Closed);
        }
        let encoded = frame.encode_to_bytes()?;
        let (ack_tx, ack_rx) = oneshot::channel();
        let cmd = OutboundStdioCmd {
            channel_id: frame.channel_id(),
            tier,
            encoded,
            ack: ack_tx,
        };
        self.inner
            .tx
            .send(cmd)
            .await
            .map_err(|_| TransportError::Closed)?;
        ack_rx.await.map_err(|_| TransportError::Closed)?
    }

    /// Receives the next NSH frame from the pipe.
    pub async fn recv_frame(&self) -> Result<Frame> {
        let mut rx = self.inner.frame_rx.lock().await;
        match rx.recv().await {
            Some(res) => res,
            None => Err(TransportError::Closed),
        }
    }

    /// Sends a datagram encapsulated as `Frame::UdpDatagram { flow_id: VARINT_MAX, payload }`
    /// over the reliable stdio pipe.
    pub async fn send_datagram(&self, payload: Bytes) -> Result<()> {
        self.send_frame_with_tier(
            Frame::UdpDatagram {
                flow_id: STDIO_DATAGRAM_FLOW_ID,
                payload,
            },
            QosTier::Tier0Control,
        )
        .await
    }

    /// Receives the next encapsulated datagram from the stdio pipe.
    pub async fn recv_datagram(&self) -> Result<Bytes> {
        let mut rx = self.inner.dgram_rx.lock().await;
        match rx.recv().await {
            Some(res) => res,
            None => Err(TransportError::Closed),
        }
    }

    /// Stdio carriers ride over an external SSH-2.0 pipe and do not terminate TLS 1.3 directly.
    pub fn export_session_resume_secret(&self, _session_id: &[u8; 16]) -> Result<SecretBytes32> {
        Err(TransportError::ExporterFailed(
            "stdio carrier does not terminate TLS 1.3".into(),
        ))
    }

    /// Stdio carriers ride over an external SSH-2.0 pipe and do not terminate TLS 1.3 directly.
    pub fn export_carrier_secret(&self, _session_id: &[u8; 16]) -> Result<SecretBytes32> {
        Err(TransportError::ExporterFailed(
            "stdio carrier does not terminate TLS 1.3".into(),
        ))
    }

    /// Returns a live [`CarrierMetrics`] snapshot for this stdio carrier.
    pub fn metrics(&self) -> CarrierMetrics {
        CarrierMetrics {
            kind: CarrierKind::Stdio,
            rtt_ms: 0.0,
            loss_rate: 0.0,
            bytes_sent: self.inner.bytes_sent.load(Ordering::Relaxed),
            bytes_recv: self.inner.bytes_recv.load(Ordering::Relaxed),
            pq_suite_id: 0,
            kx_group: "ssh-stdio".to_owned(),
            alpn: "stdio".to_owned(),
        }
    }

    /// Marks the stdio carrier closed.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Relaxed);
    }
}

async fn stdio_writer_task<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut cmd_rx: mpsc::Receiver<OutboundStdioCmd>,
    bytes_sent: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
) {
    let mut scheduler: QosScheduler<(Bytes, oneshot::Sender<Result<()>>)> =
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
        match writer.write_all(&encoded).await {
            Ok(()) => {
                if let Err(err) = writer.flush().await {
                    closed.store(true, Ordering::Relaxed);
                    let _ = ack.send(Err(TransportError::Io(err)));
                    break;
                }
                bytes_sent.fetch_add(len, Ordering::Relaxed);
                let _ = ack.send(Ok(()));
            }
            Err(err) => {
                closed.store(true, Ordering::Relaxed);
                let _ = ack.send(Err(TransportError::Io(err)));
                break;
            }
        }
    }

    let _ = writer.shutdown().await;
}

async fn stdio_reader_task<R: AsyncRead + Unpin>(
    mut reader: R,
    frame_tx: mpsc::Sender<Result<Frame>>,
    dgram_tx: mpsc::Sender<Result<Bytes>>,
    bytes_recv: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
) {
    let mut buf = BytesMut::with_capacity(8192);
    let mut chunk = vec![0u8; 16 * 1024];

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => {
                closed.store(true, Ordering::Relaxed);
                let _ = frame_tx.send(Err(TransportError::Closed)).await;
                let _ = dgram_tx.send(Err(TransportError::Closed)).await;
                return;
            }
            Ok(n) => {
                bytes_recv.fetch_add(n as u64, Ordering::Relaxed);
                buf.extend_from_slice(&chunk[..n]);
                loop {
                    match Frame::try_decode(&mut buf) {
                        Ok(Some(Frame::UdpDatagram {
                            flow_id: STDIO_DATAGRAM_FLOW_ID,
                            payload,
                        })) => {
                            if dgram_tx.send(Ok(payload)).await.is_err() {
                                return;
                            }
                        }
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
            Err(err) => {
                closed.store(true, Ordering::Relaxed);
                let _ = frame_tx.send(Err(TransportError::Io(err))).await;
                return;
            }
        }
    }
}
