//! Unified carrier-agnostic transport abstraction over QUIC, HTTP/2 Extended CONNECT
//! Capsules, and framed Stdio pipes.

use std::fmt;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::atomic::{Ordering, compiler_fence};

use bytes::Bytes;
use nsh_proto::{Frame, QosTier};

use crate::error::Result;
use crate::h2_capsule::H2CapsuleCarrier;
use crate::quic::QuicCarrier;
use crate::stdio::StdioCarrier;

/// Fixed 32-byte cryptographic secret that scrubs its contents on drop.
///
/// Implements `Deref<Target = [u8; 32]>` and `AsRef<[u8]>` so it can be passed directly to
/// `nsh_crypto::compute_carrier_binding_mac` and `verify_carrier_binding_mac`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes32([u8; 32]);

impl SecretBytes32 {
    /// Construct a new secret container from raw 32-byte key material.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 32-byte array.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for SecretBytes32 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl Deref for SecretBytes32 {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for SecretBytes32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; 32]> for SecretBytes32 {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes32([REDACTED])")
    }
}

impl Drop for SecretBytes32 {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Active L4/L7 transport carrier variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CarrierKind {
    /// Carrier P0: Native QUIC + TLS 1.3 `X25519MLKEM768` + RFC 9221 Datagrams.
    Quic,
    /// Carrier P1: HTTP/2 Extended CONNECT (`nsh-capsule`) + TLS 1.3 `X25519MLKEM768` + RFC 9297 Capsules.
    H2Tcp,
    /// Carrier P3: Framed Stdio pipe for Day-0 SSH-2.0 unprivileged bootstrap.
    Stdio,
}

impl CarrierKind {
    /// Canonical lowercase identifier for telemetry and diagnostics.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            CarrierKind::Quic => "quic",
            CarrierKind::H2Tcp => "h2-tcp",
            CarrierKind::Stdio => "stdio",
        }
    }
}

impl fmt::Display for CarrierKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Live per-carrier telemetry snapshot used by `nsh doctor` and grayhole migration.
#[derive(Debug, Clone, PartialEq)]
pub struct CarrierMetrics {
    pub kind: CarrierKind,
    pub rtt_ms: f64,
    pub loss_rate: f64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub pq_suite_id: u16,
    pub kx_group: String,
    pub alpn: String,
}

/// Default QoS tier assignment for an NSH L5.5 wire [`Frame`].
#[inline]
pub fn default_frame_tier(frame: &Frame) -> QosTier {
    match frame {
        Frame::SessionInit { .. }
        | Frame::CarrierAttach { .. }
        | Frame::CarrierAttachOk { .. }
        | Frame::CarrierDrain { .. }
        | Frame::ChannelAck { .. }
        | Frame::PtySignal { .. }
        | Frame::KeystrokeShadow { .. }
        | Frame::ChannelPriority { .. }
        | Frame::RekeyInit { .. }
        | Frame::RekeyResp { .. }
        | Frame::DoctorPing { .. }
        | Frame::DoctorPong { .. }
        | Frame::ErrorFrame { .. } => QosTier::Tier0Control,
        Frame::ChannelOpen { qos_tier, .. } => *qos_tier,
        Frame::ChannelData { .. }
        | Frame::ChannelClose { .. }
        | Frame::PtyStateFrame { .. }
        | Frame::PtyCoalescedSnapshot { .. } => QosTier::Tier1InteractivePty,
        Frame::UdpDatagram { .. } => QosTier::Tier3Forward,
        Frame::ShadowIndexDelta { .. } | Frame::FileSyncMsg { .. } => QosTier::Tier5Background,
    }
}

/// Returns `true` if `frame` should use the dedicated high-priority OOB control stream on QUIC
/// to bypass any bulk stream head-of-line blocking while preserving `SessionInit`/`CarrierAttach`
/// ordering relative to `ChannelOpen`/`ChannelData` on the primary stream.
#[inline]
pub(crate) fn is_oob_control_frame(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::DoctorPing { .. }
            | Frame::DoctorPong { .. }
            | Frame::PtySignal { .. }
            | Frame::PtyStateFrame { .. }
            | Frame::PtyCoalescedSnapshot { .. }
            | Frame::ChannelAck { .. }
            | Frame::CarrierDrain { .. }
            | Frame::ChannelPriority { .. }
    )
}

/// Unified carrier connection enum wrapping all three real NSH transport carriers.
///
/// Cloning a `CarrierConnection` is cheap (internal `Arc` handles) and all methods operate via
/// `&self`, allowing concurrent readers, writers, and health-monitor probes.
#[derive(Clone)]
pub enum CarrierConnection {
    Quic(QuicCarrier),
    H2Tcp(H2CapsuleCarrier),
    Stdio(StdioCarrier),
}

impl fmt::Debug for CarrierConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierConnection")
            .field("kind", &self.kind())
            .field("peer_addr", &self.peer_addr())
            .finish()
    }
}

impl From<QuicCarrier> for CarrierConnection {
    fn from(c: QuicCarrier) -> Self {
        CarrierConnection::Quic(c)
    }
}

impl From<H2CapsuleCarrier> for CarrierConnection {
    fn from(c: H2CapsuleCarrier) -> Self {
        CarrierConnection::H2Tcp(c)
    }
}

impl From<StdioCarrier> for CarrierConnection {
    fn from(c: StdioCarrier) -> Self {
        CarrierConnection::Stdio(c)
    }
}

impl CarrierConnection {
    /// Returns the carrier kind (`Quic`, `H2Tcp`, or `Stdio`).
    #[inline]
    pub fn kind(&self) -> CarrierKind {
        match self {
            CarrierConnection::Quic(_) => CarrierKind::Quic,
            CarrierConnection::H2Tcp(_) => CarrierKind::H2Tcp,
            CarrierConnection::Stdio(_) => CarrierKind::Stdio,
        }
    }

    /// Returns the remote socket address for network carriers (`None` for `Stdio`).
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            CarrierConnection::Quic(c) => Some(c.peer_addr()),
            CarrierConnection::H2Tcp(c) => Some(c.peer_addr()),
            CarrierConnection::Stdio(_) => None,
        }
    }

    /// Returns `true` if this carrier has been closed.
    pub fn is_closed(&self) -> bool {
        match self {
            CarrierConnection::Quic(c) => c.is_closed(),
            CarrierConnection::H2Tcp(c) => c.is_closed(),
            CarrierConnection::Stdio(c) => c.is_closed(),
        }
    }

    /// Sends an NSH L5.5 frame using its default QoS tier (prioritized via `QosScheduler`).
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        let tier = default_frame_tier(&frame);
        self.send_frame_with_tier(frame, tier).await
    }

    /// Sends an NSH L5.5 frame at an explicit [`QosTier`].
    pub async fn send_frame_with_tier(&self, frame: Frame, tier: QosTier) -> Result<()> {
        match self {
            CarrierConnection::Quic(c) => c.send_frame_with_tier(frame, tier).await,
            CarrierConnection::H2Tcp(c) => c.send_frame_with_tier(frame, tier).await,
            CarrierConnection::Stdio(c) => c.send_frame_with_tier(frame, tier).await,
        }
    }

    /// Pipelined frame send (queues into stream writer without per-frame `oneshot` wait on
    /// QUIC and H2/TCP carriers).
    pub async fn send_frame_pipelined(&self, frame: Frame, tier: QosTier) -> Result<()> {
        match self {
            CarrierConnection::Quic(c) => c.send_frame_pipelined(frame, tier).await,
            CarrierConnection::H2Tcp(c) => c.send_frame_pipelined(frame, tier).await,
            CarrierConnection::Stdio(c) => c.send_frame_with_tier(frame, tier).await,
        }
    }

    /// Returns a reference to the underlying [`QuicCarrier`] if this connection is QUIC.
    #[inline]
    pub fn as_quic(&self) -> Option<&QuicCarrier> {
        match self {
            CarrierConnection::Quic(c) => Some(c),
            _ => None,
        }
    }

    /// Returns raw `(sent_packets, lost_packets)` path counters for QUIC connections, or `(0, 0)`
    /// for non-QUIC carriers.
    #[inline]
    pub fn path_packet_counts(&self) -> (u64, u64) {
        match self {
            CarrierConnection::Quic(c) => c.path_packet_counts(),
            _ => (0, 0),
        }
    }

    /// Receives the next NSH L5.5 frame from this carrier.
    pub async fn recv_frame(&self) -> Result<Frame> {
        match self {
            CarrierConnection::Quic(c) => c.recv_frame().await,
            CarrierConnection::H2Tcp(c) => c.recv_frame().await,
            CarrierConnection::Stdio(c) => c.recv_frame().await,
        }
    }

    /// Sends an unreliable datagram (native RFC 9221 QUIC datagram on `Quic`, or
    /// RFC 9297 `Capsule::datagram` on `H2Tcp`, or `Frame::UdpDatagram` on `Stdio`).
    pub async fn send_datagram(&self, payload: Bytes) -> Result<()> {
        match self {
            CarrierConnection::Quic(c) => c.send_datagram(payload).await,
            CarrierConnection::H2Tcp(c) => c.send_datagram(payload).await,
            CarrierConnection::Stdio(c) => c.send_datagram(payload).await,
        }
    }

    /// Receives the next unreliable datagram from this carrier.
    pub async fn recv_datagram(&self) -> Result<Bytes> {
        match self {
            CarrierConnection::Quic(c) => c.recv_datagram().await,
            CarrierConnection::H2Tcp(c) => c.recv_datagram().await,
            CarrierConnection::Stdio(c) => c.recv_datagram().await,
        }
    }

    /// Exports the 32-byte durable session resumption secret via RFC 8446 §7.5
    /// `TLS-Exporter("EXPORTER-nsh-session-v1", session_id, 32)`.
    pub fn export_session_resume_secret(&self, session_id: &[u8; 16]) -> Result<SecretBytes32> {
        match self {
            CarrierConnection::Quic(c) => c.export_session_resume_secret(session_id),
            CarrierConnection::H2Tcp(c) => c.export_session_resume_secret(session_id),
            CarrierConnection::Stdio(c) => c.export_session_resume_secret(session_id),
        }
    }

    /// Exports the 32-byte carrier binding secret via RFC 8446 §7.5
    /// `TLS-Exporter("EXPORTER-nsh-carrier-v1", session_id, 32)`.
    pub fn export_carrier_secret(&self, session_id: &[u8; 16]) -> Result<SecretBytes32> {
        match self {
            CarrierConnection::Quic(c) => c.export_carrier_secret(session_id),
            CarrierConnection::H2Tcp(c) => c.export_carrier_secret(session_id),
            CarrierConnection::Stdio(c) => c.export_carrier_secret(session_id),
        }
    }

    /// Updates observed application-level RTT (used on H2/TCP where kernel RTT isn't exposed by h2).
    pub fn record_observed_rtt_ms(&self, rtt_ms: f64) {
        if let CarrierConnection::H2Tcp(c) = self {
            c.record_observed_rtt_ms(rtt_ms);
        }
    }

    /// Returns a live [`CarrierMetrics`] snapshot for this connection.
    pub fn metrics(&self) -> CarrierMetrics {
        match self {
            CarrierConnection::Quic(c) => c.metrics(),
            CarrierConnection::H2Tcp(c) => c.metrics(),
            CarrierConnection::Stdio(c) => c.metrics(),
        }
    }

    /// Gracefully closes this carrier and terminates background I/O tasks.
    pub fn close(&self) {
        match self {
            CarrierConnection::Quic(c) => c.close(),
            CarrierConnection::H2Tcp(c) => c.close(),
            CarrierConnection::Stdio(c) => c.close(),
        }
    }
}
