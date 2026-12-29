//! L5.5 Logical Session Layer: carrier epoch tracking, bounded per-channel replay ring buffers,
//! zero-mutation 0-RTT validation, and `KeystrokeShadow` deduplication.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;

use crate::error::{ProtocolError, Result};
use crate::frame::{ChannelKind, Frame};
use crate::scheduler::QosTier;

/// Default bounded replay ring buffer size for PTY/interactive channels (512 KiB).
pub const DEFAULT_PTY_REPLAY_CAPACITY: usize = 512 * 1024;

/// Default bounded replay ring buffer size for bulk/forwarding channels (2 MiB).
pub const DEFAULT_BULK_REPLAY_CAPACITY: usize = 2 * 1024 * 1024;

/// Validates that `frame` obeys the strict NSH 0-RTT zero-mutation invariant (§3.3).
///
/// Only `CarrierAttach` and `DoctorPing` are permitted in 0-RTT early data; any other
/// frame returns [`ProtocolError::ForbiddenIn0Rtt`].
#[inline]
pub fn validate_0rtt_frame(frame: &Frame) -> Result<()> {
    if frame.is_allowed_in_0rtt() {
        Ok(())
    } else {
        Err(ProtocolError::ForbiddenIn0Rtt {
            frame_type: frame.type_name(),
        })
    }
}

/// Computes a domain-separated keyed BLAKE3 carrier binding MAC over
/// `(session_id || carrier_epoch || tls_exporter)`.
pub fn compute_carrier_binding_mac(
    session_resume_secret: &[u8; 32],
    session_id: &[u8; 16],
    carrier_epoch: u64,
    tls_exporter: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(session_resume_secret);
    hasher.update(b"nsh-carrier-attach-v1:");
    hasher.update(session_id);
    hasher.update(&carrier_epoch.to_be_bytes());
    hasher.update(tls_exporter);
    *hasher.finalize().as_bytes()
}

/// Result of extracting unacknowledged bytes from a [`ReplayBuffer`] on carrier swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayResult {
    /// Byte offset corresponding to the start of `data`.
    pub start_offset: u64,
    /// Exact unacknowledged bytes available to replay on the new carrier.
    pub data: Bytes,
    /// Number of unacknowledged bytes lost to ring eviction prior to `start_offset`.
    /// Non-zero implies the peer needs a VT checkpoint / resync (`resync_needed = true`).
    pub evicted_gap: u64,
}

/// Per-channel bounded byte-stream replay ring buffer with watermark pruning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayBuffer {
    buf: VecDeque<u8>,
    capacity: usize,
    base_offset: u64,
    ack_offset: u64,
    next_offset: u64,
}

impl ReplayBuffer {
    /// Creates a new replay buffer with the specified byte capacity starting at offset 0.
    pub fn new(capacity: usize) -> Self {
        Self::with_initial_offset(capacity, 0)
    }

    /// Creates a new replay buffer starting at `initial_offset`.
    pub fn with_initial_offset(capacity: usize, initial_offset: u64) -> Self {
        Self {
            buf: VecDeque::new(),
            capacity,
            base_offset: initial_offset,
            ack_offset: initial_offset,
            next_offset: initial_offset,
        }
    }

    /// Appends outbound bytes into the replay buffer.
    ///
    /// Returns `(start_offset, evicted)` where `start_offset` is the wire offset for
    /// [`Frame::ChannelData`] and `evicted` is `true` if unacknowledged bytes were dropped
    /// to respect `capacity`.
    pub fn push(&mut self, data: &[u8]) -> (u64, bool) {
        let start_offset = self.next_offset;
        if data.is_empty() {
            return (start_offset, false);
        }

        self.next_offset = self.next_offset.saturating_add(data.len() as u64);

        if self.capacity == 0 {
            self.buf.clear();
            self.base_offset = self.next_offset;
            return (start_offset, true);
        }

        let mut evicted = false;
        if data.len() >= self.capacity {
            if !self.buf.is_empty() || data.len() > self.capacity {
                evicted = true;
            }
            self.buf.clear();
            let keep_from = data.len() - self.capacity;
            self.buf.extend(&data[keep_from..]);
            self.base_offset = self.next_offset - self.buf.len() as u64;
        } else {
            let needed = self.buf.len() + data.len();
            if needed > self.capacity {
                let drop_count = needed - self.capacity;
                self.buf.drain(..drop_count);
                self.base_offset = self.base_offset.saturating_add(drop_count as u64);
                evicted = true;
            }
            self.buf.extend(data);
        }
        (start_offset, evicted)
    }

    /// Prunes buffered bytes up to monotonic peer `ack_offset`.
    ///
    /// Returns the number of bytes pruned from the ring buffer.
    pub fn acknowledge(&mut self, ack_offset: u64) -> usize {
        if ack_offset <= self.ack_offset {
            return 0;
        }
        let clamped = ack_offset.min(self.next_offset);
        self.ack_offset = clamped;
        if clamped > self.base_offset {
            let prune = ((clamped - self.base_offset) as usize).min(self.buf.len());
            self.buf.drain(..prune);
            self.base_offset = self.base_offset.saturating_add(prune as u64);
            prune
        } else {
            0
        }
    }

    /// Extracts the exact unacknowledged byte slice starting from `from_offset` for carrier-swap replay.
    pub fn unacked_slice(&self, from_offset: u64) -> ReplayResult {
        if from_offset >= self.next_offset {
            return ReplayResult {
                start_offset: self.next_offset,
                data: Bytes::new(),
                evicted_gap: 0,
            };
        }

        if from_offset < self.base_offset {
            let evicted_gap = self.base_offset - from_offset;
            let data = self.copy_from_index(0);
            return ReplayResult {
                start_offset: self.base_offset,
                data,
                evicted_gap,
            };
        }

        let start_idx = (from_offset - self.base_offset) as usize;
        let data = self.copy_from_index(start_idx);
        ReplayResult {
            start_offset: from_offset,
            data,
            evicted_gap: 0,
        }
    }

    fn copy_from_index(&self, start_idx: usize) -> Bytes {
        if start_idx >= self.buf.len() {
            return Bytes::new();
        }
        let total = self.buf.len() - start_idx;
        let mut out = Vec::with_capacity(total);
        let (a, b) = self.buf.as_slices();
        if start_idx < a.len() {
            out.extend_from_slice(&a[start_idx..]);
            out.extend_from_slice(b);
        } else {
            let b_start = start_idx - a.len();
            out.extend_from_slice(&b[b_start..]);
        }
        Bytes::from(out)
    }

    /// Oldest byte offset currently retained in the ring buffer.
    #[inline]
    pub fn base_offset(&self) -> u64 {
        self.base_offset
    }

    /// Highest peer-acknowledged byte offset.
    #[inline]
    pub fn ack_offset(&self) -> u64 {
        self.ack_offset
    }

    /// Next byte offset to be assigned on `push`.
    #[inline]
    pub fn next_offset(&self) -> u64 {
        self.next_offset
    }

    /// Current number of bytes retained in memory.
    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Configured maximum memory capacity in bytes.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Total unacknowledged bytes (`next_offset - ack_offset`).
    #[inline]
    pub fn unacked_len(&self) -> u64 {
        self.next_offset.saturating_sub(self.ack_offset)
    }
}

/// Monotonic `input_seq` deduplicator for redundant `KeystrokeShadow` datagrams.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeystrokeDeduplicator {
    highest_seq: Option<u64>,
}

impl KeystrokeDeduplicator {
    /// Creates a fresh deduplicator with no seen keystrokes.
    pub fn new() -> Self {
        Self { highest_seq: None }
    }

    /// Returns the highest delivered `input_seq`, if any.
    #[inline]
    pub fn highest_seq(&self) -> Option<u64> {
        self.highest_seq
    }

    /// Marks a single reliable-stream keystroke `seq` as seen.
    ///
    /// Returns `true` if `seq` is strictly newer than any previously seen sequence
    /// (i.e., was not already delivered via a `KeystrokeShadow` datagram).
    pub fn record_seq(&mut self, seq: u64) -> bool {
        if self.highest_seq.is_none_or(|h| seq > h) {
            self.highest_seq = Some(seq);
            true
        } else {
            false
        }
    }

    /// Filters a `KeystrokeShadow` datagram (`base_input_seq`, `strokes`), returning only
    /// strictly unseen `(input_seq, stroke_bytes)` pairs in ascending sequence order.
    pub fn accept_shadow(&mut self, base_input_seq: u64, strokes: &[Bytes]) -> Vec<(u64, Bytes)> {
        let mut accepted = Vec::new();
        for (idx, stroke) in strokes.iter().enumerate() {
            let Some(seq) = base_input_seq.checked_add(idx as u64) else {
                break;
            };
            if self.record_seq(seq) {
                accepted.push((seq, stroke.clone()));
            }
        }
        accepted
    }
}

/// Per-channel L5.5 state managed by [`SessionState`].
#[derive(Debug, Clone)]
pub struct ChannelState {
    pub channel_id: u64,
    pub kind: ChannelKind,
    pub qos_tier: QosTier,
    pub target: String,
    pub tx_replay: ReplayBuffer,
    pub rx_offset: u64,
    pub closed: bool,
    pub keystroke_dedup: KeystrokeDeduplicator,
}

/// Actions generated when handling a valid `CarrierAttach` handover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierAttachPlan {
    /// `CarrierAttachOk` control frame to send immediately on the newly attached carrier.
    pub attach_ok: Frame,
    /// Ordered `ChannelData` replay frames containing all unacknowledged bytes across channels.
    pub replay_frames: Vec<Frame>,
    /// Whether any channel suffered replay-buffer eviction and requires a VT checkpoint resync.
    pub resync_needed: bool,
}

/// Persistent L5.5 logical session state decoupled from L4/L7 carriers.
#[derive(Debug, Clone)]
pub struct SessionState {
    session_id: [u8; 16],
    carrier_epoch: u64,
    channels: BTreeMap<u64, ChannelState>,
    pty_replay_capacity: usize,
    bulk_replay_capacity: usize,
}

impl SessionState {
    /// Creates a new L5.5 session with default replay capacities (512 KiB PTY / 2 MiB bulk).
    pub fn new(session_id: [u8; 16]) -> Self {
        Self::with_replay_capacities(
            session_id,
            DEFAULT_PTY_REPLAY_CAPACITY,
            DEFAULT_BULK_REPLAY_CAPACITY,
        )
    }

    /// Creates a new L5.5 session with explicit PTY and bulk replay buffer capacities.
    pub fn with_replay_capacities(
        session_id: [u8; 16],
        pty_replay_capacity: usize,
        bulk_replay_capacity: usize,
    ) -> Self {
        Self {
            session_id,
            carrier_epoch: 0,
            channels: BTreeMap::new(),
            pty_replay_capacity,
            bulk_replay_capacity,
        }
    }

    /// Durable 128-bit session identifier.
    #[inline]
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// Current highest accepted carrier epoch.
    #[inline]
    pub fn carrier_epoch(&self) -> u64 {
        self.carrier_epoch
    }

    /// Enforces the hard 0-RTT zero-mutation invariant (delegates to [`validate_0rtt_frame`]).
    #[inline]
    pub fn validate_0rtt_frame(&self, frame: &Frame) -> Result<()> {
        validate_0rtt_frame(frame)
    }

    /// Opens a new channel with a replay buffer sized for its [`ChannelKind`].
    pub fn open_channel(
        &mut self,
        channel_id: u64,
        kind: ChannelKind,
        qos_tier: QosTier,
        target: String,
    ) -> Result<&ChannelState> {
        if self.channels.contains_key(&channel_id) {
            return Err(ProtocolError::ChannelAlreadyExists(channel_id));
        }
        let capacity = match kind {
            ChannelKind::FileSync
            | ChannelKind::TcpForward
            | ChannelKind::UnixForward
            | ChannelKind::Exec
            | ChannelKind::SidebandAsset => self.bulk_replay_capacity,
            ChannelKind::Pty
            | ChannelKind::UdpForward
            | ChannelKind::ExecRpc
            | ChannelKind::SigningRpc
            | ChannelKind::ShadowIndex
            | ChannelKind::Control => self.pty_replay_capacity,
        };
        let state = ChannelState {
            channel_id,
            kind,
            qos_tier,
            target,
            tx_replay: ReplayBuffer::new(capacity),
            rx_offset: 0,
            closed: false,
            keystroke_dedup: KeystrokeDeduplicator::new(),
        };
        self.channels.insert(channel_id, state);
        Ok(&self.channels[&channel_id])
    }

    /// Marks an existing channel as closed.
    pub fn close_channel(&mut self, channel_id: u64) -> Result<()> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(ProtocolError::ChannelNotFound(channel_id))?;
        ch.closed = true;
        Ok(())
    }

    /// Looks up immutable channel state by ID.
    pub fn channel(&self, channel_id: u64) -> Option<&ChannelState> {
        self.channels.get(&channel_id)
    }

    /// Looks up mutable channel state by ID.
    pub fn channel_mut(&mut self, channel_id: u64) -> Option<&mut ChannelState> {
        self.channels.get_mut(&channel_id)
    }

    /// Appends outbound bytes to `channel_id`'s replay ring buffer, returning `(offset, evicted)`.
    pub fn record_outbound(&mut self, channel_id: u64, data: &[u8]) -> Result<(u64, bool)> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(ProtocolError::ChannelNotFound(channel_id))?;
        Ok(ch.tx_replay.push(data))
    }

    /// Records inbound `ChannelData` range `[offset .. offset + data_len)` and returns the
    /// number of *new* bytes that should be delivered after deduplicating carrier-swap overlaps.
    pub fn record_inbound(
        &mut self,
        channel_id: u64,
        offset: u64,
        data_len: usize,
    ) -> Result<usize> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(ProtocolError::ChannelNotFound(channel_id))?;
        let end = offset.saturating_add(data_len as u64);
        if end <= ch.rx_offset {
            // Complete duplicate retransmit
            return Ok(0);
        }
        if offset <= ch.rx_offset {
            let new_bytes = (end - ch.rx_offset) as usize;
            ch.rx_offset = end;
            Ok(new_bytes)
        } else {
            // Gap jump (e.g., after resync_needed eviction)
            ch.rx_offset = end;
            Ok(data_len)
        }
    }

    /// Prunes outbound replay buffer for `channel_id` up to peer's `ack_offset`.
    pub fn acknowledge_outbound(&mut self, channel_id: u64, ack_offset: u64) -> Result<usize> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(ProtocolError::ChannelNotFound(channel_id))?;
        Ok(ch.tx_replay.acknowledge(ack_offset))
    }

    /// Collects current inbound receive watermarks `(channel_id, rx_offset)` across all channels.
    pub fn rx_ack_watermarks(&self) -> Vec<(u64, u64)> {
        self.channels
            .iter()
            .map(|(&id, ch)| (id, ch.rx_offset))
            .collect()
    }

    /// Processes an incoming `CarrierAttach` handover.
    ///
    /// - Verifies `session_id` matches this session.
    /// - Enforces strict monotonicity (`carrier_epoch > self.carrier_epoch`), rejecting stale
    ///   or replayed epochs with [`ProtocolError::StaleCarrierEpoch`].
    /// - Prunes outbound replay buffers using `peer_ack_watermarks` and produces exact
    ///   unacknowledged `ChannelData` replay frames and `CarrierAttachOk`.
    pub fn handle_carrier_attach(
        &mut self,
        session_id: [u8; 16],
        carrier_epoch: u64,
        peer_ack_watermarks: &[(u64, u64)],
    ) -> Result<CarrierAttachPlan> {
        if session_id != self.session_id {
            return Err(ProtocolError::SessionIdMismatch);
        }
        if carrier_epoch <= self.carrier_epoch {
            return Err(ProtocolError::StaleCarrierEpoch {
                received: carrier_epoch,
                current: self.carrier_epoch,
            });
        }
        self.carrier_epoch = carrier_epoch;

        let ack_map: BTreeMap<u64, u64> = peer_ack_watermarks.iter().copied().collect();
        let mut server_ack_watermarks = Vec::with_capacity(self.channels.len());
        let mut replay_start_offsets = Vec::with_capacity(self.channels.len());
        let mut replay_frames = Vec::new();
        let mut resync_needed = false;

        for (&ch_id, ch) in &mut self.channels {
            server_ack_watermarks.push((ch_id, ch.rx_offset));

            let peer_ack = ack_map
                .get(&ch_id)
                .copied()
                .unwrap_or_else(|| ch.tx_replay.ack_offset());
            ch.tx_replay.acknowledge(peer_ack);

            let replay = ch.tx_replay.unacked_slice(peer_ack);
            if replay.evicted_gap > 0 {
                resync_needed = true;
            }
            replay_start_offsets.push((ch_id, replay.start_offset));

            if !replay.data.is_empty() {
                replay_frames.push(Frame::ChannelData {
                    channel_id: ch_id,
                    offset: replay.start_offset,
                    data: replay.data,
                });
            }
        }

        let attach_ok = Frame::CarrierAttachOk {
            carrier_epoch,
            server_ack_watermarks,
            replay_start_offsets,
            resync_needed,
        };

        Ok(CarrierAttachPlan {
            attach_ok,
            replay_frames,
            resync_needed,
        })
    }

    /// Deduplicates an incoming `KeystrokeShadow` datagram for `channel_id`, returning only
    /// unseen `(input_seq, stroke)` pairs.
    pub fn dedup_keystroke_shadow(
        &mut self,
        channel_id: u64,
        base_input_seq: u64,
        strokes: &[Bytes],
    ) -> Result<Vec<(u64, Bytes)>> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(ProtocolError::ChannelNotFound(channel_id))?;
        Ok(ch.keystroke_dedup.accept_shadow(base_input_seq, strokes))
    }

    /// Records a keystroke delivered on the reliable stream so subsequent shadow datagrams
    /// carrying the same `input_seq` are deduplicated.
    pub fn record_reliable_input_seq(&mut self, channel_id: u64, seq: u64) -> Result<bool> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(ProtocolError::ChannelNotFound(channel_id))?;
        Ok(ch.keystroke_dedup.record_seq(seq))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_carrier_epoch_rejects_stale_and_replayed() {
        let sid = [0xAA; 16];
        let mut session = SessionState::new(sid);

        // Epoch 0 is stale (initial epoch is 0; must be strictly greater)
        assert_eq!(
            session.handle_carrier_attach(sid, 0, &[]),
            Err(ProtocolError::StaleCarrierEpoch {
                received: 0,
                current: 0
            })
        );

        // Wrong session ID rejected
        assert_eq!(
            session.handle_carrier_attach([0xBB; 16], 1, &[]),
            Err(ProtocolError::SessionIdMismatch)
        );

        // Epoch 1 succeeds
        let plan1 = session.handle_carrier_attach(sid, 1, &[]).unwrap();
        assert_eq!(session.carrier_epoch(), 1);
        assert!(!plan1.resync_needed);

        // Replay of epoch 1 rejected
        assert_eq!(
            session.handle_carrier_attach(sid, 1, &[]),
            Err(ProtocolError::StaleCarrierEpoch {
                received: 1,
                current: 1
            })
        );

        // Epoch 5 succeeds; epoch 4 afterwards rejected
        session.handle_carrier_attach(sid, 5, &[]).unwrap();
        assert_eq!(session.carrier_epoch(), 5);
        assert_eq!(
            session.handle_carrier_attach(sid, 4, &[]),
            Err(ProtocolError::StaleCarrierEpoch {
                received: 4,
                current: 5
            })
        );
    }

    #[test]
    fn replay_buffer_watermark_pruning_and_exact_carrier_swap_replay() {
        let sid = [0x11; 16];
        let mut session = SessionState::new(sid);
        session
            .open_channel(1, ChannelKind::Pty, QosTier::Tier1InteractivePty, "zsh".into())
            .unwrap();
        session
            .open_channel(2, ChannelKind::FileSync, QosTier::Tier5Background, "sync".into())
            .unwrap();

        assert_eq!(
            session.channel(1).unwrap().tx_replay.capacity(),
            DEFAULT_PTY_REPLAY_CAPACITY
        );
        assert_eq!(
            session.channel(2).unwrap().tx_replay.capacity(),
            DEFAULT_BULK_REPLAY_CAPACITY
        );

        let (off0, ev0) = session.record_outbound(1, b"hello ").unwrap();
        assert_eq!((off0, ev0), (0, false));
        let (off1, ev1) = session.record_outbound(1, b"world!").unwrap();
        assert_eq!((off1, ev1), (6, false));

        // Peer acknowledges first 4 bytes ("hell")
        assert_eq!(session.acknowledge_outbound(1, 4).unwrap(), 4);
        assert_eq!(session.channel(1).unwrap().tx_replay.buffered_len(), 8);

        // Carrier swap: peer reports ack_watermark = 6 ("hello ")
        let plan = session
            .handle_carrier_attach(sid, 1, &[(1, 6), (2, 0)])
            .unwrap();
        assert!(!plan.resync_needed);
        assert_eq!(
            plan.replay_frames,
            vec![Frame::ChannelData {
                channel_id: 1,
                offset: 6,
                data: Bytes::from_static(b"world!"),
            }]
        );
        assert_eq!(
            plan.attach_ok,
            Frame::CarrierAttachOk {
                carrier_epoch: 1,
                server_ack_watermarks: vec![(1, 0), (2, 0)],
                replay_start_offsets: vec![(1, 6), (2, 0)],
                resync_needed: false,
            }
        );
    }

    #[test]
    fn replay_buffer_eviction_sets_resync_needed() {
        let sid = [0x22; 16];
        let mut session = SessionState::with_replay_capacities(sid, 8, 16);
        session
            .open_channel(1, ChannelKind::Pty, QosTier::Tier1InteractivePty, "sh".into())
            .unwrap();

        let (off, evicted) = session.record_outbound(1, b"0123456789AB").unwrap();
        assert_eq!(off, 0);
        assert!(evicted);
        // Only last 8 bytes ("456789AB") remain starting at offset 4
        let plan = session.handle_carrier_attach(sid, 1, &[(1, 2)]).unwrap();
        assert!(plan.resync_needed);
        assert_eq!(
            plan.replay_frames,
            vec![Frame::ChannelData {
                channel_id: 1,
                offset: 4,
                data: Bytes::from_static(b"456789AB"),
            }]
        );
    }

    #[test]
    fn validate_0rtt_forbids_all_mutating_frames() {
        let session = SessionState::new([0; 16]);

        let attach = Frame::CarrierAttach {
            session_id: [0; 16],
            carrier_epoch: 1,
            binding_mac: [0; 32],
            ack_watermarks: vec![],
        };
        let ping = Frame::DoctorPing {
            nonce: 1,
            timestamp_us: 2,
        };
        assert!(session.validate_0rtt_frame(&attach).is_ok());
        assert!(session.validate_0rtt_frame(&ping).is_ok());

        let forbidden = [
            Frame::ChannelData {
                channel_id: 1,
                offset: 0,
                data: Bytes::from_static(b"rm -rf /\n"),
            },
            Frame::ChannelOpen {
                channel_id: 1,
                kind: ChannelKind::Exec,
                qos_tier: QosTier::Tier1InteractivePty,
                target: "id".into(),
                resume_offset: 0,
            },
            Frame::PtySignal {
                channel_id: 1,
                signal: 2,
                rows: 24,
                cols: 80,
                xpixel: 0,
                ypixel: 0,
            },
            Frame::KeystrokeShadow {
                channel_id: 1,
                base_input_seq: 1,
                strokes: vec![Bytes::from_static(b"y\n")],
            },
            Frame::FileSyncMsg {
                channel_id: 2,
                payload: Bytes::from_static(b"write"),
            },
            Frame::UdpDatagram {
                flow_id: 1,
                payload: Bytes::from_static(b"pkt"),
            },
        ];

        for frame in &forbidden {
            assert_eq!(
                session.validate_0rtt_frame(frame),
                Err(ProtocolError::ForbiddenIn0Rtt {
                    frame_type: frame.type_name()
                })
            );
        }
    }

    #[test]
    fn keystroke_shadow_deduplication() {
        let mut session = SessionState::new([0x33; 16]);
        session
            .open_channel(1, ChannelKind::Pty, QosTier::Tier1InteractivePty, "sh".into())
            .unwrap();

        // First datagram arrives with strokes 1, 2
        let d1 = session
            .dedup_keystroke_shadow(
                1,
                1,
                &[Bytes::from_static(b"a"), Bytes::from_static(b"b")],
            )
            .unwrap();
        assert_eq!(
            d1,
            vec![(1, Bytes::from_static(b"a")), (2, Bytes::from_static(b"b"))]
        );

        // Next shadow overlaps 1, 2 and adds 3, 4
        let d2 = session
            .dedup_keystroke_shadow(
                1,
                1,
                &[
                    Bytes::from_static(b"a"),
                    Bytes::from_static(b"b"),
                    Bytes::from_static(b"c"),
                    Bytes::from_static(b"d"),
                ],
            )
            .unwrap();
        assert_eq!(
            d2,
            vec![(3, Bytes::from_static(b"c")), (4, Bytes::from_static(b"d"))]
        );

        // Stale retransmit produces nothing
        let d3 = session
            .dedup_keystroke_shadow(1, 2, &[Bytes::from_static(b"b"), Bytes::from_static(b"c")])
            .unwrap();
        assert!(d3.is_empty());

        // Reliable stream arriving for seq 4 is recognized as already delivered, seq 5 is new
        assert!(!session.record_reliable_input_seq(1, 4).unwrap());
        assert!(session.record_reliable_input_seq(1, 5).unwrap());

        // Shadow carrying 4, 5, 6 only yields 6
        let d4 = session
            .dedup_keystroke_shadow(
                1,
                4,
                &[
                    Bytes::from_static(b"d"),
                    Bytes::from_static(b"e"),
                    Bytes::from_static(b"f"),
                ],
            )
            .unwrap();
        assert_eq!(d4, vec![(6, Bytes::from_static(b"f"))]);
    }

    #[test]
    fn inbound_dedup_and_binding_mac_deterministic() {
        let mut session = SessionState::new([0x44; 16]);
        session
            .open_channel(1, ChannelKind::Pty, QosTier::Tier1InteractivePty, "sh".into())
            .unwrap();

        assert_eq!(session.record_inbound(1, 0, 10).unwrap(), 10);
        // Full duplicate
        assert_eq!(session.record_inbound(1, 0, 10).unwrap(), 0);
        // Partial overlap [5..15) -> 5 new bytes
        assert_eq!(session.record_inbound(1, 5, 10).unwrap(), 5);
        assert_eq!(session.rx_ack_watermarks(), vec![(1, 15)]);

        let m1 = compute_carrier_binding_mac(&[1; 32], &[2; 16], 3, b"exporter");
        let m2 = compute_carrier_binding_mac(&[1; 32], &[2; 16], 3, b"exporter");
        let m3 = compute_carrier_binding_mac(&[1; 32], &[2; 16], 4, b"exporter");
        assert_eq!(m1, m2);
        assert_ne!(m1, m3);
    }

    #[test]
    fn replay_buffer_wraparound_ring_slicing() {
        let mut rb = ReplayBuffer::new(16);
        rb.push(b"0123456789abcdef");
        assert_eq!(rb.acknowledge(10), 10);
        // Pushing 10 more bytes wraps VecDeque internally across both slices
        rb.push(b"GHIJKLMNOP");
        assert_eq!(rb.base_offset(), 10);
        assert_eq!(rb.next_offset(), 26);

        // Slice spanning both internal halves
        let full = rb.unacked_slice(10);
        assert_eq!(full.evicted_gap, 0);
        assert_eq!(&full.data[..], b"abcdefGHIJKLMNOP");

        // Slice starting inside the wrapped second half
        let tail = rb.unacked_slice(20);
        assert_eq!(tail.evicted_gap, 0);
        assert_eq!(&tail.data[..], b"KLMNOP");

        // Up-to-date offset
        let empty = rb.unacked_slice(26);
        assert!(empty.data.is_empty());
        assert_eq!(empty.evicted_gap, 0);
    }
}
