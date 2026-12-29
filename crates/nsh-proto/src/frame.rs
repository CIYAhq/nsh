//! Unified L5.5 Wire Framing (identical across QUIC streams and RFC 9297 HTTP/2 Capsules).

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::error::{ProtocolError, Result};
use crate::scheduler::QosTier;
use crate::varint::{decode_varint, encode_varint, read_varint, varint_len};

/// Current NSH L5.5 wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum permitted encoded frame or capsule payload size (16 MiB).
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// RFC 9297 Capsule Type for unreliable datagrams over HTTP/2 fallback.
pub const CAPSULE_DATAGRAM: u64 = 0x00;

/// RFC 9297 Capsule Type wrapping an encoded NSH L5.5 [`Frame`].
pub const CAPSULE_NSH_FRAME: u64 = 0x4E53;

// Frame type IDs (NSH Whitepaper §2.5)
pub const FRAME_SESSION_INIT: u64 = 0x01;
pub const FRAME_CARRIER_ATTACH: u64 = 0x02;
pub const FRAME_CARRIER_ATTACH_OK: u64 = 0x03;
pub const FRAME_CARRIER_DRAIN: u64 = 0x04;
pub const FRAME_CHANNEL_OPEN: u64 = 0x05;
pub const FRAME_CHANNEL_DATA: u64 = 0x06;
pub const FRAME_CHANNEL_ACK: u64 = 0x07;
pub const FRAME_CHANNEL_CLOSE: u64 = 0x08;
pub const FRAME_PTY_SIGNAL: u64 = 0x10;
pub const FRAME_PTY_STATE_FRAME: u64 = 0x11;
pub const FRAME_KEYSTROKE_SHADOW: u64 = 0x12;
pub const FRAME_CHANNEL_PRIORITY: u64 = 0x13;
pub const FRAME_PTY_COALESCED_SNAPSHOT: u64 = 0x14;
pub const FRAME_SHADOW_INDEX_DELTA: u64 = 0x15;
pub const FRAME_UDP_DATAGRAM: u64 = 0x20;
pub const FRAME_REKEY_INIT: u64 = 0x30;
pub const FRAME_REKEY_RESP: u64 = 0x31;
pub const FRAME_FILE_SYNC_MSG: u64 = 0x40;
pub const FRAME_DOCTOR_PING: u64 = 0x50;
pub const FRAME_DOCTOR_PONG: u64 = 0x51;
pub const FRAME_ERROR: u64 = 0x7F;

// Well-known `PtyStateFrame::kernel_flags` bits (termios state)
pub const KERNEL_FLAG_ICANON: u32 = 1 << 0;
pub const KERNEL_FLAG_ECHO: u32 = 1 << 1;
pub const KERNEL_FLAG_ISIG: u32 = 1 << 2;

// Well-known `PtyStateFrame::vt_modes` bits (passive VT observer state)
pub const VT_MODE_ALT_SCREEN: u32 = 1 << 0;
pub const VT_MODE_MOUSE_ANY: u32 = 1 << 1;
pub const VT_MODE_SYNC_OUT_2026: u32 = 1 << 2;
pub const VT_MODE_GRAPHEME_2027: u32 = 1 << 3;
pub const VT_MODE_KITTY_KBD_ALL: u32 = 1 << 4;

// Well-known `PtyStateFrame::osc133_zone` values
pub const OSC133_ZONE_NONE: u8 = 0;
pub const OSC133_ZONE_PROMPT: u8 = 1; // OSC 133;A
pub const OSC133_ZONE_INPUT: u8 = 2; // OSC 133;B
pub const OSC133_ZONE_OUTPUT: u8 = 3; // OSC 133;C
pub const OSC133_ZONE_DONE: u8 = 4; // OSC 133;D

/// Logical channel types multiplexed inside an L5.5 NSH session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ChannelKind {
    Pty = 0,
    Exec = 1,
    TcpForward = 2,
    UdpForward = 3,
    UnixForward = 4,
    FileSync = 5,
    ExecRpc = 6,
    SigningRpc = 7,
    SidebandAsset = 8,
    ShadowIndex = 9,
    Control = 10,
}

impl ChannelKind {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for ChannelKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(ChannelKind::Pty),
            1 => Ok(ChannelKind::Exec),
            2 => Ok(ChannelKind::TcpForward),
            3 => Ok(ChannelKind::UdpForward),
            4 => Ok(ChannelKind::UnixForward),
            5 => Ok(ChannelKind::FileSync),
            6 => Ok(ChannelKind::ExecRpc),
            7 => Ok(ChannelKind::SigningRpc),
            8 => Ok(ChannelKind::SidebandAsset),
            9 => Ok(ChannelKind::ShadowIndex),
            10 => Ok(ChannelKind::Control),
            other => Err(ProtocolError::UnknownChannelKind(other)),
        }
    }
}

/// Entry inside a `ShadowIndexDelta` frame used for 0 ms local CWD/Git tab-completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_exec: bool,
}

/// Unified L5.5 NSH wire frame.
///
/// Encoded identically on native QUIC streams and inside RFC 9297 HTTP/2 Capsules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// `0x01` — Initialize a new L5.5 session.
    SessionInit {
        protocol_version: u16,
        session_id: [u8; 16],
        capabilities: u64,
        idle_ttl_sec: u32,
        term: String,
    },
    /// `0x02` — Cryptographically attach a new carrier to an existing L5.5 session (0-RTT allowed).
    CarrierAttach {
        session_id: [u8; 16],
        carrier_epoch: u64,
        binding_mac: [u8; 32],
        ack_watermarks: Vec<(u64, u64)>,
    },
    /// `0x03` — Server confirmation of carrier attachment with replay offsets.
    CarrierAttachOk {
        carrier_epoch: u64,
        server_ack_watermarks: Vec<(u64, u64)>,
        replay_start_offsets: Vec<(u64, u64)>,
        resync_needed: bool,
    },
    /// `0x04` — Graceful make-before-break drain of an older carrier epoch.
    CarrierDrain {
        carrier_epoch: u64,
    },
    /// `0x05` — Open a multiplexed L5.5 channel.
    ChannelOpen {
        channel_id: u64,
        kind: ChannelKind,
        qos_tier: QosTier,
        target: String,
        resume_offset: u64,
    },
    /// `0x06` — Reliable ordered channel byte stream chunk.
    ChannelData {
        channel_id: u64,
        offset: u64,
        data: Bytes,
    },
    /// `0x07` — Per-channel L5.5 byte-offset acknowledgement watermark.
    ChannelAck {
        channel_id: u64,
        ack_offset: u64,
    },
    /// `0x08` — Channel teardown with optional process exit status.
    ChannelClose {
        channel_id: u64,
        exit_code: Option<i32>,
        reason: String,
    },
    /// `0x10` — Out-of-band PTY signal (`SIGINT`, `SIGWINCH`, etc.) and window geometry.
    PtySignal {
        channel_id: u64,
        signal: u8,
        rows: u16,
        cols: u16,
        xpixel: u16,
        ypixel: u16,
    },
    /// `0x11` — Kernel-grounded PTY introspection state driving fail-closed 4-tier prediction.
    PtyStateFrame {
        channel_id: u64,
        pt_seq: u64,
        input_ack_seq: u64,
        echo_epoch: u64,
        kernel_flags: u32,
        vt_modes: u32,
        osc133_zone: u8,
        fg_is_shell: bool,
        cc_vintr: u8,
        cc_verase: u8,
        cc_vkill: u8,
        cc_vwerase: u8,
        cc_veof: u8,
        cursor_x: u16,
        cursor_y: u16,
        prompt_end_x: u16,
        prompt_end_y: u16,
    },
    /// `0x12` — Redundant unacked keystroke shadow window for 0-RTT loss recovery.
    KeystrokeShadow {
        channel_id: u64,
        base_input_seq: u64,
        strokes: Vec<Bytes>,
    },
    /// `0x13` — Dynamic QoS tier adjustment notification for a channel.
    ChannelPriority {
        channel_id: u64,
        tier: QosTier,
    },
    /// `0x14` — Flood-coalesced VT viewport snapshot plus skipped raw range metadata.
    PtyCoalescedSnapshot {
        channel_id: u64,
        seq_start: u64,
        seq_end: u64,
        skipped_bytes: u64,
        snapshot_ansi: Bytes,
    },
    /// `0x15` — Opportunistic Tier-5 CWD / Git / `$PATH` shadow index delta.
    ShadowIndexDelta {
        channel_id: u64,
        cwd: String,
        entries: Vec<ShadowEntry>,
        git_refs: Vec<String>,
        path_bins: Vec<String>,
    },
    /// `0x20` — Unreliable forwarded UDP datagram flow payload.
    UdpDatagram {
        flow_id: u64,
        payload: Bytes,
    },
    /// `0x30` — Asymmetric hybrid PQ PCS ratchet initiation (`X25519` + `ML-KEM`).
    RekeyInit {
        rekey_epoch: u64,
        x25519_pub: [u8; 32],
        mlkem_pub: Vec<u8>,
    },
    /// `0x31` — Asymmetric hybrid PQ PCS ratchet response.
    RekeyResp {
        rekey_epoch: u64,
        x25519_pub: [u8; 32],
        mlkem_ct: Vec<u8>,
        confirm_mac: [u8; 32],
    },
    /// `0x40` — FastCDC / SFTP file sync message payload.
    FileSyncMsg {
        channel_id: u64,
        payload: Bytes,
    },
    /// `0x50` — Idempotent diagnostic ping (0-RTT allowed).
    DoctorPing {
        nonce: u64,
        timestamp_us: u64,
    },
    /// `0x51` — Diagnostic pong carrying server telemetry JSON.
    DoctorPong {
        nonce: u64,
        client_ts_us: u64,
        server_info_json: String,
    },
    /// `0x7F` — Protocol or session error notification.
    ErrorFrame {
        code: u16,
        message: String,
    },
}

impl Frame {
    /// Returns the wire frame type ID for this variant.
    pub const fn frame_type(&self) -> u64 {
        match self {
            Frame::SessionInit { .. } => FRAME_SESSION_INIT,
            Frame::CarrierAttach { .. } => FRAME_CARRIER_ATTACH,
            Frame::CarrierAttachOk { .. } => FRAME_CARRIER_ATTACH_OK,
            Frame::CarrierDrain { .. } => FRAME_CARRIER_DRAIN,
            Frame::ChannelOpen { .. } => FRAME_CHANNEL_OPEN,
            Frame::ChannelData { .. } => FRAME_CHANNEL_DATA,
            Frame::ChannelAck { .. } => FRAME_CHANNEL_ACK,
            Frame::ChannelClose { .. } => FRAME_CHANNEL_CLOSE,
            Frame::PtySignal { .. } => FRAME_PTY_SIGNAL,
            Frame::PtyStateFrame { .. } => FRAME_PTY_STATE_FRAME,
            Frame::KeystrokeShadow { .. } => FRAME_KEYSTROKE_SHADOW,
            Frame::ChannelPriority { .. } => FRAME_CHANNEL_PRIORITY,
            Frame::PtyCoalescedSnapshot { .. } => FRAME_PTY_COALESCED_SNAPSHOT,
            Frame::ShadowIndexDelta { .. } => FRAME_SHADOW_INDEX_DELTA,
            Frame::UdpDatagram { .. } => FRAME_UDP_DATAGRAM,
            Frame::RekeyInit { .. } => FRAME_REKEY_INIT,
            Frame::RekeyResp { .. } => FRAME_REKEY_RESP,
            Frame::FileSyncMsg { .. } => FRAME_FILE_SYNC_MSG,
            Frame::DoctorPing { .. } => FRAME_DOCTOR_PING,
            Frame::DoctorPong { .. } => FRAME_DOCTOR_PONG,
            Frame::ErrorFrame { .. } => FRAME_ERROR,
        }
    }

    /// Human-readable variant name for diagnostics and error reporting.
    pub const fn type_name(&self) -> &'static str {
        match self {
            Frame::SessionInit { .. } => "SessionInit",
            Frame::CarrierAttach { .. } => "CarrierAttach",
            Frame::CarrierAttachOk { .. } => "CarrierAttachOk",
            Frame::CarrierDrain { .. } => "CarrierDrain",
            Frame::ChannelOpen { .. } => "ChannelOpen",
            Frame::ChannelData { .. } => "ChannelData",
            Frame::ChannelAck { .. } => "ChannelAck",
            Frame::ChannelClose { .. } => "ChannelClose",
            Frame::PtySignal { .. } => "PtySignal",
            Frame::PtyStateFrame { .. } => "PtyStateFrame",
            Frame::KeystrokeShadow { .. } => "KeystrokeShadow",
            Frame::ChannelPriority { .. } => "ChannelPriority",
            Frame::PtyCoalescedSnapshot { .. } => "PtyCoalescedSnapshot",
            Frame::ShadowIndexDelta { .. } => "ShadowIndexDelta",
            Frame::UdpDatagram { .. } => "UdpDatagram",
            Frame::RekeyInit { .. } => "RekeyInit",
            Frame::RekeyResp { .. } => "RekeyResp",
            Frame::FileSyncMsg { .. } => "FileSyncMsg",
            Frame::DoctorPing { .. } => "DoctorPing",
            Frame::DoctorPong { .. } => "DoctorPong",
            Frame::ErrorFrame { .. } => "ErrorFrame",
        }
    }

    /// Returns the associated channel ID for channel-scoped frames.
    pub const fn channel_id(&self) -> Option<u64> {
        match self {
            Frame::ChannelOpen { channel_id, .. }
            | Frame::ChannelData { channel_id, .. }
            | Frame::ChannelAck { channel_id, .. }
            | Frame::ChannelClose { channel_id, .. }
            | Frame::PtySignal { channel_id, .. }
            | Frame::PtyStateFrame { channel_id, .. }
            | Frame::KeystrokeShadow { channel_id, .. }
            | Frame::ChannelPriority { channel_id, .. }
            | Frame::PtyCoalescedSnapshot { channel_id, .. }
            | Frame::ShadowIndexDelta { channel_id, .. }
            | Frame::FileSyncMsg { channel_id, .. } => Some(*channel_id),
            Frame::SessionInit { .. }
            | Frame::CarrierAttach { .. }
            | Frame::CarrierAttachOk { .. }
            | Frame::CarrierDrain { .. }
            | Frame::UdpDatagram { .. }
            | Frame::RekeyInit { .. }
            | Frame::RekeyResp { .. }
            | Frame::DoctorPing { .. }
            | Frame::DoctorPong { .. }
            | Frame::ErrorFrame { .. } => None,
        }
    }

    /// Strict zero-mutation 0-RTT invariant (NSH Whitepaper §3.3).
    ///
    /// Returns `true` ONLY for idempotent `CarrierAttach` and `DoctorPing` frames.
    /// Every mutating frame (`ChannelData`, `ChannelOpen`, `PtySignal`, `KeystrokeShadow`,
    /// `FileSyncMsg`, `UdpDatagram`, etc.) returns `false`.
    #[inline]
    pub const fn is_allowed_in_0rtt(&self) -> bool {
        matches!(
            self,
            Frame::CarrierAttach { .. } | Frame::DoctorPing { .. }
        )
    }

    /// Encodes this frame as `Frame Type (varint) | Frame Length (varint) | Payload` into `buf`.
    ///
    /// Returns the total number of bytes written.
    pub fn encode(&self, buf: &mut impl BufMut) -> Result<usize> {
        match self {
            Frame::ChannelData {
                channel_id,
                offset,
                data,
            } => {
                let ch_len = varint_len(*channel_id)?;
                let off_len = varint_len(*offset)?;
                let payload_len = ch_len
                    .checked_add(off_len)
                    .and_then(|n| n.checked_add(data.len()))
                    .ok_or(ProtocolError::FrameTooLarge {
                        len: usize::MAX,
                        max: MAX_FRAME_LEN,
                    })?;
                if payload_len > MAX_FRAME_LEN {
                    return Err(ProtocolError::FrameTooLarge {
                        len: payload_len,
                        max: MAX_FRAME_LEN,
                    });
                }
                let mut written = 0usize;
                written += encode_varint(FRAME_CHANNEL_DATA, buf)?;
                written += encode_varint(payload_len as u64, buf)?;
                written += encode_varint(*channel_id, buf)?;
                written += encode_varint(*offset, buf)?;
                buf.put_slice(data);
                written += data.len();
                Ok(written)
            }
            Frame::FileSyncMsg {
                channel_id,
                payload,
            } => {
                let ch_len = varint_len(*channel_id)?;
                let payload_len =
                    ch_len
                        .checked_add(payload.len())
                        .ok_or(ProtocolError::FrameTooLarge {
                            len: usize::MAX,
                            max: MAX_FRAME_LEN,
                        })?;
                if payload_len > MAX_FRAME_LEN {
                    return Err(ProtocolError::FrameTooLarge {
                        len: payload_len,
                        max: MAX_FRAME_LEN,
                    });
                }
                let mut written = 0usize;
                written += encode_varint(FRAME_FILE_SYNC_MSG, buf)?;
                written += encode_varint(payload_len as u64, buf)?;
                written += encode_varint(*channel_id, buf)?;
                buf.put_slice(payload);
                written += payload.len();
                Ok(written)
            }
            _ => {
                let mut payload = BytesMut::new();
                self.encode_payload(&mut payload)?;
                if payload.len() > MAX_FRAME_LEN {
                    return Err(ProtocolError::FrameTooLarge {
                        len: payload.len(),
                        max: MAX_FRAME_LEN,
                    });
                }
                let mut written = 0usize;
                written += encode_varint(self.frame_type(), buf)?;
                written += encode_varint(payload.len() as u64, buf)?;
                buf.put_slice(&payload);
                written += payload.len();
                Ok(written)
            }
        }
    }

    /// Encodes this frame into a newly allocated [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes> {
        let cap = match self {
            Frame::ChannelData {
                channel_id,
                offset,
                data,
            } => {
                let ch_len = varint_len(*channel_id)?;
                let off_len = varint_len(*offset)?;
                let payload_len = ch_len
                    .checked_add(off_len)
                    .and_then(|n| n.checked_add(data.len()))
                    .ok_or(ProtocolError::FrameTooLarge {
                        len: usize::MAX,
                        max: MAX_FRAME_LEN,
                    })?;
                if payload_len > MAX_FRAME_LEN {
                    return Err(ProtocolError::FrameTooLarge {
                        len: payload_len,
                        max: MAX_FRAME_LEN,
                    });
                }
                varint_len(FRAME_CHANNEL_DATA)? + varint_len(payload_len as u64)? + payload_len
            }
            Frame::FileSyncMsg {
                channel_id,
                payload,
            } => {
                let ch_len = varint_len(*channel_id)?;
                let payload_len =
                    ch_len
                        .checked_add(payload.len())
                        .ok_or(ProtocolError::FrameTooLarge {
                            len: usize::MAX,
                            max: MAX_FRAME_LEN,
                        })?;
                if payload_len > MAX_FRAME_LEN {
                    return Err(ProtocolError::FrameTooLarge {
                        len: payload_len,
                        max: MAX_FRAME_LEN,
                    });
                }
                varint_len(FRAME_FILE_SYNC_MSG)? + varint_len(payload_len as u64)? + payload_len
            }
            _ => 64,
        };
        let mut buf = BytesMut::with_capacity(cap);
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Decodes a single frame from the start of `input`, returning `(Frame, bytes_consumed)`.
    pub fn decode(input: &[u8]) -> Result<(Self, usize)> {
        let (frame_type, type_len) = decode_varint(input)?;
        let (payload_len_u64, len_len) = decode_varint(&input[type_len..])?;
        let payload_len = usize::try_from(payload_len_u64).map_err(|_| ProtocolError::FrameTooLarge {
            len: usize::MAX,
            max: MAX_FRAME_LEN,
        })?;
        if payload_len > MAX_FRAME_LEN {
            return Err(ProtocolError::FrameTooLarge {
                len: payload_len,
                max: MAX_FRAME_LEN,
            });
        }
        let header_len = type_len + len_len;
        let total_len = header_len
            .checked_add(payload_len)
            .ok_or(ProtocolError::FrameTooLarge {
                len: usize::MAX,
                max: MAX_FRAME_LEN,
            })?;
        if input.len() < total_len {
            return Err(ProtocolError::UnexpectedEof);
        }
        let payload = &input[header_len..total_len];
        let frame = Self::decode_payload(frame_type, payload)?;
        Ok((frame, total_len))
    }

    /// Streaming frame decoder: returns `Ok(None)` when `buf` contains an incomplete frame,
    /// `Ok(Some(frame))` after advancing `buf` when complete, or `Err` on protocol error.
    ///
    /// For hot bulk variants (`ChannelData` and `FileSyncMsg`), slices payload bytes zero-copy
    /// directly out of `buf` via `split_to(...).freeze()`.
    pub fn try_decode(buf: &mut BytesMut) -> Result<Option<Self>> {
        let (frame_type, type_len) = match decode_varint(buf) {
            Ok(v) => v,
            Err(ProtocolError::UnexpectedEof) => return Ok(None),
            Err(err) => return Err(err),
        };
        let (payload_len_u64, len_len) = match decode_varint(&buf[type_len..]) {
            Ok(v) => v,
            Err(ProtocolError::UnexpectedEof) => return Ok(None),
            Err(err) => return Err(err),
        };
        let payload_len =
            usize::try_from(payload_len_u64).map_err(|_| ProtocolError::FrameTooLarge {
                len: usize::MAX,
                max: MAX_FRAME_LEN,
            })?;
        if payload_len > MAX_FRAME_LEN {
            return Err(ProtocolError::FrameTooLarge {
                len: payload_len,
                max: MAX_FRAME_LEN,
            });
        }
        let header_len = type_len + len_len;
        let total_len = header_len
            .checked_add(payload_len)
            .ok_or(ProtocolError::FrameTooLarge {
                len: usize::MAX,
                max: MAX_FRAME_LEN,
            })?;
        if buf.len() < total_len {
            return Ok(None);
        }

        match frame_type {
            FRAME_CHANNEL_DATA => {
                let payload = &buf[header_len..total_len];
                let (channel_id, ch_len) = decode_varint(payload)?;
                let (offset, off_len) = decode_varint(&payload[ch_len..])?;
                let prefix_len = header_len + ch_len + off_len;
                let data_len = total_len - prefix_len;
                buf.advance(prefix_len);
                let data = buf.split_to(data_len).freeze();
                Ok(Some(Frame::ChannelData {
                    channel_id,
                    offset,
                    data,
                }))
            }
            FRAME_FILE_SYNC_MSG => {
                let payload = &buf[header_len..total_len];
                let (channel_id, ch_len) = decode_varint(payload)?;
                let prefix_len = header_len + ch_len;
                let data_len = total_len - prefix_len;
                buf.advance(prefix_len);
                let payload = buf.split_to(data_len).freeze();
                Ok(Some(Frame::FileSyncMsg {
                    channel_id,
                    payload,
                }))
            }
            _ => {
                let frame = Self::decode_payload(frame_type, &buf[header_len..total_len])?;
                buf.advance(total_len);
                Ok(Some(frame))
            }
        }
    }

    fn encode_payload(&self, out: &mut BytesMut) -> Result<()> {
        match self {
            Frame::SessionInit {
                protocol_version,
                session_id,
                capabilities,
                idle_ttl_sec,
                term,
            } => encode_cbor(
                &SessionInitWire {
                    protocol_version: *protocol_version,
                    session_id: ByteSlice(session_id),
                    capabilities: *capabilities,
                    idle_ttl_sec: *idle_ttl_sec,
                    term,
                },
                out,
            ),
            Frame::CarrierAttach {
                session_id,
                carrier_epoch,
                binding_mac,
                ack_watermarks,
            } => encode_cbor(
                &CarrierAttachWire {
                    session_id: ByteSlice(session_id),
                    carrier_epoch: *carrier_epoch,
                    binding_mac: ByteSlice(binding_mac),
                    ack_watermarks,
                },
                out,
            ),
            Frame::CarrierAttachOk {
                carrier_epoch,
                server_ack_watermarks,
                replay_start_offsets,
                resync_needed,
            } => encode_cbor(
                &CarrierAttachOkWire {
                    carrier_epoch: *carrier_epoch,
                    server_ack_watermarks,
                    replay_start_offsets,
                    resync_needed: *resync_needed,
                },
                out,
            ),
            Frame::CarrierDrain { carrier_epoch } => {
                encode_varint(*carrier_epoch, out)?;
                Ok(())
            }
            Frame::ChannelOpen {
                channel_id,
                kind,
                qos_tier,
                target,
                resume_offset,
            } => encode_cbor(
                &ChannelOpenWire {
                    channel_id: *channel_id,
                    kind: kind.as_u8(),
                    qos_tier: qos_tier.as_u8(),
                    target,
                    resume_offset: *resume_offset,
                },
                out,
            ),
            Frame::ChannelData {
                channel_id,
                offset,
                data,
            } => {
                encode_varint(*channel_id, out)?;
                encode_varint(*offset, out)?;
                out.put_slice(data);
                Ok(())
            }
            Frame::ChannelAck {
                channel_id,
                ack_offset,
            } => {
                encode_varint(*channel_id, out)?;
                encode_varint(*ack_offset, out)?;
                Ok(())
            }
            Frame::ChannelClose {
                channel_id,
                exit_code,
                reason,
            } => encode_cbor(
                &ChannelCloseWire {
                    channel_id: *channel_id,
                    exit_code: *exit_code,
                    reason,
                },
                out,
            ),
            Frame::PtySignal {
                channel_id,
                signal,
                rows,
                cols,
                xpixel,
                ypixel,
            } => {
                encode_varint(*channel_id, out)?;
                out.put_u8(*signal);
                out.put_u16(*rows);
                out.put_u16(*cols);
                out.put_u16(*xpixel);
                out.put_u16(*ypixel);
                Ok(())
            }
            Frame::PtyStateFrame {
                channel_id,
                pt_seq,
                input_ack_seq,
                echo_epoch,
                kernel_flags,
                vt_modes,
                osc133_zone,
                fg_is_shell,
                cc_vintr,
                cc_verase,
                cc_vkill,
                cc_vwerase,
                cc_veof,
                cursor_x,
                cursor_y,
                prompt_end_x,
                prompt_end_y,
            } => {
                encode_varint(*channel_id, out)?;
                encode_varint(*pt_seq, out)?;
                encode_varint(*input_ack_seq, out)?;
                encode_varint(*echo_epoch, out)?;
                out.put_u32(*kernel_flags);
                out.put_u32(*vt_modes);
                out.put_u8(*osc133_zone);
                out.put_u8(u8::from(*fg_is_shell));
                out.put_u8(*cc_vintr);
                out.put_u8(*cc_verase);
                out.put_u8(*cc_vkill);
                out.put_u8(*cc_vwerase);
                out.put_u8(*cc_veof);
                out.put_u16(*cursor_x);
                out.put_u16(*cursor_y);
                out.put_u16(*prompt_end_x);
                out.put_u16(*prompt_end_y);
                Ok(())
            }
            Frame::KeystrokeShadow {
                channel_id,
                base_input_seq,
                strokes,
            } => {
                encode_varint(*channel_id, out)?;
                encode_varint(*base_input_seq, out)?;
                encode_varint(strokes.len() as u64, out)?;
                for stroke in strokes {
                    encode_varint(stroke.len() as u64, out)?;
                    out.put_slice(stroke);
                }
                Ok(())
            }
            Frame::ChannelPriority { channel_id, tier } => {
                encode_varint(*channel_id, out)?;
                out.put_u8(tier.as_u8());
                Ok(())
            }
            Frame::PtyCoalescedSnapshot {
                channel_id,
                seq_start,
                seq_end,
                skipped_bytes,
                snapshot_ansi,
            } => {
                encode_varint(*channel_id, out)?;
                encode_varint(*seq_start, out)?;
                encode_varint(*seq_end, out)?;
                encode_varint(*skipped_bytes, out)?;
                out.put_slice(snapshot_ansi);
                Ok(())
            }
            Frame::ShadowIndexDelta {
                channel_id,
                cwd,
                entries,
                git_refs,
                path_bins,
            } => encode_cbor(
                &ShadowIndexDeltaWire {
                    channel_id: *channel_id,
                    cwd,
                    entries,
                    git_refs,
                    path_bins,
                },
                out,
            ),
            Frame::UdpDatagram { flow_id, payload } => {
                encode_varint(*flow_id, out)?;
                out.put_slice(payload);
                Ok(())
            }
            Frame::RekeyInit {
                rekey_epoch,
                x25519_pub,
                mlkem_pub,
            } => {
                encode_varint(*rekey_epoch, out)?;
                out.put_slice(x25519_pub);
                encode_varint(mlkem_pub.len() as u64, out)?;
                out.put_slice(mlkem_pub);
                Ok(())
            }
            Frame::RekeyResp {
                rekey_epoch,
                x25519_pub,
                mlkem_ct,
                confirm_mac,
            } => {
                encode_varint(*rekey_epoch, out)?;
                out.put_slice(x25519_pub);
                out.put_slice(confirm_mac);
                encode_varint(mlkem_ct.len() as u64, out)?;
                out.put_slice(mlkem_ct);
                Ok(())
            }
            Frame::FileSyncMsg {
                channel_id,
                payload,
            } => {
                encode_varint(*channel_id, out)?;
                out.put_slice(payload);
                Ok(())
            }
            Frame::DoctorPing {
                nonce,
                timestamp_us,
            } => {
                out.put_u64(*nonce);
                out.put_u64(*timestamp_us);
                Ok(())
            }
            Frame::DoctorPong {
                nonce,
                client_ts_us,
                server_info_json,
            } => encode_cbor(
                &DoctorPongWire {
                    nonce: *nonce,
                    client_ts_us: *client_ts_us,
                    server_info_json,
                },
                out,
            ),
            Frame::ErrorFrame { code, message } => encode_cbor(
                &ErrorFrameWire {
                    code: *code,
                    message,
                },
                out,
            ),
        }
    }

    fn decode_payload(frame_type: u64, payload: &[u8]) -> Result<Self> {
        let mut cursor = payload;
        match frame_type {
            FRAME_SESSION_INIT => {
                let w: SessionInitOwned = decode_cbor(payload)?;
                let session_id = to_fixed::<16>(&w.session_id.0, "session_id")?;
                Ok(Frame::SessionInit {
                    protocol_version: w.protocol_version,
                    session_id,
                    capabilities: w.capabilities,
                    idle_ttl_sec: w.idle_ttl_sec,
                    term: w.term,
                })
            }
            FRAME_CARRIER_ATTACH => {
                let w: CarrierAttachOwned = decode_cbor(payload)?;
                let session_id = to_fixed::<16>(&w.session_id.0, "session_id")?;
                let binding_mac = to_fixed::<32>(&w.binding_mac.0, "binding_mac")?;
                Ok(Frame::CarrierAttach {
                    session_id,
                    carrier_epoch: w.carrier_epoch,
                    binding_mac,
                    ack_watermarks: w.ack_watermarks,
                })
            }
            FRAME_CARRIER_ATTACH_OK => {
                let w: CarrierAttachOkOwned = decode_cbor(payload)?;
                Ok(Frame::CarrierAttachOk {
                    carrier_epoch: w.carrier_epoch,
                    server_ack_watermarks: w.server_ack_watermarks,
                    replay_start_offsets: w.replay_start_offsets,
                    resync_needed: w.resync_needed,
                })
            }
            FRAME_CARRIER_DRAIN => {
                let carrier_epoch = read_varint(&mut cursor)?;
                ensure_consumed(cursor)?;
                Ok(Frame::CarrierDrain { carrier_epoch })
            }
            FRAME_CHANNEL_OPEN => {
                let w: ChannelOpenOwned = decode_cbor(payload)?;
                Ok(Frame::ChannelOpen {
                    channel_id: w.channel_id,
                    kind: ChannelKind::try_from(w.kind)?,
                    qos_tier: QosTier::try_from(w.qos_tier)?,
                    target: w.target,
                    resume_offset: w.resume_offset,
                })
            }
            FRAME_CHANNEL_DATA => {
                let channel_id = read_varint(&mut cursor)?;
                let offset = read_varint(&mut cursor)?;
                let data = Bytes::copy_from_slice(cursor);
                Ok(Frame::ChannelData {
                    channel_id,
                    offset,
                    data,
                })
            }
            FRAME_CHANNEL_ACK => {
                let channel_id = read_varint(&mut cursor)?;
                let ack_offset = read_varint(&mut cursor)?;
                ensure_consumed(cursor)?;
                Ok(Frame::ChannelAck {
                    channel_id,
                    ack_offset,
                })
            }
            FRAME_CHANNEL_CLOSE => {
                let w: ChannelCloseOwned = decode_cbor(payload)?;
                Ok(Frame::ChannelClose {
                    channel_id: w.channel_id,
                    exit_code: w.exit_code,
                    reason: w.reason,
                })
            }
            FRAME_PTY_SIGNAL => {
                let channel_id = read_varint(&mut cursor)?;
                let signal = read_u8(&mut cursor)?;
                let rows = read_u16(&mut cursor)?;
                let cols = read_u16(&mut cursor)?;
                let xpixel = read_u16(&mut cursor)?;
                let ypixel = read_u16(&mut cursor)?;
                ensure_consumed(cursor)?;
                Ok(Frame::PtySignal {
                    channel_id,
                    signal,
                    rows,
                    cols,
                    xpixel,
                    ypixel,
                })
            }
            FRAME_PTY_STATE_FRAME => {
                let channel_id = read_varint(&mut cursor)?;
                let pt_seq = read_varint(&mut cursor)?;
                let input_ack_seq = read_varint(&mut cursor)?;
                let echo_epoch = read_varint(&mut cursor)?;
                let kernel_flags = read_u32(&mut cursor)?;
                let vt_modes = read_u32(&mut cursor)?;
                let osc133_zone = read_u8(&mut cursor)?;
                let fg_byte = read_u8(&mut cursor)?;
                if fg_byte > 1 {
                    return Err(ProtocolError::InvalidPayload(format!(
                        "invalid fg_is_shell bool byte {fg_byte}"
                    )));
                }
                let fg_is_shell = fg_byte == 1;
                let cc_vintr = read_u8(&mut cursor)?;
                let cc_verase = read_u8(&mut cursor)?;
                let cc_vkill = read_u8(&mut cursor)?;
                let cc_vwerase = read_u8(&mut cursor)?;
                let cc_veof = read_u8(&mut cursor)?;
                let cursor_x = read_u16(&mut cursor)?;
                let cursor_y = read_u16(&mut cursor)?;
                let prompt_end_x = read_u16(&mut cursor)?;
                let prompt_end_y = read_u16(&mut cursor)?;
                ensure_consumed(cursor)?;
                Ok(Frame::PtyStateFrame {
                    channel_id,
                    pt_seq,
                    input_ack_seq,
                    echo_epoch,
                    kernel_flags,
                    vt_modes,
                    osc133_zone,
                    fg_is_shell,
                    cc_vintr,
                    cc_verase,
                    cc_vkill,
                    cc_vwerase,
                    cc_veof,
                    cursor_x,
                    cursor_y,
                    prompt_end_x,
                    prompt_end_y,
                })
            }
            FRAME_KEYSTROKE_SHADOW => {
                let channel_id = read_varint(&mut cursor)?;
                let base_input_seq = read_varint(&mut cursor)?;
                let count = usize::try_from(read_varint(&mut cursor)?)
                    .map_err(|_| ProtocolError::InvalidPayload("stroke count overflow".into()))?;
                if count > cursor.len() {
                    return Err(ProtocolError::InvalidPayload(
                        "stroke count exceeds remaining payload".into(),
                    ));
                }
                let mut strokes = Vec::with_capacity(count);
                for _ in 0..count {
                    let slen = usize::try_from(read_varint(&mut cursor)?)
                        .map_err(|_| ProtocolError::InvalidPayload("stroke len overflow".into()))?;
                    let slice = read_exact(&mut cursor, slen)?;
                    strokes.push(Bytes::copy_from_slice(slice));
                }
                ensure_consumed(cursor)?;
                Ok(Frame::KeystrokeShadow {
                    channel_id,
                    base_input_seq,
                    strokes,
                })
            }
            FRAME_CHANNEL_PRIORITY => {
                let channel_id = read_varint(&mut cursor)?;
                let tier = QosTier::try_from(read_u8(&mut cursor)?)?;
                ensure_consumed(cursor)?;
                Ok(Frame::ChannelPriority { channel_id, tier })
            }
            FRAME_PTY_COALESCED_SNAPSHOT => {
                let channel_id = read_varint(&mut cursor)?;
                let seq_start = read_varint(&mut cursor)?;
                let seq_end = read_varint(&mut cursor)?;
                let skipped_bytes = read_varint(&mut cursor)?;
                let snapshot_ansi = Bytes::copy_from_slice(cursor);
                Ok(Frame::PtyCoalescedSnapshot {
                    channel_id,
                    seq_start,
                    seq_end,
                    skipped_bytes,
                    snapshot_ansi,
                })
            }
            FRAME_SHADOW_INDEX_DELTA => {
                let w: ShadowIndexDeltaOwned = decode_cbor(payload)?;
                Ok(Frame::ShadowIndexDelta {
                    channel_id: w.channel_id,
                    cwd: w.cwd,
                    entries: w.entries,
                    git_refs: w.git_refs,
                    path_bins: w.path_bins,
                })
            }
            FRAME_UDP_DATAGRAM => {
                let flow_id = read_varint(&mut cursor)?;
                let payload = Bytes::copy_from_slice(cursor);
                Ok(Frame::UdpDatagram { flow_id, payload })
            }
            FRAME_REKEY_INIT => {
                let rekey_epoch = read_varint(&mut cursor)?;
                let x25519_pub = to_fixed::<32>(read_exact(&mut cursor, 32)?, "x25519_pub")?;
                let mlkem_len = usize::try_from(read_varint(&mut cursor)?)
                    .map_err(|_| ProtocolError::InvalidPayload("mlkem_pub len overflow".into()))?;
                let mlkem_pub = read_exact(&mut cursor, mlkem_len)?.to_vec();
                ensure_consumed(cursor)?;
                Ok(Frame::RekeyInit {
                    rekey_epoch,
                    x25519_pub,
                    mlkem_pub,
                })
            }
            FRAME_REKEY_RESP => {
                let rekey_epoch = read_varint(&mut cursor)?;
                let x25519_pub = to_fixed::<32>(read_exact(&mut cursor, 32)?, "x25519_pub")?;
                let confirm_mac = to_fixed::<32>(read_exact(&mut cursor, 32)?, "confirm_mac")?;
                let mlkem_len = usize::try_from(read_varint(&mut cursor)?)
                    .map_err(|_| ProtocolError::InvalidPayload("mlkem_ct len overflow".into()))?;
                let mlkem_ct = read_exact(&mut cursor, mlkem_len)?.to_vec();
                ensure_consumed(cursor)?;
                Ok(Frame::RekeyResp {
                    rekey_epoch,
                    x25519_pub,
                    mlkem_ct,
                    confirm_mac,
                })
            }
            FRAME_FILE_SYNC_MSG => {
                let channel_id = read_varint(&mut cursor)?;
                let payload = Bytes::copy_from_slice(cursor);
                Ok(Frame::FileSyncMsg {
                    channel_id,
                    payload,
                })
            }
            FRAME_DOCTOR_PING => {
                let nonce = read_u64(&mut cursor)?;
                let timestamp_us = read_u64(&mut cursor)?;
                ensure_consumed(cursor)?;
                Ok(Frame::DoctorPing {
                    nonce,
                    timestamp_us,
                })
            }
            FRAME_DOCTOR_PONG => {
                let w: DoctorPongOwned = decode_cbor(payload)?;
                Ok(Frame::DoctorPong {
                    nonce: w.nonce,
                    client_ts_us: w.client_ts_us,
                    server_info_json: w.server_info_json,
                })
            }
            FRAME_ERROR => {
                let w: ErrorFrameOwned = decode_cbor(payload)?;
                Ok(Frame::ErrorFrame {
                    code: w.code,
                    message: w.message,
                })
            }
            other => Err(ProtocolError::UnknownFrameType(other)),
        }
    }
}

/// RFC 9297 HTTP Capsule wrapper used on HTTP/2 Extended CONNECT fallback carriers.
///
/// Wire layout (RFC 9297 §3.2):
/// `Capsule Type (varint) | Capsule Length (varint) | Capsule Value (bytes)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule {
    pub capsule_type: u64,
    pub value: Bytes,
}

impl Capsule {
    /// Creates an arbitrary RFC 9297 capsule.
    pub fn new(capsule_type: u64, value: Bytes) -> Self {
        Self {
            capsule_type,
            value,
        }
    }

    /// Wraps an NSH [`Frame`] in a [`CAPSULE_NSH_FRAME`] (`0x4E53`) capsule.
    pub fn from_frame(frame: &Frame) -> Result<Self> {
        let value = frame.encode_to_bytes()?;
        Ok(Self {
            capsule_type: CAPSULE_NSH_FRAME,
            value,
        })
    }

    /// Creates an RFC 9297 `DATAGRAM` (`0x00`) capsule for UDP forwarding over HTTP/2.
    pub fn datagram(payload: Bytes) -> Self {
        Self {
            capsule_type: CAPSULE_DATAGRAM,
            value: payload,
        }
    }

    /// Extracts an NSH [`Frame`] from a [`CAPSULE_NSH_FRAME`] capsule.
    pub fn to_frame(&self) -> Result<Frame> {
        if self.capsule_type != CAPSULE_NSH_FRAME {
            return Err(ProtocolError::UnexpectedCapsuleType(self.capsule_type));
        }
        let (frame, consumed) = Frame::decode(&self.value)?;
        if consumed != self.value.len() {
            return Err(ProtocolError::InvalidPayload(format!(
                "trailing {} bytes inside NSH frame capsule",
                self.value.len() - consumed
            )));
        }
        Ok(frame)
    }

    /// Encodes this capsule into `buf`, returning bytes written.
    pub fn encode(&self, buf: &mut impl BufMut) -> Result<usize> {
        if self.value.len() > MAX_FRAME_LEN {
            return Err(ProtocolError::FrameTooLarge {
                len: self.value.len(),
                max: MAX_FRAME_LEN,
            });
        }
        let mut written = 0usize;
        written += encode_varint(self.capsule_type, buf)?;
        written += encode_varint(self.value.len() as u64, buf)?;
        buf.put_slice(&self.value);
        written += self.value.len();
        Ok(written)
    }

    /// Encodes this capsule into a newly allocated [`Bytes`].
    pub fn encode_to_bytes(&self) -> Result<Bytes> {
        if self.value.len() > MAX_FRAME_LEN {
            return Err(ProtocolError::FrameTooLarge {
                len: self.value.len(),
                max: MAX_FRAME_LEN,
            });
        }
        let cap = varint_len(self.capsule_type)?
            + varint_len(self.value.len() as u64)?
            + self.value.len();
        let mut buf = BytesMut::with_capacity(cap);
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Decodes a capsule from the start of `input`, returning `(Capsule, bytes_consumed)`.
    pub fn decode(input: &[u8]) -> Result<(Self, usize)> {
        let (capsule_type, type_len) = decode_varint(input)?;
        let (val_len_u64, len_len) = decode_varint(&input[type_len..])?;
        let val_len = usize::try_from(val_len_u64).map_err(|_| ProtocolError::FrameTooLarge {
            len: usize::MAX,
            max: MAX_FRAME_LEN,
        })?;
        if val_len > MAX_FRAME_LEN {
            return Err(ProtocolError::FrameTooLarge {
                len: val_len,
                max: MAX_FRAME_LEN,
            });
        }
        let header_len = type_len + len_len;
        let total_len = header_len
            .checked_add(val_len)
            .ok_or(ProtocolError::FrameTooLarge {
                len: usize::MAX,
                max: MAX_FRAME_LEN,
            })?;
        if input.len() < total_len {
            return Err(ProtocolError::UnexpectedEof);
        }
        let value = Bytes::copy_from_slice(&input[header_len..total_len]);
        Ok((
            Self {
                capsule_type,
                value,
            },
            total_len,
        ))
    }

    /// Streaming capsule decoder: returns `Ok(None)` when incomplete, `Ok(Some(capsule))` when ready.
    pub fn try_decode(buf: &mut BytesMut) -> Result<Option<Self>> {
        let (capsule_type, type_len) = match decode_varint(buf) {
            Ok(v) => v,
            Err(ProtocolError::UnexpectedEof) => return Ok(None),
            Err(err) => return Err(err),
        };
        let (val_len_u64, len_len) = match decode_varint(&buf[type_len..]) {
            Ok(v) => v,
            Err(ProtocolError::UnexpectedEof) => return Ok(None),
            Err(err) => return Err(err),
        };
        let val_len =
            usize::try_from(val_len_u64).map_err(|_| ProtocolError::FrameTooLarge {
                len: usize::MAX,
                max: MAX_FRAME_LEN,
            })?;
        if val_len > MAX_FRAME_LEN {
            return Err(ProtocolError::FrameTooLarge {
                len: val_len,
                max: MAX_FRAME_LEN,
            });
        }
        let header_len = type_len + len_len;
        let total_len = header_len
            .checked_add(val_len)
            .ok_or(ProtocolError::FrameTooLarge {
                len: usize::MAX,
                max: MAX_FRAME_LEN,
            })?;
        if buf.len() < total_len {
            return Ok(None);
        }
        buf.advance(header_len);
        let value = buf.split_to(val_len).freeze();
        Ok(Some(Self {
            capsule_type,
            value,
        }))
    }
}

// --- Internal binary/CBOR helpers ---

fn encode_cbor<T: Serialize>(value: &T, out: &mut BytesMut) -> Result<()> {
    let mut vec = Vec::new();
    ciborium::into_writer(value, &mut vec).map_err(|e| ProtocolError::CborEncode(e.to_string()))?;
    out.put_slice(&vec);
    Ok(())
}

fn decode_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    let mut cursor = bytes;
    let val = ciborium::from_reader(&mut cursor)
        .map_err(|e| ProtocolError::CborDecode(e.to_string()))?;
    if !cursor.is_empty() {
        return Err(ProtocolError::InvalidPayload(format!(
            "trailing {} bytes after CBOR payload",
            cursor.len()
        )));
    }
    Ok(val)
}

fn ensure_consumed(cursor: &[u8]) -> Result<()> {
    if cursor.is_empty() {
        Ok(())
    } else {
        Err(ProtocolError::InvalidPayload(format!(
            "trailing {} bytes in frame payload",
            cursor.len()
        )))
    }
}

fn read_exact<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if cursor.len() < len {
        return Err(ProtocolError::InvalidPayload(
            "truncated frame payload".into(),
        ));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn read_u8(cursor: &mut &[u8]) -> Result<u8> {
    Ok(read_exact(cursor, 1)?[0])
}

fn read_u16(cursor: &mut &[u8]) -> Result<u16> {
    let b = read_exact(cursor, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_u32(cursor: &mut &[u8]) -> Result<u32> {
    let b = read_exact(cursor, 4)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(cursor: &mut &[u8]) -> Result<u64> {
    let b = read_exact(cursor, 8)?;
    Ok(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn to_fixed<const N: usize>(slice: &[u8], field: &str) -> Result<[u8; N]> {
    slice.try_into().map_err(|_| {
        ProtocolError::InvalidPayload(format!(
            "field `{field}` expected {N} bytes, got {}",
            slice.len()
        ))
    })
}

/// Serializes byte slices as CBOR major type 2 byte strings instead of integer arrays.
struct ByteSlice<'a>(&'a [u8]);

impl Serialize for ByteSlice<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

struct ByteBufOwned(Vec<u8>);

impl<'de> Deserialize<'de> for ByteBufOwned {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ByteBufOwned;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a CBOR byte string")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> std::result::Result<Self::Value, E> {
                Ok(ByteBufOwned(v.to_vec()))
            }

            fn visit_byte_buf<E: serde::de::Error>(
                self,
                v: Vec<u8>,
            ) -> std::result::Result<Self::Value, E> {
                Ok(ByteBufOwned(v))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(ByteBufOwned(out))
            }
        }
        deserializer.deserialize_byte_buf(Visitor)
    }
}

#[derive(Serialize)]
struct SessionInitWire<'a> {
    protocol_version: u16,
    session_id: ByteSlice<'a>,
    capabilities: u64,
    idle_ttl_sec: u32,
    term: &'a str,
}

#[derive(Deserialize)]
struct SessionInitOwned {
    protocol_version: u16,
    session_id: ByteBufOwned,
    capabilities: u64,
    idle_ttl_sec: u32,
    term: String,
}

#[derive(Serialize)]
struct CarrierAttachWire<'a> {
    session_id: ByteSlice<'a>,
    carrier_epoch: u64,
    binding_mac: ByteSlice<'a>,
    ack_watermarks: &'a [(u64, u64)],
}

#[derive(Deserialize)]
struct CarrierAttachOwned {
    session_id: ByteBufOwned,
    carrier_epoch: u64,
    binding_mac: ByteBufOwned,
    ack_watermarks: Vec<(u64, u64)>,
}

#[derive(Serialize)]
struct CarrierAttachOkWire<'a> {
    carrier_epoch: u64,
    server_ack_watermarks: &'a [(u64, u64)],
    replay_start_offsets: &'a [(u64, u64)],
    resync_needed: bool,
}

#[derive(Deserialize)]
struct CarrierAttachOkOwned {
    carrier_epoch: u64,
    server_ack_watermarks: Vec<(u64, u64)>,
    replay_start_offsets: Vec<(u64, u64)>,
    resync_needed: bool,
}

#[derive(Serialize)]
struct ChannelOpenWire<'a> {
    channel_id: u64,
    kind: u8,
    qos_tier: u8,
    target: &'a str,
    resume_offset: u64,
}

#[derive(Deserialize)]
struct ChannelOpenOwned {
    channel_id: u64,
    kind: u8,
    qos_tier: u8,
    target: String,
    resume_offset: u64,
}

#[derive(Serialize)]
struct ChannelCloseWire<'a> {
    channel_id: u64,
    exit_code: Option<i32>,
    reason: &'a str,
}

#[derive(Deserialize)]
struct ChannelCloseOwned {
    channel_id: u64,
    exit_code: Option<i32>,
    reason: String,
}

#[derive(Serialize)]
struct ShadowIndexDeltaWire<'a> {
    channel_id: u64,
    cwd: &'a str,
    entries: &'a [ShadowEntry],
    git_refs: &'a [String],
    path_bins: &'a [String],
}

#[derive(Deserialize)]
struct ShadowIndexDeltaOwned {
    channel_id: u64,
    cwd: String,
    entries: Vec<ShadowEntry>,
    git_refs: Vec<String>,
    path_bins: Vec<String>,
}

#[derive(Serialize)]
struct DoctorPongWire<'a> {
    nonce: u64,
    client_ts_us: u64,
    server_info_json: &'a str,
}

#[derive(Deserialize)]
struct DoctorPongOwned {
    nonce: u64,
    client_ts_us: u64,
    server_info_json: String,
}

#[derive(Serialize)]
struct ErrorFrameWire<'a> {
    code: u16,
    message: &'a str,
}

#[derive(Deserialize)]
struct ErrorFrameOwned {
    code: u16,
    message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_frames() -> Vec<Frame> {
        vec![
            Frame::SessionInit {
                protocol_version: PROTOCOL_VERSION,
                session_id: [0x11; 16],
                capabilities: 0x00FF_00AA,
                idle_ttl_sec: 86_400,
                term: "xterm-ghostty".into(),
            },
            Frame::CarrierAttach {
                session_id: [0x22; 16],
                carrier_epoch: 7,
                binding_mac: [0xAB; 32],
                ack_watermarks: vec![(1, 1024), (2, 8192)],
            },
            Frame::CarrierAttachOk {
                carrier_epoch: 7,
                server_ack_watermarks: vec![(1, 2048)],
                replay_start_offsets: vec![(1, 1024)],
                resync_needed: false,
            },
            Frame::CarrierDrain { carrier_epoch: 6 },
            Frame::ChannelOpen {
                channel_id: 1,
                kind: ChannelKind::Pty,
                qos_tier: QosTier::Tier1InteractivePty,
                target: "/bin/zsh".into(),
                resume_offset: 0,
            },
            Frame::ChannelData {
                channel_id: 1,
                offset: 4096,
                data: Bytes::from_static(b"hello \x1b[32mnsh\x1b[0m\r\n"),
            },
            Frame::ChannelAck {
                channel_id: 1,
                ack_offset: 4118,
            },
            Frame::ChannelClose {
                channel_id: 1,
                exit_code: Some(0),
                reason: "eof".into(),
            },
            Frame::PtySignal {
                channel_id: 1,
                signal: 2,
                rows: 40,
                cols: 120,
                xpixel: 960,
                ypixel: 640,
            },
            Frame::PtyStateFrame {
                channel_id: 1,
                pt_seq: 99_999,
                input_ack_seq: 42,
                echo_epoch: 5,
                kernel_flags: KERNEL_FLAG_ICANON | KERNEL_FLAG_ECHO | KERNEL_FLAG_ISIG,
                vt_modes: VT_MODE_SYNC_OUT_2026 | VT_MODE_GRAPHEME_2027,
                osc133_zone: OSC133_ZONE_INPUT,
                fg_is_shell: true,
                cc_vintr: 0x03,
                cc_verase: 0x7F,
                cc_vkill: 0x15,
                cc_vwerase: 0x17,
                cc_veof: 0x04,
                cursor_x: 12,
                cursor_y: 39,
                prompt_end_x: 8,
                prompt_end_y: 39,
            },
            Frame::KeystrokeShadow {
                channel_id: 1,
                base_input_seq: 100,
                strokes: vec![
                    Bytes::from_static(b"l"),
                    Bytes::from_static(b"s"),
                    Bytes::from_static(b"\r"),
                ],
            },
            Frame::ChannelPriority {
                channel_id: 1,
                tier: QosTier::Tier4BulkPty,
            },
            Frame::PtyCoalescedSnapshot {
                channel_id: 1,
                seq_start: 10_000,
                seq_end: 500_000,
                skipped_bytes: 490_000,
                snapshot_ansi: Bytes::from_static(b"\x1b[2J\x1b[Hsnapshot"),
            },
            Frame::ShadowIndexDelta {
                channel_id: 9,
                cwd: "/home/dev/project".into(),
                entries: vec![
                    ShadowEntry {
                        name: "src".into(),
                        is_dir: true,
                        is_exec: true,
                    },
                    ShadowEntry {
                        name: "Cargo.toml".into(),
                        is_dir: false,
                        is_exec: false,
                    },
                ],
                git_refs: vec!["main".into(), "feat/pq".into()],
                path_bins: vec!["cargo".into(), "git".into()],
            },
            Frame::UdpDatagram {
                flow_id: 55,
                payload: Bytes::from_static(b"dns-query-bytes"),
            },
            Frame::RekeyInit {
                rekey_epoch: 2,
                x25519_pub: [0x33; 32],
                mlkem_pub: vec![0x44; 1184],
            },
            Frame::RekeyResp {
                rekey_epoch: 2,
                x25519_pub: [0x55; 32],
                mlkem_ct: vec![0x66; 1088],
                confirm_mac: [0x77; 32],
            },
            Frame::FileSyncMsg {
                channel_id: 4,
                payload: Bytes::from_static(b"fastcdc-manifest"),
            },
            Frame::DoctorPing {
                nonce: 0xDEAD_BEEF_CAFE_BABE,
                timestamp_us: 1_735_000_000_000_000,
            },
            Frame::DoctorPong {
                nonce: 0xDEAD_BEEF_CAFE_BABE,
                client_ts_us: 1_735_000_000_000_000,
                server_info_json: r#"{"version":"0.1.0","carrier":"quic"}"#.into(),
            },
            Frame::ErrorFrame {
                code: 403,
                message: "forbidden in 0-RTT".into(),
            },
        ]
    }

    #[test]
    fn all_21_frames_roundtrip_wire_and_capsule() {
        let frames = sample_frames();
        assert_eq!(frames.len(), 21);

        for frame in &frames {
            let encoded = frame.encode_to_bytes().unwrap();
            let (decoded, consumed) = Frame::decode(&encoded).unwrap();
            assert_eq!(consumed, encoded.len());
            assert_eq!(&decoded, frame);

            // Roundtrip through RFC 9297 H2 Capsule wrapper
            let capsule = Capsule::from_frame(frame).unwrap();
            assert_eq!(capsule.capsule_type, CAPSULE_NSH_FRAME);
            let cap_wire = capsule.encode_to_bytes().unwrap();
            let (dec_cap, cap_consumed) = Capsule::decode(&cap_wire).unwrap();
            assert_eq!(cap_consumed, cap_wire.len());
            assert_eq!(dec_cap, capsule);
            assert_eq!(&dec_cap.to_frame().unwrap(), frame);
        }
    }

    #[test]
    fn strict_0rtt_zero_mutation_invariant() {
        for frame in sample_frames() {
            let allowed = frame.is_allowed_in_0rtt();
            match frame {
                Frame::CarrierAttach { .. } | Frame::DoctorPing { .. } => {
                    assert!(allowed, "{} must be allowed in 0-RTT", frame.type_name());
                }
                _ => {
                    assert!(
                        !allowed,
                        "{} MUST be forbidden in 0-RTT",
                        frame.type_name()
                    );
                }
            }
        }
    }

    #[test]
    fn streaming_try_decode_handles_partial_chunks() {
        let f1 = Frame::DoctorPing {
            nonce: 1,
            timestamp_us: 2,
        };
        let f2 = Frame::ChannelData {
            channel_id: 3,
            offset: 10,
            data: Bytes::from_static(b"abcdef"),
        };

        let mut wire = BytesMut::new();
        f1.encode(&mut wire).unwrap();
        f2.encode(&mut wire).unwrap();

        let mut rx = BytesMut::new();
        let mut decoded = Vec::new();
        for &byte in &wire {
            rx.put_u8(byte);
            while let Some(frame) = Frame::try_decode(&mut rx).unwrap() {
                decoded.push(frame);
            }
        }
        assert!(rx.is_empty());
        assert_eq!(decoded, vec![f1, f2]);
    }

    #[test]
    fn capsule_datagram_and_type_check() {
        let dgram = Capsule::datagram(Bytes::from_static(b"udp-pkt"));
        assert_eq!(dgram.capsule_type, CAPSULE_DATAGRAM);
        assert_eq!(
            dgram.to_frame(),
            Err(ProtocolError::UnexpectedCapsuleType(CAPSULE_DATAGRAM))
        );

        let mut stream = BytesMut::new();
        dgram.encode(&mut stream).unwrap();
        let parsed = Capsule::try_decode(&mut stream).unwrap().unwrap();
        assert_eq!(parsed, dgram);
        assert!(stream.is_empty());
    }

    #[test]
    fn rejects_unknown_type_and_oversized_frame() {
        let mut buf = BytesMut::new();
        encode_varint(0x9999, &mut buf).unwrap();
        encode_varint(0, &mut buf).unwrap();
        assert_eq!(
            Frame::decode(&buf),
            Err(ProtocolError::UnknownFrameType(0x9999))
        );

        let mut huge = BytesMut::new();
        encode_varint(FRAME_CHANNEL_DATA, &mut huge).unwrap();
        encode_varint((MAX_FRAME_LEN + 1) as u64, &mut huge).unwrap();
        assert_eq!(
            Frame::try_decode(&mut huge),
            Err(ProtocolError::FrameTooLarge {
                len: MAX_FRAME_LEN + 1,
                max: MAX_FRAME_LEN
            })
        );
    }

    #[test]
    fn zero_copy_encode_and_try_decode_channel_data_and_file_sync() {
        let data_payload = Bytes::from(vec![0xABu8; 256 * 1024]);
        let sync_payload = Bytes::from(vec![0xCDu8; 512 * 1024]);

        let f1 = Frame::ChannelData {
            channel_id: 42,
            offset: 1_048_576,
            data: data_payload.clone(),
        };
        let f2 = Frame::FileSyncMsg {
            channel_id: 99,
            payload: sync_payload.clone(),
        };

        let b1 = f1.encode_to_bytes().unwrap();
        let b2 = f2.encode_to_bytes().unwrap();

        let mut stream = BytesMut::with_capacity(b1.len() + b2.len());
        stream.extend_from_slice(&b1);
        stream.extend_from_slice(&b2);

        let dec1 = Frame::try_decode(&mut stream).unwrap().unwrap();
        let dec2 = Frame::try_decode(&mut stream).unwrap().unwrap();
        assert!(Frame::try_decode(&mut stream).unwrap().is_none());
        assert!(stream.is_empty());

        assert_eq!(dec1, f1);
        assert_eq!(dec2, f2);
    }

    #[test]
    fn all_channel_kinds_roundtrip() {
        let kinds = [
            ChannelKind::Pty,
            ChannelKind::Exec,
            ChannelKind::TcpForward,
            ChannelKind::UdpForward,
            ChannelKind::UnixForward,
            ChannelKind::FileSync,
            ChannelKind::ExecRpc,
            ChannelKind::SigningRpc,
            ChannelKind::SidebandAsset,
            ChannelKind::ShadowIndex,
            ChannelKind::Control,
        ];
        for (i, &k) in kinds.iter().enumerate() {
            assert_eq!(k.as_u8(), i as u8);
            assert_eq!(ChannelKind::try_from(i as u8).unwrap(), k);
        }
        assert_eq!(
            ChannelKind::try_from(99),
            Err(ProtocolError::UnknownChannelKind(99))
        );
    }

    #[test]
    fn pty_state_frame_wire_compactness_and_byte_by_byte_capsule_decode() {
        let state = Frame::PtyStateFrame {
            channel_id: 1,
            pt_seq: 10,
            input_ack_seq: 5,
            echo_epoch: 1,
            kernel_flags: KERNEL_FLAG_ICANON | KERNEL_FLAG_ECHO | KERNEL_FLAG_ISIG,
            vt_modes: VT_MODE_SYNC_OUT_2026,
            osc133_zone: OSC133_ZONE_INPUT,
            fg_is_shell: true,
            cc_vintr: 3,
            cc_verase: 127,
            cc_vkill: 21,
            cc_vwerase: 23,
            cc_veof: 4,
            cursor_x: 10,
            cursor_y: 2,
            prompt_end_x: 4,
            prompt_end_y: 2,
        };
        let encoded = state.encode_to_bytes().unwrap();
        // Compact binary encoding (~29 bytes including header)
        assert!(encoded.len() <= 36, "PtyStateFrame was {} bytes", encoded.len());

        let cap = Capsule::from_frame(&state).unwrap();
        let cap_bytes = cap.encode_to_bytes().unwrap();
        let mut rx = BytesMut::new();
        let mut got = None;
        for &b in &cap_bytes {
            rx.put_u8(b);
            if let Some(c) = Capsule::try_decode(&mut rx).unwrap() {
                got = Some(c);
            }
        }
        assert!(rx.is_empty());
        assert_eq!(got.unwrap().to_frame().unwrap(), state);
    }
}
