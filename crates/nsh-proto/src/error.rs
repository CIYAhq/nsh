//! Error types for the NSH L5.5 protocol core.

use thiserror::Error;

/// Result alias using [`ProtocolError`].
pub type Result<T> = std::result::Result<T, ProtocolError>;

/// Errors produced by the NSH L5.5 sans-I/O protocol core.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Integer exceeds the RFC 9000 62-bit variable-length integer maximum (`2^62 - 1`).
    #[error("varint value {0} exceeds 62-bit maximum")]
    VarintOverflow(u64),

    /// Input buffer ended before a varint, frame, or capsule could be completely decoded.
    #[error("unexpected end of input while decoding")]
    UnexpectedEof,

    /// Unrecognized NSH frame type identifier.
    #[error("unknown frame type 0x{0:x}")]
    UnknownFrameType(u64),

    /// Encoded frame or capsule payload exceeds the configured safety limit.
    #[error("frame length {len} exceeds maximum allowed {max}")]
    FrameTooLarge { len: usize, max: usize },

    /// Unrecognized `ChannelKind` discriminant.
    #[error("unknown channel kind {0}")]
    UnknownChannelKind(u8),

    /// Unrecognized `QosTier` discriminant.
    #[error("unknown QoS tier {0}")]
    UnknownQosTier(u8),

    /// Frame payload failed structural validation.
    #[error("invalid frame payload: {0}")]
    InvalidPayload(String),

    /// CBOR serialization error.
    #[error("CBOR encode error: {0}")]
    CborEncode(String),

    /// CBOR deserialization error.
    #[error("CBOR decode error: {0}")]
    CborDecode(String),

    /// Capsule type did not match the expected NSH frame capsule type.
    #[error("unexpected capsule type 0x{0:x}")]
    UnexpectedCapsuleType(u64),

    /// Hard zero-mutation 0-RTT invariant violation (NSH Whitepaper §3.3).
    ///
    /// Only `CarrierAttach` and `DoctorPing` are permitted in 0-RTT early data.
    #[error("frame type `{frame_type}` is forbidden in 0-RTT early data")]
    ForbiddenIn0Rtt { frame_type: &'static str },

    /// Received `CarrierAttach` carries an epoch that is not strictly greater than the current epoch.
    #[error("stale carrier epoch {received} (current epoch is {current})")]
    StaleCarrierEpoch { received: u64, current: u64 },

    /// Received session identifier does not match the active session.
    #[error("session ID mismatch")]
    SessionIdMismatch,

    /// Referenced channel does not exist in this session.
    #[error("channel {0} not found")]
    ChannelNotFound(u64),

    /// Attempted to open a channel ID that is already active.
    #[error("channel {0} already exists")]
    ChannelAlreadyExists(u64),

    /// Invalid sequence range (`start > end`).
    #[error("invalid sequence range [{start}..{end})")]
    InvalidRange { start: u64, end: u64 },

    /// Compression or decompression failure in the scrollback ring log.
    #[error("zstd compression error: {0}")]
    Compression(String),
}
