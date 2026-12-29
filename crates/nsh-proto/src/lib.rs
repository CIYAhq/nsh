#![forbid(unsafe_code)]
//! NSH L5.5 sans-I/O protocol core.
//!
//! Provides RFC 9000 varint codecs, unified L5.5 wire framing & RFC 9297 HTTP/2 Capsules,
//! Tier 0–5 strict-priority + Weighted DRR QoS scheduling, persistent L5.5 session state
//! with bounded replay rings and zero-mutation 0-RTT enforcement, and a segmented
//! `zstd`-compressed scrollback ring log.

pub mod error;
pub mod frame;
pub mod scheduler;
pub mod scrollback;
pub mod session;
pub mod varint;

pub use error::{ProtocolError, Result};
pub use frame::{
    CAPSULE_DATAGRAM, CAPSULE_NSH_FRAME, ChannelKind, Capsule, Frame, KERNEL_FLAG_ECHO,
    KERNEL_FLAG_ICANON, KERNEL_FLAG_ISIG, MAX_FRAME_LEN, OSC133_ZONE_DONE, OSC133_ZONE_INPUT,
    OSC133_ZONE_NONE, OSC133_ZONE_OUTPUT, OSC133_ZONE_PROMPT, PROTOCOL_VERSION, ShadowEntry,
    VT_MODE_ALT_SCREEN, VT_MODE_GRAPHEME_2027, VT_MODE_KITTY_KBD_ALL, VT_MODE_MOUSE_ANY,
    VT_MODE_SYNC_OUT_2026,
};
pub use scheduler::{
    DEFAULT_DRR_QUANTA, DEFAULT_PTY_DEMOTE_BYTES, DEFAULT_PTY_DEMOTE_WINDOW_MS,
    DEFAULT_PTY_RESTORE_QUIET_MS, DEFAULT_TIER0_BURST_BYTES, DEFAULT_TIER0_RATE_BPS,
    PtyBulkDetector, QosScheduler, QosTier, RESERVED_INTERACTIVE_CREDIT, ScheduledItem,
    SchedulerConfig, TokenBucket,
};
pub use scrollback::{
    DEFAULT_SCROLLBACK_CHUNK_SIZE, DEFAULT_SCROLLBACK_MAX_COMPRESSED,
    DEFAULT_SCROLLBACK_ZSTD_LEVEL, GapDescriptor, RangeFetch, ScrollbackRing,
};
pub use session::{
    CarrierAttachPlan, ChannelState, DEFAULT_BULK_REPLAY_CAPACITY, DEFAULT_PTY_REPLAY_CAPACITY,
    KeystrokeDeduplicator, ReplayBuffer, ReplayResult, SessionState, compute_carrier_binding_mac,
    validate_0rtt_frame,
};
pub use varint::{VARINT_MAX, decode_varint, encode_varint, read_varint, varint_len};
