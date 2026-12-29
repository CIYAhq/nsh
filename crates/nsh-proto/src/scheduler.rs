//! Tier 0–5 QoS scheduler: Strict Priority + Weighted Deficit Round Robin (RFC 9218 §10),
//! Tier-0 token bucket, dynamic PTY bulk demotion, and connection-level `MAX_DATA` credit floor.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::error::{ProtocolError, Result};
use crate::frame::Frame;

/// Default Tier-0 token bucket rate: 64 KiB/s (NSH Whitepaper §2.4).
pub const DEFAULT_TIER0_RATE_BPS: u64 = 64 * 1024;

/// Default Tier-0 token bucket burst capacity: 64 KiB.
pub const DEFAULT_TIER0_BURST_BYTES: u64 = 64 * 1024;

/// Connection-level `MAX_DATA` floor reserved exclusively for Tiers 0–2 (256 KiB).
pub const RESERVED_INTERACTIVE_CREDIT: u64 = 256 * 1024;

/// Dynamic PTY bulk demotion threshold: >64 KiB output within 100 ms demotes PTY to Tier 4.
pub const DEFAULT_PTY_DEMOTE_BYTES: usize = 64 * 1024;

/// Sliding window for PTY bulk demotion detection (100 ms).
pub const DEFAULT_PTY_DEMOTE_WINDOW_MS: u64 = 100;

/// Quiet interval required to restore a demoted PTY back to Tier 1 (250 ms).
pub const DEFAULT_PTY_RESTORE_QUIET_MS: u64 = 250;

/// Default DRR quanta (bytes) for Tiers 1–5.
pub const DEFAULT_DRR_QUANTA: [usize; 5] = [
    16 * 1024, // Tier 1: Interactive PTY
    8 * 1024,  // Tier 2: RPC / sideband
    4 * 1024,  // Tier 3: TCP/Unix/UDP forwarding
    2 * 1024,  // Tier 4: Auto-demoted bulk PTY
    1024,      // Tier 5: Background backfill / shadow cache / FastCDC
];

/// Six-level QoS hierarchy mapped to RFC 9218 urgency classes (NSH Whitepaper §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum QosTier {
    /// Strict priority: control frames, `Ctrl-C`/`SIGWINCH`, carrier migration, keystrokes (`u=0`).
    Tier0Control = 0,
    /// Interactive PTY output & `PtyStateFrame` (`u=1`).
    Tier1InteractivePty = 1,
    /// Scoped signing RPC, OSC-52/asset sideband, IDE LSP (`u=2`).
    Tier2Rpc = 2,
    /// TCP, Unix, and UDP port forwarding (`u=3`).
    Tier3Forward = 3,
    /// Auto-demoted bulk PTY stdout (`u=5`).
    Tier4BulkPty = 4,
    /// Scrollback backfill, CWD/Git shadow cache, FastCDC/SFTP sync (`u=7`).
    Tier5Background = 5,
}

impl QosTier {
    /// Numeric wire representation (`0..=5`).
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Corresponding RFC 9218 urgency level (`0..=7`).
    #[inline]
    pub const fn rfc9218_urgency(self) -> u8 {
        match self {
            QosTier::Tier0Control => 0,
            QosTier::Tier1InteractivePty => 1,
            QosTier::Tier2Rpc => 2,
            QosTier::Tier3Forward => 3,
            QosTier::Tier4BulkPty => 5,
            QosTier::Tier5Background => 7,
        }
    }

    /// Returns `true` if this tier is protected by the 256 KiB `MAX_DATA` credit floor (Tiers 0–2).
    #[inline]
    pub const fn is_interactive_reserved(self) -> bool {
        matches!(
            self,
            QosTier::Tier0Control | QosTier::Tier1InteractivePty | QosTier::Tier2Rpc
        )
    }

    /// Index into the 5-slot DRR array for Tiers 1–5 (`None` for Tier 0).
    #[inline]
    const fn drr_index(self) -> Option<usize> {
        match self {
            QosTier::Tier0Control => None,
            QosTier::Tier1InteractivePty => Some(0),
            QosTier::Tier2Rpc => Some(1),
            QosTier::Tier3Forward => Some(2),
            QosTier::Tier4BulkPty => Some(3),
            QosTier::Tier5Background => Some(4),
        }
    }
}

impl TryFrom<u8> for QosTier {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(QosTier::Tier0Control),
            1 => Ok(QosTier::Tier1InteractivePty),
            2 => Ok(QosTier::Tier2Rpc),
            3 => Ok(QosTier::Tier3Forward),
            4 => Ok(QosTier::Tier4BulkPty),
            5 => Ok(QosTier::Tier5Background),
            other => Err(ProtocolError::UnknownQosTier(other)),
        }
    }
}

/// Byte-rate token bucket guarding strict-priority Tier 0 against starvation attacks.
///
/// Tracks tokens in milli-bytes (`bytes * 1000`) to avoid integer rounding loss on fine ticks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBucket {
    rate_bps: u64,
    capacity_milli: u128,
    tokens_milli: u128,
    last_refill_ms: Option<u64>,
}

impl TokenBucket {
    /// Creates a new token bucket initialized full at `burst_bytes`.
    pub fn new(rate_bps: u64, burst_bytes: u64) -> Self {
        let capacity_milli = u128::from(burst_bytes) * 1000;
        Self {
            rate_bps,
            capacity_milli,
            tokens_milli: capacity_milli,
            last_refill_ms: None,
        }
    }

    /// Refills tokens up to monotonic timestamp `now_ms`.
    pub fn refill(&mut self, now_ms: u64) {
        if let Some(prev) = self.last_refill_ms {
            let elapsed_ms = now_ms.saturating_sub(prev);
            if elapsed_ms > 0 {
                let added = u128::from(self.rate_bps).saturating_mul(u128::from(elapsed_ms));
                self.tokens_milli = self.tokens_milli.saturating_add(added).min(self.capacity_milli);
            }
        }
        if self.last_refill_ms.is_none_or(|prev| now_ms >= prev) {
            self.last_refill_ms = Some(now_ms);
        }
    }

    /// Returns whole bytes currently available after refilling at `now_ms`.
    pub fn available_bytes(&mut self, now_ms: u64) -> u64 {
        self.refill(now_ms);
        (self.tokens_milli / 1000) as u64
    }

    /// Attempts to consume `bytes` tokens at `now_ms`. Returns `true` if allowed.
    pub fn try_consume(&mut self, bytes: u64, now_ms: u64) -> bool {
        self.refill(now_ms);
        let need = u128::from(bytes) * 1000;
        if self.tokens_milli >= need {
            self.tokens_milli -= need;
            true
        } else {
            false
        }
    }
}

/// Sliding-window detector that auto-demotes flooded PTY channels from Tier 1 to Tier 4
/// (`>64 KiB` in `100 ms`) and restores them to Tier 1 after `250 ms` of quiet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyBulkDetector {
    demote_threshold_bytes: usize,
    window_ms: u64,
    quiet_restore_ms: u64,
    samples: VecDeque<(u64, usize)>,
    window_bytes: usize,
    last_output_ms: Option<u64>,
    demoted: bool,
}

impl Default for PtyBulkDetector {
    fn default() -> Self {
        Self::new(
            DEFAULT_PTY_DEMOTE_BYTES,
            DEFAULT_PTY_DEMOTE_WINDOW_MS,
            DEFAULT_PTY_RESTORE_QUIET_MS,
        )
    }
}

impl PtyBulkDetector {
    /// Creates a detector with custom threshold, sliding window, and quiet restore duration.
    pub fn new(demote_threshold_bytes: usize, window_ms: u64, quiet_restore_ms: u64) -> Self {
        Self {
            demote_threshold_bytes,
            window_ms,
            quiet_restore_ms,
            samples: VecDeque::new(),
            window_bytes: 0,
            last_output_ms: None,
            demoted: false,
        }
    }

    /// Records `bytes` of PTY output at monotonic timestamp `now_ms` and returns the effective tier.
    pub fn record_output(&mut self, bytes: usize, now_ms: u64) -> QosTier {
        if self.demoted
            && self
                .last_output_ms
                .is_some_and(|last| now_ms.saturating_sub(last) >= self.quiet_restore_ms)
        {
            self.demoted = false;
            self.samples.clear();
            self.window_bytes = 0;
        }

        self.evict_expired(now_ms);
        if bytes > 0 {
            self.samples.push_back((now_ms, bytes));
            self.window_bytes = self.window_bytes.saturating_add(bytes);
            self.last_output_ms = Some(now_ms);
            if self.window_bytes > self.demote_threshold_bytes {
                self.demoted = true;
            }
        }
        self.current_tier()
    }

    /// Checks whether enough quiet time has elapsed at `now_ms` to restore a demoted PTY to Tier 1.
    pub fn poll_restore(&mut self, now_ms: u64) -> QosTier {
        self.evict_expired(now_ms);
        if self.demoted
            && self
                .last_output_ms
                .is_some_and(|last| now_ms.saturating_sub(last) >= self.quiet_restore_ms)
        {
            self.demoted = false;
            self.samples.clear();
            self.window_bytes = 0;
        }
        self.current_tier()
    }

    /// Returns whether this PTY is currently demoted to Tier 4.
    #[inline]
    pub fn is_demoted(&self) -> bool {
        self.demoted
    }

    /// Current effective [`QosTier`] (`Tier4BulkPty` when demoted, else `Tier1InteractivePty`).
    #[inline]
    pub fn current_tier(&self) -> QosTier {
        if self.demoted {
            QosTier::Tier4BulkPty
        } else {
            QosTier::Tier1InteractivePty
        }
    }

    /// Total bytes observed within the active sliding window.
    #[inline]
    pub fn window_bytes(&self) -> usize {
        self.window_bytes
    }

    fn evict_expired(&mut self, now_ms: u64) {
        while let Some(&(ts, len)) = self.samples.front() {
            if now_ms.saturating_sub(ts) > self.window_ms {
                self.samples.pop_front();
                self.window_bytes = self.window_bytes.saturating_sub(len);
            } else {
                break;
            }
        }
    }
}

/// Configuration for [`QosScheduler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerConfig {
    /// Strict-priority Tier-0 token bucket refill rate in bytes/sec.
    pub tier0_rate_bps: u64,
    /// Strict-priority Tier-0 token bucket burst size in bytes.
    pub tier0_burst_bytes: u64,
    /// DRR quanta in bytes for Tiers 1..=5.
    pub drr_quanta: [usize; 5],
    /// Connection-level `MAX_DATA` credit floor reserved exclusively for Tiers 0–2.
    pub reserved_interactive_credit: u64,
    /// Initial connection-level `MAX_DATA` credit (`u64::MAX` for unbounded).
    pub initial_connection_credit: u64,
    /// Dynamic PTY bulk demotion threshold in bytes.
    pub pty_demote_bytes: usize,
    /// Dynamic PTY bulk demotion sliding window in ms.
    pub pty_demote_window_ms: u64,
    /// Quiet period in ms before restoring a demoted PTY to Tier 1.
    pub pty_restore_quiet_ms: u64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            tier0_rate_bps: DEFAULT_TIER0_RATE_BPS,
            tier0_burst_bytes: DEFAULT_TIER0_BURST_BYTES,
            drr_quanta: DEFAULT_DRR_QUANTA,
            reserved_interactive_credit: RESERVED_INTERACTIVE_CREDIT,
            initial_connection_credit: u64::MAX,
            pty_demote_bytes: DEFAULT_PTY_DEMOTE_BYTES,
            pty_demote_window_ms: DEFAULT_PTY_DEMOTE_WINDOW_MS,
            pty_restore_quiet_ms: DEFAULT_PTY_RESTORE_QUIET_MS,
        }
    }
}

/// An item queued inside [`QosScheduler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledItem<T = Frame> {
    pub channel_id: Option<u64>,
    pub tier: QosTier,
    pub wire_len: usize,
    pub payload: T,
}

/// Strict Priority (Tier 0) + Weighted Deficit Round Robin (Tiers 1–5) packet/frame scheduler.
#[derive(Debug, Clone)]
pub struct QosScheduler<T = Frame> {
    config: SchedulerConfig,
    tier0_queue: VecDeque<ScheduledItem<T>>,
    tier0_bucket: TokenBucket,
    drr_queues: [VecDeque<ScheduledItem<T>>; 5],
    drr_deficits: [usize; 5],
    drr_cursor: usize,
    cursor_credited: bool,
    conn_credit: u64,
    pty_detectors: BTreeMap<u64, PtyBulkDetector>,
}

impl<T> Default for QosScheduler<T> {
    fn default() -> Self {
        Self::new(SchedulerConfig::default())
    }
}

impl<T> QosScheduler<T> {
    /// Creates a new scheduler with the provided [`SchedulerConfig`].
    pub fn new(config: SchedulerConfig) -> Self {
        let tier0_bucket = TokenBucket::new(config.tier0_rate_bps, config.tier0_burst_bytes);
        let conn_credit = config.initial_connection_credit;
        Self {
            config,
            tier0_queue: VecDeque::new(),
            tier0_bucket,
            drr_queues: std::array::from_fn(|_| VecDeque::new()),
            drr_deficits: [0; 5],
            drr_cursor: 0,
            cursor_credited: false,
            conn_credit,
            pty_detectors: BTreeMap::new(),
        }
    }

    /// Sets the current connection-level `MAX_DATA` credit window.
    #[inline]
    pub fn set_connection_credit(&mut self, credit_bytes: u64) {
        self.conn_credit = credit_bytes;
    }

    /// Increases connection-level `MAX_DATA` credit (e.g., on `MAX_DATA` frame receipt).
    #[inline]
    pub fn add_connection_credit(&mut self, delta_bytes: u64) {
        self.conn_credit = self.conn_credit.saturating_add(delta_bytes);
    }

    /// Current available connection-level `MAX_DATA` credit.
    #[inline]
    pub fn connection_credit(&self) -> u64 {
        self.conn_credit
    }

    /// Enqueues an item at the given [`QosTier`] with accounted `wire_len`.
    pub fn enqueue(&mut self, channel_id: Option<u64>, tier: QosTier, wire_len: usize, payload: T) {
        let item = ScheduledItem {
            channel_id,
            tier,
            wire_len,
            payload,
        };
        match tier.drr_index() {
            None => self.tier0_queue.push_back(item),
            Some(idx) => self.drr_queues[idx].push_back(item),
        }
    }

    /// Records PTY output for `channel_id` at `now_ms`, updating its bulk demotion state.
    ///
    /// Returns the effective [`QosTier`] (`Tier1InteractivePty` or `Tier4BulkPty`).
    /// If the tier transitions, queued items for `channel_id` are automatically reprioritized.
    pub fn record_pty_output(&mut self, channel_id: u64, bytes: usize, now_ms: u64) -> QosTier {
        let detector = self.pty_detectors.entry(channel_id).or_insert_with(|| {
            PtyBulkDetector::new(
                self.config.pty_demote_bytes,
                self.config.pty_demote_window_ms,
                self.config.pty_restore_quiet_ms,
            )
        });
        let prev = detector.current_tier();
        let next = detector.record_output(bytes, now_ms);
        if prev != next {
            self.reprioritize_channel(channel_id, next);
        }
        next
    }

    /// Polls all tracked PTY channels at `now_ms` for quiet-period restoration to Tier 1.
    ///
    /// Returns `(channel_id, QosTier::Tier1InteractivePty)` for each restored channel.
    pub fn poll_pty_restores(&mut self, now_ms: u64) -> Vec<(u64, QosTier)> {
        let mut restored = Vec::new();
        for (&ch_id, detector) in &mut self.pty_detectors {
            let prev = detector.current_tier();
            let next = detector.poll_restore(now_ms);
            if prev != next {
                restored.push((ch_id, next));
            }
        }
        for &(ch_id, tier) in &restored {
            self.reprioritize_channel(ch_id, tier);
        }
        restored
    }

    /// Returns the current bulk detector tier for a tracked PTY channel, if any.
    pub fn pty_tier(&self, channel_id: u64) -> Option<QosTier> {
        self.pty_detectors.get(&channel_id).map(|d| d.current_tier())
    }

    /// Removes a closed PTY channel's bulk detector state.
    pub fn remove_pty_channel(&mut self, channel_id: u64) {
        self.pty_detectors.remove(&channel_id);
    }

    /// Moves all queued items belonging to `channel_id` into `new_tier`, preserving relative order.
    pub fn reprioritize_channel(&mut self, channel_id: u64, new_tier: QosTier) {
        let mut moved = Vec::new();

        // Drain matching items from Tier 0 if moving out of Tier 0
        if new_tier != QosTier::Tier0Control {
            Self::extract_channel(&mut self.tier0_queue, channel_id, &mut moved);
        }
        for (idx, q) in self.drr_queues.iter_mut().enumerate() {
            if new_tier.drr_index() != Some(idx) {
                Self::extract_channel(q, channel_id, &mut moved);
                if q.is_empty() {
                    self.drr_deficits[idx] = 0;
                }
            }
        }

        for mut item in moved {
            item.tier = new_tier;
            match new_tier.drr_index() {
                None => self.tier0_queue.push_back(item),
                Some(idx) => self.drr_queues[idx].push_back(item),
            }
        }
    }

    fn extract_channel(
        queue: &mut VecDeque<ScheduledItem<T>>,
        channel_id: u64,
        out: &mut Vec<ScheduledItem<T>>,
    ) {
        let mut kept = VecDeque::with_capacity(queue.len());
        while let Some(item) = queue.pop_front() {
            if item.channel_id == Some(channel_id) {
                out.push(item);
            } else {
                kept.push_back(item);
            }
        }
        *queue = kept;
    }

    /// Returns whether `tier` is permitted to spend `wire_len` bytes from `conn_credit`,
    /// enforcing the 256 KiB floor reserved for Tiers 0–2.
    #[inline]
    pub fn can_spend_credit(&self, tier: QosTier, wire_len: usize) -> bool {
        let needed = wire_len as u64;
        if tier.is_interactive_reserved() {
            self.conn_credit >= needed
        } else {
            self.conn_credit
                .checked_sub(needed)
                .is_some_and(|rem| rem >= self.config.reserved_interactive_credit)
        }
    }

    /// Dequeues the next eligible item according to Strict Priority (Tier 0 + token bucket)
    /// and Weighted DRR (Tiers 1–5), respecting the connection `MAX_DATA` credit floor.
    pub fn dequeue(&mut self, now_ms: u64) -> Option<ScheduledItem<T>> {
        // 1. Strict priority Tier 0 (guarded by token bucket + connection credit)
        if let Some(front) = self.tier0_queue.front() {
            let len = front.wire_len;
            if self.can_spend_credit(QosTier::Tier0Control, len)
                && self.tier0_bucket.try_consume(len as u64, now_ms)
            {
                let item = self.tier0_queue.pop_front()?;
                self.conn_credit = self.conn_credit.saturating_sub(len as u64);
                return Some(item);
            }
        }

        // 2. Weighted DRR across Tiers 1..=5
        let mut non_empty_count = 0usize;
        let mut eligible_count = 0usize;
        let mut sole_eligible_idx = 0usize;
        for (idx, q) in self.drr_queues.iter().enumerate() {
            if let Some(item) = q.front() {
                non_empty_count += 1;
                let tier = Self::tier_from_drr_index(idx);
                if self.can_spend_credit(tier, item.wire_len) {
                    eligible_count += 1;
                    sole_eligible_idx = idx;
                }
            }
        }
        if eligible_count == 0 {
            return None;
        }

        // O(1) fast path when only one DRR queue is non-empty (e.g. solo Tier-5 bulk transfer)
        // or only one DRR queue is currently eligible to spend connection credit.
        if non_empty_count == 1 || eligible_count == 1 {
            let idx = sole_eligible_idx;
            if non_empty_count == 1 {
                for (i, d) in self.drr_deficits.iter_mut().enumerate() {
                    if i != idx {
                        *d = 0;
                    }
                }
            }
            self.drr_cursor = idx;
            let front_len = self.drr_queues[idx].front()?.wire_len;
            if !self.cursor_credited {
                self.drr_deficits[idx] =
                    self.drr_deficits[idx].saturating_add(self.config.drr_quanta[idx]);
                self.cursor_credited = true;
            }
            if front_len > self.drr_deficits[idx] {
                self.drr_deficits[idx] = front_len;
            }
            let item = self.drr_queues[idx].pop_front()?;
            self.drr_deficits[idx] -= front_len;
            self.conn_credit = self.conn_credit.saturating_sub(front_len as u64);
            if self.drr_queues[idx].is_empty() || self.drr_deficits[idx] == 0 {
                if self.drr_queues[idx].is_empty() {
                    self.drr_deficits[idx] = 0;
                }
                self.cursor_credited = false;
                self.drr_cursor = (idx + 1) % 5;
            }
            return Some(item);
        }

        // Multiple eligible DRR queues: run at most one full revolution of 5 slots; if no queue
        // can yet satisfy its front item, fast-forward all eligible queues by the exact minimum
        // number of full rounds needed so the next revolution dequeues in O(1) while preserving
        // exact weighted DRR fairness ratios.
        let mut steps_since_skip = 0usize;
        loop {
            let idx = self.drr_cursor;
            if self.drr_queues[idx].is_empty() {
                self.drr_deficits[idx] = 0;
                self.cursor_credited = false;
                self.drr_cursor = (idx + 1) % 5;
                steps_since_skip += 1;
            } else {
                let tier = Self::tier_from_drr_index(idx);
                let front_len = self.drr_queues[idx].front()?.wire_len;
                if !self.can_spend_credit(tier, front_len) {
                    self.cursor_credited = false;
                    self.drr_cursor = (idx + 1) % 5;
                    steps_since_skip += 1;
                } else {
                    if !self.cursor_credited {
                        self.drr_deficits[idx] =
                            self.drr_deficits[idx].saturating_add(self.config.drr_quanta[idx]);
                        self.cursor_credited = true;
                    }

                    if front_len <= self.drr_deficits[idx] {
                        let item = self.drr_queues[idx].pop_front()?;
                        self.drr_deficits[idx] -= front_len;
                        self.conn_credit = self.conn_credit.saturating_sub(front_len as u64);
                        if self.drr_queues[idx].is_empty() {
                            self.drr_deficits[idx] = 0;
                            self.cursor_credited = false;
                            self.drr_cursor = (idx + 1) % 5;
                        }
                        return Some(item);
                    } else {
                        self.cursor_credited = false;
                        self.drr_cursor = (idx + 1) % 5;
                        steps_since_skip += 1;
                    }
                }
            }

            if steps_since_skip >= 5 {
                let mut min_rounds = usize::MAX;
                for (q_idx, q) in self.drr_queues.iter().enumerate() {
                    if let Some(item) = q.front() {
                        let tier = Self::tier_from_drr_index(q_idx);
                        if self.can_spend_credit(tier, item.wire_len) {
                            let quantum = self.config.drr_quanta[q_idx].max(1);
                            let needed = item.wire_len.saturating_sub(self.drr_deficits[q_idx]);
                            let rounds = needed.div_ceil(quantum);
                            min_rounds = min_rounds.min(rounds);
                        }
                    }
                }
                let skip_rounds = min_rounds.saturating_sub(1);
                if skip_rounds > 0 && min_rounds != usize::MAX {
                    for (q_idx, q) in self.drr_queues.iter().enumerate() {
                        if let Some(item) = q.front() {
                            let tier = Self::tier_from_drr_index(q_idx);
                            if self.can_spend_credit(tier, item.wire_len) {
                                let quantum = self.config.drr_quanta[q_idx].max(1);
                                self.drr_deficits[q_idx] = self.drr_deficits[q_idx]
                                    .saturating_add(skip_rounds.saturating_mul(quantum));
                            }
                        }
                    }
                }
                steps_since_skip = 0;
            }
        }
    }

    /// Total number of items queued across all tiers.
    pub fn len(&self) -> usize {
        self.tier0_queue.len() + self.drr_queues.iter().map(VecDeque::len).sum::<usize>()
    }

    /// Returns `true` if all tier queues are empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of items queued in a specific tier.
    pub fn tier_len(&self, tier: QosTier) -> usize {
        match tier.drr_index() {
            None => self.tier0_queue.len(),
            Some(idx) => self.drr_queues[idx].len(),
        }
    }

    /// Returns available Tier-0 token bucket bytes at `now_ms`.
    pub fn tier0_available_tokens(&mut self, now_ms: u64) -> u64 {
        self.tier0_bucket.available_bytes(now_ms)
    }

    #[inline]
    const fn tier_from_drr_index(idx: usize) -> QosTier {
        match idx {
            0 => QosTier::Tier1InteractivePty,
            1 => QosTier::Tier2Rpc,
            2 => QosTier::Tier3Forward,
            3 => QosTier::Tier4BulkPty,
            _ => QosTier::Tier5Background,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier0_strict_preemption_and_token_bucket() {
        let cfg = SchedulerConfig {
            tier0_rate_bps: 1000,   // 1 byte/ms
            tier0_burst_bytes: 100, // 100 B burst
            ..Default::default()
        };
        let mut sched = QosScheduler::<&str>::new(cfg);

        // Flood Tier 5 and Tier 1
        sched.enqueue(Some(5), QosTier::Tier5Background, 1000, "bulk");
        sched.enqueue(Some(1), QosTier::Tier1InteractivePty, 100, "pty");
        // Enqueue 2 Tier-0 items totaling 120 bytes (first 60 fits burst, second 60 waits)
        sched.enqueue(None, QosTier::Tier0Control, 60, "ctrl-c-1");
        sched.enqueue(None, QosTier::Tier0Control, 60, "ctrl-c-2");

        // At t=0: first Tier-0 preempts everything (40 B tokens left)
        let first = sched.dequeue(0).unwrap();
        assert_eq!(first.payload, "ctrl-c-1");

        // Second Tier-0 needs 60 B but only 40 B left -> Tier 1 runs instead of stalling link
        let second = sched.dequeue(0).unwrap();
        assert_eq!(second.payload, "pty");

        // Advance 20 ms -> +20 B refilled (40 + 20 = 60 B) -> Tier 0 preempts Tier 5!
        let third = sched.dequeue(20).unwrap();
        assert_eq!(third.payload, "ctrl-c-2");

        // Finally Tier 5 runs
        let fourth = sched.dequeue(20).unwrap();
        assert_eq!(fourth.payload, "bulk");
        assert!(sched.dequeue(20).is_none());
    }

    #[test]
    fn weighted_drr_ratios_across_tiers() {
        let mut sched = QosScheduler::<u8>::default();
        // Enqueue 64 x 1 KiB packets in Tier 1 (quantum 16 KiB) and Tier 5 (quantum 1 KiB)
        for _ in 0..64 {
            sched.enqueue(Some(1), QosTier::Tier1InteractivePty, 1024, 1);
            sched.enqueue(Some(5), QosTier::Tier5Background, 1024, 5);
        }

        // First 17 dequeues should be exactly 16 from Tier 1 and 1 from Tier 5
        let mut t1 = 0usize;
        let mut t5 = 0usize;
        for _ in 0..17 {
            let item = sched.dequeue(0).unwrap();
            if item.payload == 1 {
                t1 += 1;
            } else {
                t5 += 1;
            }
        }
        assert_eq!(t1, 16);
        assert_eq!(t5, 1);

        // Over 34 dequeues: 32 vs 2
        for _ in 0..17 {
            let item = sched.dequeue(0).unwrap();
            if item.payload == 1 {
                t1 += 1;
            } else {
                t5 += 1;
            }
        }
        assert_eq!(t1, 32);
        assert_eq!(t5, 2);
    }

    #[test]
    fn max_data_256kib_credit_floor_protects_tiers_0_to_2() {
        let cfg = SchedulerConfig {
            initial_connection_credit: RESERVED_INTERACTIVE_CREDIT + 4096,
            ..Default::default()
        };
        let mut sched = QosScheduler::<&str>::new(cfg);

        sched.enqueue(Some(10), QosTier::Tier5Background, 4096, "sftp-1");
        sched.enqueue(Some(20), QosTier::Tier3Forward, 1024, "tcp-fwd-1");
        sched.enqueue(Some(20), QosTier::Tier3Forward, 3072, "tcp-fwd-2");

        // Tier 3 (higher priority & quantum) consumes the 4096 B headroom above the 256 KiB floor
        assert_eq!(sched.dequeue(0).unwrap().payload, "tcp-fwd-1");
        assert_eq!(sched.dequeue(0).unwrap().payload, "tcp-fwd-2");
        assert_eq!(sched.connection_credit(), RESERVED_INTERACTIVE_CREDIT);

        // Tier 5 (and any new Tier 3) is strictly blocked by the 256 KiB reserved floor!
        sched.enqueue(Some(20), QosTier::Tier3Forward, 64, "tcp-fwd-3");
        assert!(sched.dequeue(0).is_none());

        // Tiers 0, 1, and 2 can STILL transmit immediately using the reserved 256 KiB!
        sched.enqueue(Some(1), QosTier::Tier1InteractivePty, 1024, "pty-out");
        sched.enqueue(Some(2), QosTier::Tier2Rpc, 2048, "rpc-sign");
        sched.enqueue(None, QosTier::Tier0Control, 64, "ctrl-c");

        assert_eq!(sched.dequeue(0).unwrap().payload, "ctrl-c");
        assert_eq!(sched.dequeue(0).unwrap().payload, "pty-out");
        assert_eq!(sched.dequeue(0).unwrap().payload, "rpc-sign");

        // Still blocked for Tier 3/5 until peer grants enough MAX_DATA credit above floor
        assert!(sched.dequeue(0).is_none());

        sched.add_connection_credit(10_000);
        // Now Tier 3 & Tier 5 resume
        assert_eq!(sched.dequeue(0).unwrap().payload, "tcp-fwd-3");
        assert_eq!(sched.dequeue(0).unwrap().payload, "sftp-1");
    }

    #[test]
    fn pty_bulk_demotion_and_quiet_restore() {
        let mut sched = QosScheduler::<&str>::default();

        // Exactly 64 KiB in 100 ms does NOT demote (>64 KiB required)
        assert_eq!(
            sched.record_pty_output(1, 32 * 1024, 10),
            QosTier::Tier1InteractivePty
        );
        assert_eq!(
            sched.record_pty_output(1, 32 * 1024, 50),
            QosTier::Tier1InteractivePty
        );

        // Queue a PTY item while still Tier 1
        sched.enqueue(Some(1), QosTier::Tier1InteractivePty, 512, "pty-chunk");
        assert_eq!(sched.tier_len(QosTier::Tier1InteractivePty), 1);

        // 1 more byte within 100 ms window -> demotes to Tier 4 & moves queued item!
        assert_eq!(
            sched.record_pty_output(1, 1, 90),
            QosTier::Tier4BulkPty
        );
        assert_eq!(sched.tier_len(QosTier::Tier1InteractivePty), 0);
        assert_eq!(sched.tier_len(QosTier::Tier4BulkPty), 1);

        // After 249 ms quiet -> still demoted
        assert!(sched.poll_pty_restores(90 + 249).is_empty());
        assert_eq!(sched.pty_tier(1), Some(QosTier::Tier4BulkPty));

        // After 250 ms quiet -> restored to Tier 1 & queued item promoted back!
        let restored = sched.poll_pty_restores(90 + 250);
        assert_eq!(restored, vec![(1, QosTier::Tier1InteractivePty)]);
        assert_eq!(sched.tier_len(QosTier::Tier1InteractivePty), 1);
        assert_eq!(sched.tier_len(QosTier::Tier4BulkPty), 0);
    }

    #[test]
    fn pty_detector_sliding_window_expiry() {
        let mut det = PtyBulkDetector::default();
        // 40 KiB at t=0, 40 KiB at t=101 -> first sample expired (>100ms), never exceeds 64 KiB
        assert_eq!(det.record_output(40 * 1024, 0), QosTier::Tier1InteractivePty);
        assert_eq!(det.record_output(40 * 1024, 101), QosTier::Tier1InteractivePty);
        assert!(!det.is_demoted());
    }

    #[test]
    fn qos_tier_rfc9218_mapping_and_roundtrip() {
        let expected = [
            (QosTier::Tier0Control, 0, 0),
            (QosTier::Tier1InteractivePty, 1, 1),
            (QosTier::Tier2Rpc, 2, 2),
            (QosTier::Tier3Forward, 3, 3),
            (QosTier::Tier4BulkPty, 4, 5),
            (QosTier::Tier5Background, 5, 7),
        ];
        for (tier, wire, urgency) in expected {
            assert_eq!(tier.as_u8(), wire);
            assert_eq!(QosTier::try_from(wire).unwrap(), tier);
            assert_eq!(tier.rfc9218_urgency(), urgency);
        }
        assert_eq!(QosTier::try_from(6), Err(ProtocolError::UnknownQosTier(6)));
    }

    #[test]
    fn solo_tier5_large_chunk_fast_forwards_in_o1_and_multi_tier_large_preserves_ratio() {
        let mut sched = QosScheduler::<u8>::default();
        // Solo Tier 5 with 100 x 16 MiB chunks: would take ~1.6M spin iterations without O(1) fast-forward.
        for _ in 0..100 {
            sched.enqueue(Some(5), QosTier::Tier5Background, 16 * 1024 * 1024, 5);
        }
        for _ in 0..100 {
            assert_eq!(sched.dequeue(0).unwrap().payload, 5);
        }
        assert!(sched.dequeue(0).is_none());

        // Multi-tier large chunks (64 KiB each): Tier 1 (16 KiB quantum) vs Tier 5 (1 KiB quantum)
        // must preserve exact 16:1 ratio while skipping empty rounds in O(1).
        for _ in 0..32 {
            sched.enqueue(Some(1), QosTier::Tier1InteractivePty, 64 * 1024, 1);
            sched.enqueue(Some(5), QosTier::Tier5Background, 64 * 1024, 5);
        }
        let mut t1 = 0usize;
        let mut t5 = 0usize;
        for _ in 0..17 {
            if sched.dequeue(0).unwrap().payload == 1 {
                t1 += 1;
            } else {
                t5 += 1;
            }
        }
        assert_eq!(t1, 16);
        assert_eq!(t5, 1);
    }
}
