//! Adaptive Flood Coalescer: switches transparently between 100% lossless raw Plane A passthrough
//! and <=20 Hz viewport snapshots when output backlog exceeds `max(64 KiB, 2 * BDP)`.

use crate::observer::PassiveVtObserver;
use bytes::Bytes;
use std::time::{Duration, Instant};

/// Configuration for [`AdaptiveFloodCoalescer`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloodConfig {
    /// Minimum wire backlog threshold before entering coalescing mode (default: 64 KiB).
    pub min_high_water_mark: usize,
    /// Multiplier applied to BDP when computing `high_water_mark = max(min, mult * bdp)`.
    pub bdp_multiplier: usize,
    /// Hysteresis ratio (`low_water_mark = high_water_mark * ratio`) to resume raw streaming.
    pub low_water_ratio: f64,
    /// Minimum interval between emitted viewport snapshots during flood (default: 50 ms => <=20 Hz).
    pub coalesce_interval: Duration,
}

impl Default for FloodConfig {
    fn default() -> Self {
        Self {
            min_high_water_mark: 64 * 1024,
            bdp_multiplier: 2,
            low_water_ratio: 0.25,
            coalesce_interval: Duration::from_millis(50),
        }
    }
}

/// Output action produced by [`AdaptiveFloodCoalescer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloodAction {
    /// Normal lossless mode: forward raw PTY bytes verbatim.
    ForwardRaw(Bytes),
    /// Coalescing mode, rate-limited (<20 Hz): bytes are archived in the ring log and observer only.
    Suppress,
    /// Coalescing mode snapshot emission (<=20 Hz).
    EmitCoalesced {
        seq_start: u64,
        seq_end: u64,
        skipped_bytes: u64,
        snapshot_ansi: Vec<u8>,
    },
    /// Flood drained or interrupted: emit authoritative final snapshot + clean tombstone and resume raw streaming.
    ResumeRaw {
        seq_start: u64,
        seq_end: u64,
        skipped_bytes: u64,
        snapshot_ansi: Vec<u8>,
        tombstone_ansi: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoalesceMode {
    Normal,
    Coalescing,
}

/// Monitors wire backlog (`pty_write_seq - client_acked_seq`) and switches dynamically between
/// lossless raw passthrough and <=20 Hz `PassiveVtObserver` viewport snapshots.
#[derive(Debug)]
pub struct AdaptiveFloodCoalescer {
    config: FloodConfig,
    mode: CoalesceMode,
    high_water_mark: usize,
    low_water_mark: usize,
    pty_write_seq: u64,
    client_acked_seq: u64,
    coalesce_seq_start: u64,
    last_emit_at: Option<Instant>,
    dirty_since_emit: bool,
}

impl Default for AdaptiveFloodCoalescer {
    fn default() -> Self {
        Self::new(FloodConfig::default())
    }
}

impl AdaptiveFloodCoalescer {
    /// Construct a new coalescer with the given [`FloodConfig`].
    #[must_use]
    pub fn new(config: FloodConfig) -> Self {
        let hwm = config.min_high_water_mark.max(1024);
        let lwm = compute_low_water_mark(hwm, config.low_water_ratio);
        Self {
            config,
            mode: CoalesceMode::Normal,
            high_water_mark: hwm,
            low_water_mark: lwm,
            pty_write_seq: 0,
            client_acked_seq: 0,
            coalesce_seq_start: 0,
            last_emit_at: None,
            dirty_since_emit: false,
        }
    }

    /// Update the estimated network Bandwidth-Delay Product (in bytes), adjusting
    /// `high_water_mark = max(min_high_water_mark, bdp_multiplier * bdp_bytes)`.
    pub fn update_bdp(&mut self, bdp_bytes: usize) {
        let scaled = bdp_bytes.saturating_mul(self.config.bdp_multiplier);
        self.high_water_mark = self.config.min_high_water_mark.max(scaled).max(1024);
        self.low_water_mark = compute_low_water_mark(self.high_water_mark, self.config.low_water_ratio);
    }

    /// Current high-water mark threshold in bytes.
    #[inline]
    #[must_use]
    pub fn high_water_mark(&self) -> usize {
        self.high_water_mark
    }

    /// Current low-water mark threshold in bytes.
    #[inline]
    #[must_use]
    pub fn low_water_mark(&self) -> usize {
        self.low_water_mark
    }

    /// Returns `true` if currently coalescing flood output.
    #[inline]
    #[must_use]
    pub fn is_coalescing(&self) -> bool {
        self.mode == CoalesceMode::Coalescing
    }

    /// Current unacknowledged wire backlog (`pty_write_seq - client_acked_seq`).
    #[inline]
    #[must_use]
    pub fn backlog(&self) -> u64 {
        self.pty_write_seq.saturating_sub(self.client_acked_seq)
    }

    /// Highest PTY output byte sequence processed.
    #[inline]
    #[must_use]
    pub fn pty_write_seq(&self) -> u64 {
        self.pty_write_seq
    }

    /// Highest client-acknowledged byte sequence.
    #[inline]
    #[must_use]
    pub fn client_acked_seq(&self) -> u64 {
        self.client_acked_seq
    }

    /// Process a chunk of raw PTY output (caller must feed `raw` into `observer.observe(&raw)` first).
    pub fn on_pty_output(
        &mut self,
        raw: Bytes,
        observer: &PassiveVtObserver,
        now: Instant,
    ) -> FloodAction {
        let prev_seq = self.pty_write_seq;
        self.pty_write_seq = self.pty_write_seq.saturating_add(raw.len() as u64);
        let backlog = self.backlog();

        match self.mode {
            CoalesceMode::Normal => {
                if backlog > self.high_water_mark as u64 {
                    self.mode = CoalesceMode::Coalescing;
                    self.coalesce_seq_start = prev_seq;
                    self.last_emit_at = Some(now);
                    self.dirty_since_emit = false;
                    let skipped = self.pty_write_seq.saturating_sub(self.coalesce_seq_start);
                    tracing::debug!(
                        backlog,
                        hwm = self.high_water_mark,
                        "entering adaptive flood coalescing"
                    );
                    FloodAction::EmitCoalesced {
                        seq_start: self.coalesce_seq_start,
                        seq_end: self.pty_write_seq,
                        skipped_bytes: skipped,
                        snapshot_ansi: observer.render_viewport_snapshot(),
                    }
                } else {
                    FloodAction::ForwardRaw(raw)
                }
            }
            CoalesceMode::Coalescing => {
                if backlog <= self.low_water_mark as u64 {
                    return self.finish_coalescing(observer);
                }
                let can_emit = self
                    .last_emit_at
                    .map(|t| now.duration_since(t) >= self.config.coalesce_interval)
                    .unwrap_or(true);
                if can_emit {
                    self.last_emit_at = Some(now);
                    self.dirty_since_emit = false;
                    let skipped = self.pty_write_seq.saturating_sub(self.coalesce_seq_start);
                    FloodAction::EmitCoalesced {
                        seq_start: self.coalesce_seq_start,
                        seq_end: self.pty_write_seq,
                        skipped_bytes: skipped,
                        snapshot_ansi: observer.render_viewport_snapshot(),
                    }
                } else {
                    self.dirty_since_emit = true;
                    FloodAction::Suppress
                }
            }
        }
    }

    /// Periodic tick allowing a rate-limited dirty frame to flush once `coalesce_interval` elapses.
    pub fn poll_tick(&mut self, observer: &PassiveVtObserver, now: Instant) -> Option<FloodAction> {
        if self.mode != CoalesceMode::Coalescing || !self.dirty_since_emit {
            return None;
        }
        let elapsed = self
            .last_emit_at
            .map(|t| now.duration_since(t) >= self.config.coalesce_interval)
            .unwrap_or(true);
        if !elapsed {
            return None;
        }
        self.last_emit_at = Some(now);
        self.dirty_since_emit = false;
        let skipped = self.pty_write_seq.saturating_sub(self.coalesce_seq_start);
        Some(FloodAction::EmitCoalesced {
            seq_start: self.coalesce_seq_start,
            seq_end: self.pty_write_seq,
            skipped_bytes: skipped,
            snapshot_ansi: observer.render_viewport_snapshot(),
        })
    }

    /// Advance the client ACK watermark; if coalescing and backlog has drained below `low_water_mark`,
    /// emits [`FloodAction::ResumeRaw`] with a clean tombstone and returns to lossless raw streaming.
    pub fn on_client_ack(
        &mut self,
        acked_seq: u64,
        observer: &PassiveVtObserver,
    ) -> Option<FloodAction> {
        if acked_seq > self.client_acked_seq {
            self.client_acked_seq = acked_seq.min(self.pty_write_seq);
        }
        if self.mode == CoalesceMode::Coalescing && self.backlog() <= self.low_water_mark as u64 {
            Some(self.finish_coalescing(observer))
        } else {
            None
        }
    }

    /// Immediately exit coalescing on out-of-band interrupt (`Ctrl-C` / `SIGINT`), discarding
    /// queued flood backlog and emitting a clean authoritative resume tombstone if coalescing.
    pub fn reset_on_interrupt(&mut self, observer: &PassiveVtObserver) -> Option<FloodAction> {
        self.client_acked_seq = self.pty_write_seq;
        if self.mode == CoalesceMode::Coalescing {
            Some(self.finish_coalescing(observer))
        } else {
            None
        }
    }

    fn finish_coalescing(&mut self, observer: &PassiveVtObserver) -> FloodAction {
        let seq_start = self.coalesce_seq_start;
        let seq_end = self.pty_write_seq;
        let skipped_bytes = seq_end.saturating_sub(seq_start);
        self.mode = CoalesceMode::Normal;
        self.last_emit_at = None;
        self.dirty_since_emit = false;
        tracing::debug!(
            seq_start,
            seq_end,
            skipped_bytes,
            "exiting flood coalescing; resuming raw stream"
        );
        FloodAction::ResumeRaw {
            seq_start,
            seq_end,
            skipped_bytes,
            snapshot_ansi: observer.render_viewport_snapshot(),
            tombstone_ansi: format_tombstone(skipped_bytes),
        }
    }
}

fn compute_low_water_mark(hwm: usize, ratio: f64) -> usize {
    let clamped = ratio.clamp(0.05, 0.90);
    ((hwm as f64) * clamped) as usize
}

fn format_tombstone(skipped_bytes: u64) -> Vec<u8> {
    let human = if skipped_bytes >= 1024 * 1024 {
        format!("{:.2} MiB", skipped_bytes as f64 / (1024.0 * 1024.0))
    } else if skipped_bytes >= 1024 {
        format!("{:.1} KiB", skipped_bytes as f64 / 1024.0)
    } else {
        format!("{skipped_bytes} B")
    };
    format!("\x1b[2m[nsh: skipped {human} — fetch/search on demand]\x1b[0m\r\n").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_passthrough_then_coalesce_at_20hz_then_resume() {
        let mut obs = PassiveVtObserver::new(24, 80);
        let mut coal = AdaptiveFloodCoalescer::new(FloodConfig::default());
        assert_eq!(coal.high_water_mark(), 64 * 1024);

        // Update BDP to 50 KiB -> HWM becomes 100 KiB.
        coal.update_bdp(50 * 1024);
        assert_eq!(coal.high_water_mark(), 100 * 1024);

        let t0 = Instant::now();
        let small = Bytes::from_static(b"hello world\r\n");
        obs.observe(&small);
        assert_eq!(
            coal.on_pty_output(small.clone(), &obs, t0),
            FloodAction::ForwardRaw(small)
        );
        assert!(!coal.is_coalescing());

        // Push 120 KiB without ACKs -> enters coalescing and emits initial snapshot.
        let flood_chunk = Bytes::from(vec![b'A'; 120 * 1024]);
        obs.observe(&flood_chunk);
        match coal.on_pty_output(flood_chunk, &obs, t0 + Duration::from_millis(10)) {
            FloodAction::EmitCoalesced {
                skipped_bytes,
                snapshot_ansi,
                ..
            } => {
                assert_eq!(skipped_bytes, 120 * 1024);
                assert!(snapshot_ansi.starts_with(b"\x1b[?2026h"));
            }
            other => panic!("expected EmitCoalesced, got {other:?}"),
        }
        assert!(coal.is_coalescing());

        // 10 ms later (< 50 ms interval) -> suppressed!
        let flood2 = Bytes::from(vec![b'B'; 4096]);
        obs.observe(&flood2);
        assert_eq!(
            coal.on_pty_output(flood2, &obs, t0 + Duration::from_millis(20)),
            FloodAction::Suppress
        );

        // 55 ms after last emit (>= 50 ms) -> emits updated snapshot.
        let flood3 = Bytes::from(vec![b'C'; 4096]);
        obs.observe(&flood3);
        assert!(matches!(
            coal.on_pty_output(flood3, &obs, t0 + Duration::from_millis(65)),
            FloodAction::EmitCoalesced { .. }
        ));

        // Client ACKs everything -> emits ResumeRaw with tombstone and returns to normal mode.
        let head = coal.pty_write_seq();
        match coal.on_client_ack(head, &obs) {
            Some(FloodAction::ResumeRaw {
                skipped_bytes,
                tombstone_ansi,
                ..
            }) => {
                assert!(skipped_bytes >= 120 * 1024);
                let tomb = String::from_utf8_lossy(&tombstone_ansi);
                assert!(tomb.contains("skipped"));
            }
            other => panic!("expected ResumeRaw, got {other:?}"),
        }
        assert!(!coal.is_coalescing());

        // Subsequent output passes through raw again.
        let after = Bytes::from_static(b"back to normal\r\n");
        obs.observe(&after);
        assert_eq!(
            coal.on_pty_output(after.clone(), &obs, t0 + Duration::from_millis(100)),
            FloodAction::ForwardRaw(after)
        );
    }

    #[test]
    fn reset_on_interrupt_immediately_exits_coalescing() {
        let mut obs = PassiveVtObserver::new(24, 80);
        let mut coal = AdaptiveFloodCoalescer::default();
        let t0 = Instant::now();
        let flood = Bytes::from(vec![b'X'; 70 * 1024]);
        obs.observe(&flood);
        assert!(matches!(
            coal.on_pty_output(flood, &obs, t0),
            FloodAction::EmitCoalesced { .. }
        ));
        assert!(coal.is_coalescing());

        let resume = coal.reset_on_interrupt(&obs);
        assert!(matches!(resume, Some(FloodAction::ResumeRaw { .. })));
        assert!(!coal.is_coalescing());
        assert_eq!(coal.backlog(), 0);
    }
}
