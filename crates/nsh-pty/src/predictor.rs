//! Client-side fail-closed local prediction engine, shadow edit line, and DEC 2026 atomic overlay renderer.
//!
//! Security & UX invariants:
//! - Fail-closed barrier activates IMMEDIATELY upon sending `\r`, `\n`, `0x1b` (ESC), `0x03` (Ctrl-C),
//!   `0x04` (Ctrl-D), or any CSI sequence (except `Left`/`Right` arrows strictly within Tier 2 shell input).
//! - Stays locked in `Tier0HardOff` (emitting ZERO speculative bytes) until `on_server_state()` advances
//!   `echo_epoch` strictly past the barrier epoch AND confirms a safe echo state.
//! - Every speculative render/reconciliation is wrapped in `CSI ? 2026 h ... CSI ? 2026 l`.
//! - NEVER emits `\n` (zero native scrollback pollution).
//! - Crisp styling for `< 100 ms` unacked elapsed time; subtle dim+underline (`SGR 2;4`) when `>= 100 ms`.

use crate::state::{PredictionTier, PtyStateSnapshot, classify_prediction_tier};
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Elapsed unacked threshold before switching speculative glyphs from crisp to subtle dim+underline.
pub const UNACKED_DIM_THRESHOLD: Duration = Duration::from_millis(100);

/// Result of processing a local client keystroke / input chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredictionOutput {
    /// Monotonic client input sequence assigned to this input chunk.
    pub input_seq: u64,
    /// Authoritative raw input bytes to ship to the server (always identical to the caller's input).
    pub wire_bytes: Vec<u8>,
    /// Atomic DEC 2026 terminal overlay bytes to write locally (guaranteed empty when Tier 0 / barriered;
    /// guaranteed never to contain `\n`).
    pub overlay_ansi: Vec<u8>,
    /// Active prediction tier after processing this input.
    pub tier: PredictionTier,
    /// `true` if this input triggered the fail-closed barrier.
    pub barrier_triggered: bool,
}

#[derive(Debug, Clone)]
struct PendingInput {
    seq: u64,
    sent_at: Instant,
    /// Number of simple appended graphemes (if cleanly append-only) for partial ACK trimming.
    appended_graphemes: Option<usize>,
}

/// Client-side fail-closed local prediction engine & DEC 2026 atomic overlay renderer.
#[derive(Debug)]
pub struct LocalPredictionEngine {
    last_server_state: PtyStateSnapshot,
    terminal_cols: u16,
    /// When `Some(epoch)`, prediction is hard-locked in `Tier0HardOff` until `state.echo_epoch > epoch`
    /// AND `classify_prediction_tier(state, false) != Tier0HardOff`.
    barrier_epoch: Option<u64>,
    next_input_seq: u64,
    /// Current local shadow edit line stored as UAX #29 extended grapheme clusters.
    shadow_graphemes: Vec<String>,
    /// Cursor index within `shadow_graphemes` (`0..=shadow_graphemes.len()`).
    cursor_idx: usize,
    /// 0-indexed `(col, row)` anchor on the terminal where the shadow line starts.
    anchor_col: u16,
    anchor_row: u16,
    /// Whether an unconfirmed speculative overlay is currently rendered on screen.
    overlay_visible: bool,
    /// Whether the currently rendered overlay uses subtle dim+underline styling (`>= 100 ms`).
    rendered_dim: bool,
    /// In-flight unacknowledged predicted inputs.
    pending_inputs: VecDeque<PendingInput>,
    /// Partial UTF-8 bytes carried across single-byte reads.
    utf8_pending: Vec<u8>,
}

impl Default for LocalPredictionEngine {
    fn default() -> Self {
        Self::new(80)
    }
}

impl LocalPredictionEngine {
    /// Create a new fail-closed prediction engine for a terminal of width `terminal_cols`.
    /// Starts safely in `Tier0HardOff` until the server reports an authoritative `PtyStateSnapshot`.
    #[must_use]
    pub fn new(terminal_cols: u16) -> Self {
        Self {
            last_server_state: PtyStateSnapshot::default(),
            terminal_cols: terminal_cols.max(1),
            barrier_epoch: None,
            next_input_seq: 0,
            shadow_graphemes: Vec::new(),
            cursor_idx: 0,
            anchor_col: 0,
            anchor_row: 0,
            overlay_visible: false,
            rendered_dim: false,
            pending_inputs: VecDeque::new(),
            utf8_pending: Vec::new(),
        }
    }

    /// Update the local terminal column width (used to clamp overlays and prevent line-wrap scrolling).
    pub fn set_terminal_cols(&mut self, cols: u16) {
        self.terminal_cols = cols.max(1);
    }

    /// Returns `true` if the fail-closed barrier is currently active.
    #[inline]
    #[must_use]
    pub fn barrier_active(&self) -> bool {
        self.barrier_epoch.is_some()
    }

    /// Current effective [`PredictionTier`].
    #[inline]
    #[must_use]
    pub fn active_tier(&self) -> PredictionTier {
        classify_prediction_tier(&self.last_server_state, self.barrier_active())
    }

    /// Current local shadow edit line text (empty when Tier 0 or no unconfirmed prediction).
    #[must_use]
    pub fn shadow_text(&self) -> String {
        self.shadow_graphemes.concat()
    }

    /// Current cursor grapheme index inside `shadow_text()`.
    #[inline]
    #[must_use]
    pub fn cursor_grapheme_index(&self) -> usize {
        self.cursor_idx
    }

    /// Current display column offset of the cursor within the shadow line (UAX #29 grapheme widths).
    #[must_use]
    pub fn cursor_display_width(&self) -> usize {
        self.shadow_graphemes[..self.cursor_idx]
            .iter()
            .map(|g| UnicodeWidthStr::width(g.as_str()))
            .sum()
    }

    /// Total display column width of the shadow edit line (UAX #29 grapheme widths).
    #[must_use]
    pub fn shadow_display_width(&self) -> usize {
        self.shadow_graphemes
            .iter()
            .map(|g| UnicodeWidthStr::width(g.as_str()))
            .sum()
    }

    /// Returns `true` if a speculative overlay is currently visible on the local terminal.
    #[inline]
    #[must_use]
    pub fn overlay_visible(&self) -> bool {
        self.overlay_visible
    }

    /// Update authoritative server PTY state.
    ///
    /// Releases an active fail-closed barrier ONLY when `state.echo_epoch` advances strictly past
    /// the barrier epoch AND `classify_prediction_tier(state, false) != Tier0HardOff`.
    ///
    /// Returns optional DEC 2026 cleanup ANSI bytes if a transition into `Tier0HardOff` requires
    /// erasing an active speculative overlay.
    pub fn on_server_state(&mut self, state: &PtyStateSnapshot) -> Vec<u8> {
        self.last_server_state = state.clone();

        if let Some(b_epoch) = self.barrier_epoch
            && state.echo_epoch > b_epoch
            && classify_prediction_tier(state, false) != PredictionTier::Tier0HardOff
        {
            self.barrier_epoch = None;
        }

        let tier = self.active_tier();
        if tier == PredictionTier::Tier0HardOff {
            let clear = self.clear_overlay_and_reset();
            return clear;
        }

        if !self.overlay_visible {
            self.anchor_col = state.cursor_x;
            self.anchor_row = state.cursor_y;
        }

        Vec::new()
    }

    /// Process local user input bytes and return raw wire bytes plus any atomic DEC 2026 overlay diff.
    ///
    /// **Fail-closed guarantee:** When `barrier_active()` is true, or `input` triggers the barrier
    /// (`\r`, `\n`, `0x1b`, `0x03`, `0x04`, or CSI), or `active_tier() == Tier0HardOff`, zero
    /// speculative characters are echoed or retained in the shadow buffer.
    pub fn on_local_input(&mut self, input: &[u8], now: Instant) -> PredictionOutput {
        self.next_input_seq = self.next_input_seq.saturating_add(1);
        let input_seq = self.next_input_seq;
        let wire_bytes = input.to_vec();

        if input.is_empty() {
            return PredictionOutput {
                input_seq,
                wire_bytes,
                overlay_ansi: Vec::new(),
                tier: self.active_tier(),
                barrier_triggered: false,
            };
        }

        let current_tier = self.active_tier();

        // Check for Tier-2 safe Left/Right arrow CSI before general ESC/CSI barrier check.
        if current_tier == PredictionTier::Tier2SemanticShell
            && !self.barrier_active()
            && self.utf8_pending.is_empty()
            && (input == b"\x1b[D" || input == b"\x1b[C")
        {
            if !self.overlay_visible {
                self.anchor_col = self.last_server_state.cursor_x;
                self.anchor_row = self.last_server_state.cursor_y;
            }
            if input == b"\x1b[D" {
                self.cursor_idx = self.cursor_idx.saturating_sub(1);
            } else if self.cursor_idx < self.shadow_graphemes.len() {
                self.cursor_idx += 1;
            }
            self.pending_inputs.push_back(PendingInput {
                seq: input_seq,
                sent_at: now,
                appended_graphemes: None,
            });
            let overlay_ansi = self.render_overlay_diff(now);
            return PredictionOutput {
                input_seq,
                wire_bytes,
                overlay_ansi,
                tier: current_tier,
                barrier_triggered: false,
            };
        }

        // Fail-closed barrier check: triggers IMMEDIATELY on \r, \n, ESC, Ctrl-C, Ctrl-D, VINTR, VEOF, or any CSI.
        if self.contains_barrier_trigger(input) {
            let clear_ansi = self.activate_barrier();
            return PredictionOutput {
                input_seq,
                wire_bytes,
                overlay_ansi: clear_ansi,
                tier: PredictionTier::Tier0HardOff,
                barrier_triggered: true,
            };
        }

        // If already Tier 0 or barriered: leak ZERO bytes!
        if current_tier == PredictionTier::Tier0HardOff {
            self.utf8_pending.clear();
            return PredictionOutput {
                input_seq,
                wire_bytes,
                overlay_ansi: Vec::new(),
                tier: PredictionTier::Tier0HardOff,
                barrier_triggered: false,
            };
        }

        // Anchor shadow edit line at current server cursor when starting a fresh prediction burst.
        if !self.overlay_visible && self.shadow_graphemes.is_empty() {
            self.anchor_col = self.last_server_state.cursor_x;
            self.anchor_row = self.last_server_state.cursor_y;
        }

        let verase = self.last_server_state.cc_verase;
        let vkill = self.last_server_state.cc_vkill;
        let vwerase = self.last_server_state.cc_vwerase;

        let mut simple_append_count: Option<usize> = Some(0);
        let mut idx = 0usize;

        while idx < input.len() {
            let b = input[idx];

            // Flush any pending multi-byte UTF-8 sequence if this byte is a continuation or high byte.
            if !self.utf8_pending.is_empty() || b >= 0x80 {
                self.utf8_pending.push(b);
                idx += 1;
                match std::str::from_utf8(&self.utf8_pending) {
                    Ok(valid_s) => {
                        let s = valid_s.to_owned();
                        self.utf8_pending.clear();
                        let added = self.insert_printable_str(&s);
                        if let Some(ref mut c) = simple_append_count {
                            if self.cursor_idx == self.shadow_graphemes.len() {
                                *c += added;
                            } else {
                                simple_append_count = None;
                            }
                        }
                    }
                    Err(e) => {
                        if e.error_len().is_some() {
                            // Invalid UTF-8 byte sequence: fail closed via barrier.
                            self.utf8_pending.clear();
                            let clear_ansi = self.activate_barrier();
                            return PredictionOutput {
                                input_seq,
                                wire_bytes,
                                overlay_ansi: clear_ansi,
                                tier: PredictionTier::Tier0HardOff,
                                barrier_triggered: true,
                            };
                        }
                        // Incomplete valid UTF-8 prefix; wait for remaining bytes.
                    }
                }
                continue;
            }

            // ASCII handling.
            if (0x20..=0x7e).contains(&b) {
                // Batch contiguous printable ASCII for proper grapheme clustering.
                let start = idx;
                while idx < input.len() && (0x20..=0x7e).contains(&input[idx]) {
                    idx += 1;
                }
                let ascii_str = std::str::from_utf8(&input[start..idx]).expect("valid ASCII");
                let at_end = self.cursor_idx == self.shadow_graphemes.len();
                let added = self.insert_printable_str(ascii_str);
                if let Some(ref mut c) = simple_append_count {
                    if at_end {
                        *c += added;
                    } else {
                        simple_append_count = None;
                    }
                }
                continue;
            }

            idx += 1;
            simple_append_count = None;

            // Backspace (DEL 0x7f, BS 0x08, or kernel VERASE).
            if b == 0x7f || b == 0x08 || b == verase {
                if self.cursor_idx > 0 {
                    self.cursor_idx -= 1;
                    self.shadow_graphemes.remove(self.cursor_idx);
                }
                continue;
            }

            // Ctrl-U (0x15 or kernel VKILL): kill line to cursor.
            if b == 0x15 || b == vkill {
                self.shadow_graphemes.drain(0..self.cursor_idx);
                self.cursor_idx = 0;
                continue;
            }

            // Ctrl-W (0x17 or kernel VWERASE): erase preceding word.
            if b == 0x17 || b == vwerase {
                self.erase_word_before_cursor();
                continue;
            }

            // Ctrl-A (0x01) / Ctrl-E (0x05): start/end of line in Tier 2 (or Tier 1 if shell supports it).
            if b == 0x01 {
                if current_tier == PredictionTier::Tier2SemanticShell {
                    self.cursor_idx = 0;
                    continue;
                }
                // In strict cooked mode Ctrl-A is not a kernel line-edit key -> fail closed!
                let clear_ansi = self.activate_barrier();
                return PredictionOutput {
                    input_seq,
                    wire_bytes,
                    overlay_ansi: clear_ansi,
                    tier: PredictionTier::Tier0HardOff,
                    barrier_triggered: true,
                };
            }
            if b == 0x05 {
                if current_tier == PredictionTier::Tier2SemanticShell {
                    self.cursor_idx = self.shadow_graphemes.len();
                    continue;
                }
                let clear_ansi = self.activate_barrier();
                return PredictionOutput {
                    input_seq,
                    wire_bytes,
                    overlay_ansi: clear_ansi,
                    tier: PredictionTier::Tier0HardOff,
                    barrier_triggered: true,
                };
            }

            // Any other unrecognized control char (e.g., Tab 0x09, Ctrl-Z 0x1a, Ctrl-R 0x12):
            // fail closed via barrier so we never mispredict shell/TUI behavior!
            let clear_ansi = self.activate_barrier();
            return PredictionOutput {
                input_seq,
                wire_bytes,
                overlay_ansi: clear_ansi,
                tier: PredictionTier::Tier0HardOff,
                barrier_triggered: true,
            };
        }

        self.pending_inputs.push_back(PendingInput {
            seq: input_seq,
            sent_at: now,
            appended_graphemes: simple_append_count,
        });

        let overlay_ansi = self.render_overlay_diff(now);
        PredictionOutput {
            input_seq,
            wire_bytes,
            overlay_ansi,
            tier: current_tier,
            barrier_triggered: false,
        }
    }

    /// Periodic tick allowing unconfirmed overlays to transition smoothly from crisp (`< 100 ms`)
    /// to subtle dim+underline (`>= 100 ms`). Returns empty `Vec` if no redraw is needed.
    pub fn tick(&mut self, now: Instant) -> Vec<u8> {
        if !self.overlay_visible || self.rendered_dim {
            return Vec::new();
        }
        if self.should_render_dim(now) {
            return self.render_overlay_diff(now);
        }
        Vec::new()
    }

    /// Reconcile authoritative server PTY bytes (`seq`, `ack_seq`, `raw_bytes`) against any active
    /// speculative overlay.
    ///
    /// - When no overlay is active, returns `raw_bytes` verbatim (100% byte-exact passthrough).
    /// - When an overlay is active, atomically erases the speculative overlay inside DEC 2026
    ///   sync markers, emits `raw_bytes` verbatim, and re-renders only the remaining unacked tail
    ///   (if any).
    pub fn on_server_bytes(
        &mut self,
        _seq: u64,
        ack_seq: u64,
        raw_bytes: &[u8],
        now: Instant,
    ) -> Vec<u8> {
        // Retire acknowledged pending inputs and track how many simple appended graphemes were confirmed.
        let mut confirmed_appends: Option<usize> = Some(0);
        while let Some(front) = self.pending_inputs.front() {
            if front.seq <= ack_seq {
                let popped = self.pending_inputs.pop_front().expect("front exists");
                match (confirmed_appends, popped.appended_graphemes) {
                    (Some(acc), Some(n)) => confirmed_appends = Some(acc + n),
                    _ => confirmed_appends = None,
                }
            } else {
                break;
            }
        }

        if !self.overlay_visible {
            if self.pending_inputs.is_empty() {
                self.shadow_graphemes.clear();
                self.cursor_idx = 0;
            }
            return raw_bytes.to_vec();
        }

        let mut out = Vec::with_capacity(raw_bytes.len() + 128);
        // DEC 2026 synchronized atomic reconciliation frame.
        out.extend_from_slice(b"\x1b[?2026h");
        // Move to anchor, reset SGR, and clear speculative glyphs to end of line.
        let row1 = self.anchor_row.saturating_add(1);
        let col1 = self.anchor_col.saturating_add(1);
        out.extend_from_slice(format!("\x1b[{row1};{col1}H\x1b[0m\x1b[K").as_bytes());
        // Emit authoritative server bytes verbatim!
        out.extend_from_slice(raw_bytes);

        if self.pending_inputs.is_empty() {
            // Fully reconciled with server truth!
            self.shadow_graphemes.clear();
            self.cursor_idx = 0;
            self.overlay_visible = false;
            self.rendered_dim = false;
        } else if let Some(confirmed) = confirmed_appends
            && confirmed > 0
            && confirmed <= self.shadow_graphemes.len()
        {
            // Advance anchor past the confirmed prefix and re-render only the remaining unacked tail.
            let confirmed_width: usize = self.shadow_graphemes[..confirmed]
                .iter()
                .map(|g| UnicodeWidthStr::width(g.as_str()))
                .sum();
            self.shadow_graphemes.drain(0..confirmed);
            self.cursor_idx = self.cursor_idx.saturating_sub(confirmed);
            self.anchor_col = self.anchor_col.saturating_add(confirmed_width as u16);
            self.write_overlay_body(&mut out, now);
        } else {
            // Partial ACK with mid-line edits still in-flight: redraw remaining overlay cleanly.
            self.write_overlay_body(&mut out, now);
        }

        out.extend_from_slice(b"\x1b[?2026l");
        out
    }

    fn contains_barrier_trigger(&self, input: &[u8]) -> bool {
        let vintr = self.last_server_state.cc_vintr;
        let veof = self.last_server_state.cc_veof;
        for &b in input {
            if b == b'\r' || b == b'\n' || b == 0x1b || b == 0x03 || b == 0x04 || b == vintr || b == veof {
                return true;
            }
        }
        false
    }

    fn activate_barrier(&mut self) -> Vec<u8> {
        self.barrier_epoch = Some(self.last_server_state.echo_epoch);
        self.clear_overlay_and_reset()
    }

    fn clear_overlay_and_reset(&mut self) -> Vec<u8> {
        self.shadow_graphemes.clear();
        self.cursor_idx = 0;
        self.pending_inputs.clear();
        self.utf8_pending.clear();
        self.rendered_dim = false;

        if self.overlay_visible {
            self.overlay_visible = false;
            let row1 = self.anchor_row.saturating_add(1);
            let col1 = self.anchor_col.saturating_add(1);
            format!("\x1b[?2026h\x1b[{row1};{col1}H\x1b[0m\x1b[K\x1b[?2026l").into_bytes()
        } else {
            Vec::new()
        }
    }

    /// Insert printable UTF-8 text at `cursor_idx`, clustering via UAX #29 extended graphemes.
    fn insert_printable_str(&mut self, text: &str) -> usize {
        // Check if first incoming char combines with the grapheme immediately preceding cursor.
        let mut added = 0usize;
        if self.cursor_idx > 0 && !text.is_empty() {
            let mut combined = self.shadow_graphemes[self.cursor_idx - 1].clone();
            combined.push_str(text);
            let clusters: Vec<String> = combined.graphemes(true).map(ToOwned::to_owned).collect();
            self.shadow_graphemes.remove(self.cursor_idx - 1);
            self.cursor_idx -= 1;
            let count = clusters.len();
            for cluster in clusters {
                self.shadow_graphemes.insert(self.cursor_idx, cluster);
                self.cursor_idx += 1;
            }
            // Net added graphemes (could be 0 if combining accent attached to previous grapheme).
            added = count.saturating_sub(1);
        } else {
            for cluster in text.graphemes(true) {
                self.shadow_graphemes
                    .insert(self.cursor_idx, cluster.to_owned());
                self.cursor_idx += 1;
                added += 1;
            }
        }
        added
    }

    fn erase_word_before_cursor(&mut self) {
        while self.cursor_idx > 0
            && self.shadow_graphemes[self.cursor_idx - 1]
                .chars()
                .all(char::is_whitespace)
        {
            self.cursor_idx -= 1;
            self.shadow_graphemes.remove(self.cursor_idx);
        }
        while self.cursor_idx > 0
            && !self.shadow_graphemes[self.cursor_idx - 1]
                .chars()
                .all(char::is_whitespace)
        {
            self.cursor_idx -= 1;
            self.shadow_graphemes.remove(self.cursor_idx);
        }
    }

    fn should_render_dim(&self, now: Instant) -> bool {
        self.pending_inputs
            .front()
            .map(|p| now.duration_since(p.sent_at) >= UNACKED_DIM_THRESHOLD)
            .unwrap_or(false)
    }

    /// Render a self-contained DEC 2026 atomic overlay diff (NEVER emits `\n`).
    fn render_overlay_diff(&mut self, now: Instant) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(b"\x1b[?2026h");
        self.write_overlay_body(&mut out, now);
        out.extend_from_slice(b"\x1b[?2026l");
        self.overlay_visible = true;
        debug_assert!(!out.contains(&b'\n'), "overlay MUST NEVER emit newlines");
        out
    }

    fn write_overlay_body(&mut self, out: &mut Vec<u8>, now: Instant) {
        let dim = self.should_render_dim(now);
        self.rendered_dim = dim;

        let row1 = self.anchor_row.saturating_add(1);
        let col1 = self.anchor_col.saturating_add(1);

        // Clamp rendered graphemes so we NEVER auto-wrap past terminal_cols (zero scrollback pollution!).
        let max_cols = usize::from(self.terminal_cols.saturating_sub(self.anchor_col));
        let mut used_cols = 0usize;
        let mut visible_text = String::new();
        let mut cursor_col_offset = 0usize;

        for (i, g) in self.shadow_graphemes.iter().enumerate() {
            // Belt-and-suspenders: never emit CR or LF inside speculative glyphs.
            if g.contains('\n') || g.contains('\r') {
                continue;
            }
            let w = UnicodeWidthStr::width(g.as_str());
            if used_cols + w > max_cols {
                break;
            }
            if i < self.cursor_idx {
                cursor_col_offset += w;
            }
            visible_text.push_str(g);
            used_cols += w;
        }
        if self.cursor_idx == self.shadow_graphemes.len() {
            cursor_col_offset = used_cols;
        }

        // Move to anchor, clear to end of line, write styled shadow text, position cursor accurately.
        out.extend_from_slice(format!("\x1b[{row1};{col1}H\x1b[K").as_bytes());
        if dim {
            out.extend_from_slice(b"\x1b[2;4m");
            out.extend_from_slice(visible_text.as_bytes());
            out.extend_from_slice(b"\x1b[22;24m");
        } else {
            out.extend_from_slice(b"\x1b[0m");
            out.extend_from_slice(visible_text.as_bytes());
        }

        let final_col1 = self
            .anchor_col
            .saturating_add(cursor_col_offset as u16)
            .min(self.terminal_cols.saturating_sub(1))
            .saturating_add(1);
        out.extend_from_slice(format!("\x1b[{row1};{final_col1}H").as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{KernelPtyFlags, Osc133Zone};

    fn cooked_shell_state(epoch: u64, cursor_x: u16, cursor_y: u16) -> PtyStateSnapshot {
        PtyStateSnapshot {
            echo_epoch: epoch,
            kernel_flags: KernelPtyFlags::ICANON | KernelPtyFlags::ECHO | KernelPtyFlags::ISIG,
            fg_is_shell: true,
            cursor_x,
            cursor_y,
            ..Default::default()
        }
    }

    fn semantic_shell_state(epoch: u64, cursor_x: u16, cursor_y: u16) -> PtyStateSnapshot {
        PtyStateSnapshot {
            echo_epoch: epoch,
            kernel_flags: KernelPtyFlags::ISIG,
            osc133_zone: Osc133Zone::InputB,
            fg_is_shell: true,
            cursor_x,
            cursor_y,
            prompt_end_x: cursor_x,
            prompt_end_y: cursor_y,
            ..Default::default()
        }
    }

    #[test]
    fn zero_byte_password_leak_after_enter_and_during_noecho() {
        let mut engine = LocalPredictionEngine::new(80);
        let t0 = Instant::now();

        // Start in cooked echo mode at prompt "$ " (col 2, row 0).
        engine.on_server_state(&cooked_shell_state(1, 2, 0));
        assert_eq!(engine.active_tier(), PredictionTier::Tier1CanonicalCooked);

        // Type `sudo ls` -> predicted cleanly.
        let r1 = engine.on_local_input(b"sudo ls", t0);
        assert!(!r1.overlay_ansi.is_empty());
        assert!(r1.overlay_ansi.starts_with(b"\x1b[?2026h"));
        assert!(r1.overlay_ansi.ends_with(b"\x1b[?2026l"));
        assert!(!r1.overlay_ansi.contains(&b'\n'));
        assert_eq!(engine.shadow_text(), "sudo ls");

        // Press Enter -> IMMEDIATELY activates fail-closed barrier!
        let r_enter = engine.on_local_input(b"\r", t0 + Duration::from_millis(10));
        assert!(r_enter.barrier_triggered);
        assert!(engine.barrier_active());
        assert_eq!(engine.active_tier(), PredictionTier::Tier0HardOff);
        assert!(engine.shadow_text().is_empty());

        // User immediately type-aheads password BEFORE server state arrives!
        // MUST emit ZERO bytes and retain ZERO bytes in shadow buffer!
        for &b in b"MyTopSecretPass123!" {
            let r_pw = engine.on_local_input(&[b], t0 + Duration::from_millis(20));
            assert!(
                r_pw.overlay_ansi.is_empty(),
                "password type-ahead MUST leak ZERO bytes"
            );
            assert!(engine.shadow_text().is_empty());
            assert_eq!(r_pw.tier, PredictionTier::Tier0HardOff);
        }

        // Server now confirms ICANON && !ECHO with advanced echo_epoch=2 (sudo password prompt).
        let pw_state = PtyStateSnapshot {
            echo_epoch: 2,
            kernel_flags: KernelPtyFlags::ICANON | KernelPtyFlags::ISIG,
            fg_is_shell: false,
            ..Default::default()
        };
        engine.on_server_state(&pw_state);
        assert_eq!(engine.active_tier(), PredictionTier::Tier0HardOff);

        // More password chars while ICANON && !ECHO -> STILL ZERO bytes!
        let r_pw2 = engine.on_local_input(b"more_secret", t0 + Duration::from_millis(50));
        assert!(r_pw2.overlay_ansi.is_empty());
        assert!(engine.shadow_text().is_empty());

        // Stale epoch (1) with echo enabled MUST NOT release barrier.
        engine.on_server_state(&cooked_shell_state(1, 2, 1));
        assert!(engine.barrier_active());
        assert_eq!(engine.active_tier(), PredictionTier::Tier0HardOff);

        // New post-command echo_epoch=3 with ECHO re-enabled releases barrier!
        engine.on_server_state(&cooked_shell_state(3, 2, 2));
        assert!(!engine.barrier_active());
        assert_eq!(engine.active_tier(), PredictionTier::Tier1CanonicalCooked);
    }

    #[test]
    fn tier2_line_editing_graphemes_and_crisp_to_dim_reconciliation() {
        let mut engine = LocalPredictionEngine::new(80);
        let t0 = Instant::now();
        engine.on_server_state(&semantic_shell_state(10, 4, 1));
        assert_eq!(engine.active_tier(), PredictionTier::Tier2SemanticShell);

        // Insert UTF-8 with wide CJK and emoji + combining mark.
        let r1 = engine.on_local_input("echo 世界".as_bytes(), t0);
        assert_eq!(engine.shadow_text(), "echo 世界");
        // "echo " (5) + 世 (2) + 界 (2) = 9 display columns!
        assert_eq!(engine.shadow_display_width(), 9);
        // Under 100 ms -> crisp (no SGR 2;4).
        assert!(!String::from_utf8_lossy(&r1.overlay_ansi).contains("\x1b[2;4m"));
        assert!(!r1.overlay_ansi.contains(&b'\n'));

        // Left arrow moves cursor left by 1 grapheme (before 界).
        engine.on_local_input(b"\x1b[D", t0 + Duration::from_millis(20));
        assert_eq!(engine.cursor_grapheme_index(), 6);
        assert_eq!(engine.cursor_display_width(), 7);

        // Backspace deletes 世 (width 2), leaving "echo 界".
        engine.on_local_input(b"\x7f", t0 + Duration::from_millis(25));
        assert_eq!(engine.shadow_text(), "echo 界");

        // Ctrl-A jumps to start, Right jumps 1, Ctrl-E jumps to end.
        engine.on_local_input(b"\x01", t0 + Duration::from_millis(30));
        assert_eq!(engine.cursor_grapheme_index(), 0);
        engine.on_local_input(b"\x1b[C", t0 + Duration::from_millis(35));
        assert_eq!(engine.cursor_grapheme_index(), 1);
        engine.on_local_input(b"\x05", t0 + Duration::from_millis(40));
        assert_eq!(engine.cursor_grapheme_index(), 6);

        // Ctrl-W erases "界", leaving "echo ".
        engine.on_local_input(b"\x17", t0 + Duration::from_millis(45));
        assert_eq!(engine.shadow_text(), "echo ");

        // Ctrl-U kills entire line to cursor.
        engine.on_local_input(b"\x15", t0 + Duration::from_millis(50));
        assert_eq!(engine.shadow_text(), "");

        // Type "hi" at t0+60ms; at t0+180ms (> 100ms since oldest unacked) tick switches to dim+underline!
        let r_hi = engine.on_local_input(b"hi", t0 + Duration::from_millis(60));
        assert!(!String::from_utf8_lossy(&r_hi.overlay_ansi).contains("\x1b[2;4m"));

        let dim_redraw = engine.tick(t0 + Duration::from_millis(180));
        let dim_str = String::from_utf8_lossy(&dim_redraw);
        assert!(dim_str.starts_with("\x1b[?2026h"));
        assert!(dim_str.contains("\x1b[2;4mhi\x1b[22;24m"));
        assert!(dim_str.ends_with("\x1b[?2026l"));
        assert!(!dim_redraw.contains(&b'\n'));

        // Server ACKs everything and sends authoritative "hi".
        let reconciled = engine.on_server_bytes(
            100,
            r_hi.input_seq,
            b"hi",
            t0 + Duration::from_millis(190),
        );
        assert!(reconciled.starts_with(b"\x1b[?2026h"));
        assert!(reconciled.ends_with(b"\x1b[?2026l"));
        assert!(!engine.overlay_visible());
        assert!(engine.shadow_text().is_empty());

        // Now with no overlay visible, raw server bytes pass through 100% verbatim!
        let passthrough = engine.on_server_bytes(
            105,
            r_hi.input_seq,
            b"\x1b]52;c;QUJD\x07",
            t0 + Duration::from_millis(200),
        );
        assert_eq!(passthrough, b"\x1b]52;c;QUJD\x07");
    }

    #[test]
    fn barrier_triggers_on_esc_ctrl_c_ctrl_d_and_csi() {
        for seq in [
            b"\r".as_slice(),
            b"\n".as_slice(),
            b"\x1b".as_slice(),
            b"\x03".as_slice(),
            b"\x04".as_slice(),
            b"\x1b[A".as_slice(),
            b"\x1b[3~".as_slice(),
        ] {
            let mut engine = LocalPredictionEngine::new(80);
            engine.on_server_state(&semantic_shell_state(1, 0, 0));
            let res = engine.on_local_input(seq, Instant::now());
            assert!(
                res.barrier_triggered,
                "expected barrier trigger for {seq:?}"
            );
            assert!(engine.barrier_active());
            assert_eq!(res.tier, PredictionTier::Tier0HardOff);
        }
    }
}
