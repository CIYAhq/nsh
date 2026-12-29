//! Kernel PTY flags, passive VT mode flags, OSC 133 semantic prompt zones,
//! authoritative `PtyStateSnapshot`, and deterministic fail-closed 4-tier prediction classification.

use serde::{Deserialize, Serialize};
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};

/// Bitflags mirroring kernel `termios` line-discipline flags relevant to prediction safety.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KernelPtyFlags(u32);

impl KernelPtyFlags {
    /// Canonical (cooked) input mode (`ICANON`).
    pub const ICANON: Self = Self(1 << 0);
    /// Echo input characters (`ECHO`).
    pub const ECHO: Self = Self(1 << 1);
    /// Visually erase characters on `VERASE` (`ECHOE`).
    pub const ECHOE: Self = Self(1 << 2);
    /// Generate signals on `VINTR`/`VQUIT`/`VSUSP` (`ISIG`).
    pub const ISIG: Self = Self(1 << 3);
    /// Implementation-defined input processing (`IEXTEN`, e.g., `VWERASE`).
    pub const IEXTEN: Self = Self(1 << 4);
    /// Software flow control (`IXON`, Ctrl-S / Ctrl-Q).
    pub const IXON: Self = Self(1 << 5);

    const ALL_BITS: u32 = Self::ICANON.0
        | Self::ECHO.0
        | Self::ECHOE.0
        | Self::ISIG.0
        | Self::IEXTEN.0
        | Self::IXON.0;

    /// Empty flag set.
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Create flags from raw bits, truncating unknown bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_BITS)
    }

    /// Return the underlying raw bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if no flags are set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all flags in `other` are set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any flag in `other` is set in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Insert all flags in `other`.
    #[inline]
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Remove all flags in `other`.
    #[inline]
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// Set or clear `other` according to `enabled`.
    #[inline]
    pub fn set(&mut self, other: Self, enabled: bool) {
        if enabled {
            self.insert(other);
        } else {
            self.remove(other);
        }
    }
}

impl BitOr for KernelPtyFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for KernelPtyFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for KernelPtyFlags {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for KernelPtyFlags {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for KernelPtyFlags {
    type Output = Self;
    #[inline]
    fn not(self) -> Self {
        Self(!self.0 & Self::ALL_BITS)
    }
}

/// Bitflags tracking terminal modes sniffed passively from the server-to-client VT stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VtModeFlags(u32);

impl VtModeFlags {
    /// Alternate screen buffer active (`DECSET 47 / 1047 / 1049`).
    pub const ALT_SCREEN: Self = Self(1 << 0);
    /// Bracketed paste mode active (`DECSET 2004`).
    pub const BRACKETED_PASTE: Self = Self(1 << 1);
    /// Any mouse tracking mode active (`DECSET 1000..1006`, `1015`, `1016`).
    pub const MOUSE_ANY: Self = Self(1 << 2);
    /// Application cursor keys mode (`DECSET 1` / `DECCKM`).
    pub const DECCKM: Self = Self(1 << 3);
    /// Synchronized output active (`DECSET 2026`).
    pub const SYNC_OUT_2026: Self = Self(1 << 4);
    /// Grapheme cluster clustering active (`DECSET 2027`).
    pub const GRAPHEME_2027: Self = Self(1 << 5);
    /// Kitty keyboard protocol "report all keys as escape codes" flag (`bit 3 / 0x08`) active.
    pub const KITTY_KBD_REPORT_ALL: Self = Self(1 << 6);

    const ALL_BITS: u32 = Self::ALT_SCREEN.0
        | Self::BRACKETED_PASTE.0
        | Self::MOUSE_ANY.0
        | Self::DECCKM.0
        | Self::SYNC_OUT_2026.0
        | Self::GRAPHEME_2027.0
        | Self::KITTY_KBD_REPORT_ALL.0;

    /// Empty flag set.
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Create flags from raw bits, truncating unknown bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_BITS)
    }

    /// Return the underlying raw bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if no flags are set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all flags in `other` are set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any flag in `other` is set in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Insert all flags in `other`.
    #[inline]
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Remove all flags in `other`.
    #[inline]
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// Set or clear `other` according to `enabled`.
    #[inline]
    pub fn set(&mut self, other: Self, enabled: bool) {
        if enabled {
            self.insert(other);
        } else {
            self.remove(other);
        }
    }
}

impl BitOr for VtModeFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for VtModeFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for VtModeFlags {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for VtModeFlags {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for VtModeFlags {
    type Output = Self;
    #[inline]
    fn not(self) -> Self {
        Self(!self.0 & Self::ALL_BITS)
    }
}

/// Semantic shell prompt zone reported by `OSC 133;A/B/C/D` (FinalTerm / Ghostty / iTerm2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Osc133Zone {
    /// No semantic prompt marker observed yet (or reset).
    #[default]
    Unknown = 0,
    /// `OSC 133;A` — prompt start.
    PromptA = 1,
    /// `OSC 133;B` — prompt end / user command input zone.
    InputB = 2,
    /// `OSC 133;C` — pre-execution / command output zone.
    OutputC = 3,
    /// `OSC 133;D` — command finished (with optional exit code).
    DoneD = 4,
}

/// Opt-in Tier 3 cooperative TUI bounding box (e.g. Neovim insert-mode box).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CooperativeBbox {
    pub x0: u16,
    pub y0: u16,
    pub x1: u16,
    pub y1: u16,
}

impl CooperativeBbox {
    /// Returns `true` if the bounding box defines a non-empty valid region.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.x1 > self.x0 && self.y1 >= self.y0
    }
}

/// Authoritative server-side PTY state snapshot (exact mirror of wire `PtyStateFrame`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyStateSnapshot {
    /// Authoritative server PTY output stream sequence offset.
    pub pt_seq: u64,
    /// Highest client input sequence processed by the server PTY.
    pub input_ack_seq: u64,
    /// Monotonic echo epoch incremented across mode/barrier/command transitions.
    pub echo_epoch: u64,
    /// Kernel `termios` line-discipline flags.
    pub kernel_flags: KernelPtyFlags,
    /// Passive VT mode flags sniffed from the output byte stream.
    pub vt_modes: VtModeFlags,
    /// Current `OSC 133` semantic prompt zone.
    pub osc133_zone: Osc133Zone,
    /// `true` iff `tcgetpgrp(master_fd) == shell_pgid` (no foreground child like `sudo`/`ssh`).
    pub fg_is_shell: bool,
    /// Kernel `VINTR` control char (default `0x03`, `^C`).
    pub cc_vintr: u8,
    /// Kernel `VERASE` control char (default `0x7f`, `DEL`).
    pub cc_verase: u8,
    /// Kernel `VKILL` control char (default `0x15`, `^U`).
    pub cc_vkill: u8,
    /// Kernel `VWERASE` control char (default `0x17`, `^W`).
    pub cc_vwerase: u8,
    /// Kernel `VEOF` control char (default `0x04`, `^D`).
    pub cc_veof: u8,
    /// Current 0-indexed cursor column (`x`).
    pub cursor_x: u16,
    /// Current 0-indexed cursor row (`y`).
    pub cursor_y: u16,
    /// 0-indexed cursor column recorded at `OSC 133;B` prompt end.
    pub prompt_end_x: u16,
    /// 0-indexed cursor row recorded at `OSC 133;B` prompt end.
    pub prompt_end_y: u16,
}

impl Default for PtyStateSnapshot {
    fn default() -> Self {
        Self {
            pt_seq: 0,
            input_ack_seq: 0,
            echo_epoch: 0,
            kernel_flags: KernelPtyFlags::empty(),
            vt_modes: VtModeFlags::empty(),
            osc133_zone: Osc133Zone::Unknown,
            fg_is_shell: false,
            cc_vintr: 0x03,
            cc_verase: 0x7f,
            cc_vkill: 0x15,
            cc_vwerase: 0x17,
            cc_veof: 0x04,
            cursor_x: 0,
            cursor_y: 0,
            prompt_end_x: 0,
            prompt_end_y: 0,
        }
    }
}

/// Fail-closed 4-tier local prediction policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PredictionTier {
    /// Zero local echo; every keystroke ships immediately to the server.
    Tier0HardOff,
    /// Kernel canonical cooked mode (`ICANON && ECHO && !ALT_SCREEN`).
    Tier1CanonicalCooked,
    /// Semantic shell editor (`!ALT_SCREEN && OSC 133;B && fg_is_shell`).
    Tier2SemanticShell,
    /// Opt-in cooperative TUI with explicit bounding box inside `ALT_SCREEN`.
    Tier3CooperativeTui,
}

/// Deterministically classify the safe local prediction tier from an authoritative
/// [`PtyStateSnapshot`] and client-side fail-closed barrier flag.
///
/// Safety invariants (fail-closed):
/// - Always returns [`PredictionTier::Tier0HardOff`] when:
///   - `barrier_active` is `true`, OR
///   - `(ICANON && !ECHO)` (password prompts in cooked mode), OR
///   - `ALT_SCREEN` is active, OR
///   - `MOUSE_ANY` is active, OR
///   - `(!fg_is_shell && !ECHO)` (foreground child with echo disabled, e.g. `sudo`/`ssh`/`passwd`), OR
///   - `KITTY_KBD_REPORT_ALL` is active.
/// - Returns [`PredictionTier::Tier1CanonicalCooked`] when `ICANON && ECHO && !ALT_SCREEN`.
/// - Returns [`PredictionTier::Tier2SemanticShell`] when `!ALT_SCREEN && osc133_zone == InputB && fg_is_shell`.
/// - Defaults safely to [`PredictionTier::Tier0HardOff`] in all ambiguous states.
#[must_use]
pub fn classify_prediction_tier(state: &PtyStateSnapshot, barrier_active: bool) -> PredictionTier {
    let kf = state.kernel_flags;
    let vt = state.vt_modes;

    let icanon = kf.contains(KernelPtyFlags::ICANON);
    let echo = kf.contains(KernelPtyFlags::ECHO);
    let alt_screen = vt.contains(VtModeFlags::ALT_SCREEN);
    let mouse_any = vt.contains(VtModeFlags::MOUSE_ANY);
    let kitty_all = vt.contains(VtModeFlags::KITTY_KBD_REPORT_ALL);

    // Tier 0: Hard-off security & TUI-safety gates (checked first, unconditionally).
    if barrier_active
        || (icanon && !echo)
        || alt_screen
        || mouse_any
        || (!state.fg_is_shell && !echo)
        || kitty_all
    {
        return PredictionTier::Tier0HardOff;
    }

    // Tier 1: Kernel canonical cooked line discipline.
    if icanon && echo && !alt_screen {
        return PredictionTier::Tier1CanonicalCooked;
    }

    // Tier 2: Semantic shell editor (bash/zsh/fish/nushell raw mode inside OSC 133;B).
    if !alt_screen && state.osc133_zone == Osc133Zone::InputB && state.fg_is_shell {
        return PredictionTier::Tier2SemanticShell;
    }

    // Safe fallback: when in doubt, never speculate.
    PredictionTier::Tier0HardOff
}

/// Extended tier classifier supporting opt-in [`PredictionTier::Tier3CooperativeTui`] when
/// an application inside `ALT_SCREEN` explicitly advertises a valid [`CooperativeBbox`].
#[must_use]
pub fn classify_prediction_tier_with_coop(
    state: &PtyStateSnapshot,
    barrier_active: bool,
    coop_bbox: Option<CooperativeBbox>,
) -> PredictionTier {
    if !barrier_active
        && state.vt_modes.contains(VtModeFlags::ALT_SCREEN)
        && !state.vt_modes.contains(VtModeFlags::MOUSE_ANY)
        && !state.vt_modes.contains(VtModeFlags::KITTY_KBD_REPORT_ALL)
        && !(state.kernel_flags.contains(KernelPtyFlags::ICANON)
            && !state.kernel_flags.contains(KernelPtyFlags::ECHO))
        && let Some(bbox) = coop_bbox
        && bbox.is_valid()
    {
        return PredictionTier::Tier3CooperativeTui;
    }
    classify_prediction_tier(state, barrier_active)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier0_hard_off_gates() {
        let cooked_echo = PtyStateSnapshot {
            kernel_flags: KernelPtyFlags::ICANON | KernelPtyFlags::ECHO,
            fg_is_shell: true,
            osc133_zone: Osc133Zone::InputB,
            ..Default::default()
        };
        assert_eq!(
            classify_prediction_tier(&cooked_echo, false),
            PredictionTier::Tier1CanonicalCooked
        );

        // Barrier active always forces Tier0.
        assert_eq!(
            classify_prediction_tier(&cooked_echo, true),
            PredictionTier::Tier0HardOff
        );

        // ICANON && !ECHO (password prompt) always forces Tier0 even if fg_is_shell & InputB.
        let mut pw = cooked_echo.clone();
        pw.kernel_flags = KernelPtyFlags::ICANON;
        assert_eq!(
            classify_prediction_tier(&pw, false),
            PredictionTier::Tier0HardOff
        );

        // ALT_SCREEN always forces Tier0 in standard classifier.
        let mut alt = cooked_echo.clone();
        alt.vt_modes = VtModeFlags::ALT_SCREEN;
        assert_eq!(
            classify_prediction_tier(&alt, false),
            PredictionTier::Tier0HardOff
        );

        // MOUSE_ANY always forces Tier0.
        let mut mouse = cooked_echo.clone();
        mouse.vt_modes = VtModeFlags::MOUSE_ANY;
        assert_eq!(
            classify_prediction_tier(&mouse, false),
            PredictionTier::Tier0HardOff
        );

        // !fg_is_shell && !ECHO (child process reading password in raw/cbreak mode) forces Tier0.
        let child_noecho = PtyStateSnapshot {
            kernel_flags: KernelPtyFlags::empty(),
            fg_is_shell: false,
            osc133_zone: Osc133Zone::InputB,
            ..Default::default()
        };
        assert_eq!(
            classify_prediction_tier(&child_noecho, false),
            PredictionTier::Tier0HardOff
        );

        // KITTY_KBD_REPORT_ALL forces Tier0.
        let mut kitty = cooked_echo.clone();
        kitty.vt_modes = VtModeFlags::KITTY_KBD_REPORT_ALL;
        assert_eq!(
            classify_prediction_tier(&kitty, false),
            PredictionTier::Tier0HardOff
        );
    }

    #[test]
    fn tier2_semantic_shell_and_default_fallback() {
        // Modern shell (zsh/fish/bash readline): !ICANON && !ECHO, but fg_is_shell && InputB.
        let shell_raw = PtyStateSnapshot {
            kernel_flags: KernelPtyFlags::ISIG,
            vt_modes: VtModeFlags::BRACKETED_PASTE,
            osc133_zone: Osc133Zone::InputB,
            fg_is_shell: true,
            ..Default::default()
        };
        assert_eq!(
            classify_prediction_tier(&shell_raw, false),
            PredictionTier::Tier2SemanticShell
        );

        // As soon as shell enters OutputC (running a command), falls back to Tier0.
        let mut shell_output = shell_raw.clone();
        shell_output.osc133_zone = Osc133Zone::OutputC;
        assert_eq!(
            classify_prediction_tier(&shell_output, false),
            PredictionTier::Tier0HardOff
        );

        // Unknown zone with raw mode falls back safely to Tier0.
        let mut unknown = shell_raw;
        unknown.osc133_zone = Osc133Zone::Unknown;
        assert_eq!(
            classify_prediction_tier(&unknown, false),
            PredictionTier::Tier0HardOff
        );
    }

    #[test]
    fn tier3_cooperative_tui_opt_in() {
        let tui = PtyStateSnapshot {
            kernel_flags: KernelPtyFlags::empty(),
            vt_modes: VtModeFlags::ALT_SCREEN,
            fg_is_shell: false,
            ..Default::default()
        };
        let bbox = CooperativeBbox {
            x0: 4,
            y0: 2,
            x1: 76,
            y1: 20,
        };
        assert_eq!(
            classify_prediction_tier(&tui, false),
            PredictionTier::Tier0HardOff
        );
        assert_eq!(
            classify_prediction_tier_with_coop(&tui, false, Some(bbox)),
            PredictionTier::Tier3CooperativeTui
        );
        // Barrier still hard-disables Tier 3.
        assert_eq!(
            classify_prediction_tier_with_coop(&tui, true, Some(bbox)),
            PredictionTier::Tier0HardOff
        );
    }
}
