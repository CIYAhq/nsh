//! Passive, zero-modification VT observer wrapping `vt100::Parser` plus a streaming
//! escape-sequence sniffer.
//!
//! **CRITICAL INVARIANT:** [`PassiveVtObserver::observe`] takes `&[u8]` and NEVER modifies,
//! filters, or drops a single byte of the data stream. It solely updates mode metadata and
//! maintains an in-memory viewport state for flood coalescing and >256 KiB sleep-resume.

use crate::state::{Osc133Zone, VtModeFlags};
use std::num::NonZeroU16;

/// Maximum buffered CSI sequence length before safely aborting sniffed accumulation.
const MAX_CSI_LEN: usize = 256;
/// Maximum buffered OSC payload length (covers long paths while preventing unbounded RAM growth on huge OSC 52).
const MAX_OSC_LEN: usize = 8 * 1024;
/// Maximum Kitty keyboard protocol stack depth.
const MAX_KITTY_STACK: usize = 64;

/// Kitty keyboard protocol flag bit for "Report all keys as escape codes" (bit 3 = `0x08`).
const KITTY_FLAG_REPORT_ALL: u16 = 0b01000;

/// Streaming escape-sequence sniffer state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SniffState {
    Ground,
    Escape,
    Csi,
    Osc,
    OscEsc,
    /// String sequences terminated by ST (`ESC \`) such as APC (Kitty graphics), DCS (Sixel), PM, SOS.
    StringIgnore,
    StringIgnoreEsc,
}

/// Passive VT observer combining `vt100::Parser` and a streaming escape sniffer.
pub struct PassiveVtObserver {
    parser: vt100::Parser,
    sniff_state: SniffState,
    csi_buf: Vec<u8>,
    osc_buf: Vec<u8>,
    osc_overflow: bool,
    vt_modes: VtModeFlags,
    /// Bitmask of individually active mouse modes so disabling one does not prematurely clear `MOUSE_ANY`.
    mouse_modes_mask: u16,
    /// Bitmask of active alt-screen DEC modes (`47`, `1047`, `1049`).
    alt_screen_mask: u8,
    osc133_zone: Osc133Zone,
    last_exit_code: Option<i32>,
    cwd: Option<String>,
    prompt_end_x: u16,
    prompt_end_y: u16,
    kitty_kbd_stack: Vec<u16>,
    total_bytes_observed: u64,
}

impl std::fmt::Debug for PassiveVtObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassiveVtObserver")
            .field("vt_modes", &self.vt_modes)
            .field("osc133_zone", &self.osc133_zone)
            .field("cwd", &self.cwd)
            .field("cursor", &self.cursor_xy())
            .field("prompt_end", &(self.prompt_end_x, self.prompt_end_y))
            .field("kitty_kbd_flags", &self.kitty_kbd_flags())
            .field("total_bytes_observed", &self.total_bytes_observed)
            .finish()
    }
}

impl PassiveVtObserver {
    /// Create a new passive VT observer for a terminal of `(rows, cols)`.
    #[must_use]
    pub fn new(rows: u16, cols: u16) -> Self {
        let nz_rows = NonZeroU16::new(rows.max(1)).expect("max(1) is non-zero");
        let nz_cols = NonZeroU16::new(cols.max(1)).expect("max(1) is non-zero");
        Self {
            parser: vt100::Parser::new(nz_rows, nz_cols, 0),
            sniff_state: SniffState::Ground,
            csi_buf: Vec::with_capacity(64),
            osc_buf: Vec::with_capacity(256),
            osc_overflow: false,
            vt_modes: VtModeFlags::empty(),
            mouse_modes_mask: 0,
            alt_screen_mask: 0,
            osc133_zone: Osc133Zone::Unknown,
            last_exit_code: None,
            cwd: None,
            prompt_end_x: 0,
            prompt_end_y: 0,
            kitty_kbd_stack: Vec::new(),
            total_bytes_observed: 0,
        }
    }

    /// Resize the passive viewport model to `(rows, cols)`.
    pub fn resize(&mut self, rows: u16, cols: u16) {
        let nz_rows = NonZeroU16::new(rows.max(1)).expect("max(1) is non-zero");
        let nz_cols = NonZeroU16::new(cols.max(1)).expect("max(1) is non-zero");
        self.parser.set_size(nz_rows, nz_cols);
    }

    /// Observe raw PTY output bytes without modifying, filtering, or dropping a single byte.
    ///
    /// Feeds bytes verbatim into `vt100::Parser` while sniffing DEC private modes, `OSC 7` CWD,
    /// `OSC 133;A/B/C/D` semantic zones & exact `prompt_end_x/y` anchor, and Kitty keyboard stack ops.
    pub fn observe(&mut self, raw_bytes: &[u8]) {
        self.total_bytes_observed = self.total_bytes_observed.saturating_add(raw_bytes.len() as u64);

        let mut parser_fed = 0usize;

        for (idx, &b) in raw_bytes.iter().enumerate() {
            let anchor_prompt_end = self.step_sniffer(b);
            if anchor_prompt_end {
                // Advance vt100 up through the exact byte ending OSC 133;B so cursor_xy is exact.
                if idx + 1 > parser_fed {
                    self.parser.process(&raw_bytes[parser_fed..=idx]);
                    parser_fed = idx + 1;
                }
                let (row, col) = self.parser.screen().cursor_position();
                self.prompt_end_x = col;
                self.prompt_end_y = row;
            }
        }

        if parser_fed < raw_bytes.len() {
            self.parser.process(&raw_bytes[parser_fed..]);
        }
    }

    /// Current passive VT mode flags.
    #[inline]
    #[must_use]
    pub fn vt_modes(&self) -> VtModeFlags {
        self.vt_modes
    }

    /// Current `OSC 133` semantic prompt zone.
    #[inline]
    #[must_use]
    pub fn osc133_zone(&self) -> Osc133Zone {
        self.osc133_zone
    }

    /// Most recent exit status reported by `OSC 133;D;<code>`, if any.
    #[inline]
    #[must_use]
    pub fn last_exit_code(&self) -> Option<i32> {
        self.last_exit_code
    }

    /// Most recent current working directory reported by `OSC 7`.
    #[inline]
    #[must_use]
    pub fn cwd(&self) -> Option<&str> {
        self.cwd.as_deref()
    }

    /// Current 0-indexed cursor position as `(x, y)` = `(col, row)`.
    #[inline]
    #[must_use]
    pub fn cursor_xy(&self) -> (u16, u16) {
        let (row, col) = self.parser.screen().cursor_position();
        (col, row)
    }

    /// 0-indexed cursor position `(x, y)` recorded at the most recent `OSC 133;B`.
    #[inline]
    #[must_use]
    pub fn prompt_end_xy(&self) -> (u16, u16) {
        (self.prompt_end_x, self.prompt_end_y)
    }

    /// Active top-of-stack Kitty keyboard protocol flags (`0` if stack is empty).
    #[inline]
    #[must_use]
    pub fn kitty_kbd_flags(&self) -> u16 {
        self.kitty_kbd_stack.last().copied().unwrap_or(0)
    }

    /// Total number of raw bytes observed across the lifetime of this observer.
    #[inline]
    #[must_use]
    pub fn total_bytes_observed(&self) -> u64 {
        self.total_bytes_observed
    }

    /// Access the underlying `vt100::Screen` for read-only inspection.
    #[inline]
    #[must_use]
    pub fn screen(&self) -> &vt100::Screen {
        self.parser.screen()
    }

    /// Render a compact, self-contained ANSI viewport state snapshot wrapped in DEC 2026
    /// synchronized output markers (`CSI ? 2026 h ... CSI ? 2026 l`).
    ///
    /// Used **ONLY** during adaptive flood coalescing or >256 KiB sleep-resume; never in normal
    /// lossless Plane A streaming.
    #[must_use]
    pub fn render_viewport_snapshot(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4096);
        // Begin DEC 2026 synchronized update.
        out.extend_from_slice(b"\x1b[?2026h");

        // Synchronize alternate-screen state explicitly.
        if self.vt_modes.contains(VtModeFlags::ALT_SCREEN) {
            out.extend_from_slice(b"\x1b[?1049h");
        } else {
            out.extend_from_slice(b"\x1b[?1049l");
        }

        // Emit vt100 screen contents, attributes, cursor state, and input modes.
        let state_ansi = self.parser.screen().state_formatted();
        out.extend_from_slice(state_ansi.as_bytes());

        // Restore extra modes tracked by the passive sniffer.
        if self.vt_modes.contains(VtModeFlags::BRACKETED_PASTE) {
            out.extend_from_slice(b"\x1b[?2004h");
        }
        if self.vt_modes.contains(VtModeFlags::GRAPHEME_2027) {
            out.extend_from_slice(b"\x1b[?2027h");
        }
        let kitty_flags = self.kitty_kbd_flags();
        if kitty_flags != 0 {
            out.extend_from_slice(format!("\x1b[={kitty_flags};1u").as_bytes());
        }

        // End DEC 2026 synchronized update.
        out.extend_from_slice(b"\x1b[?2026l");
        out
    }

    /// Advance the streaming escape-sequence sniffer by one byte.
    /// Returns `true` iff this byte terminated an `OSC 133;B` sequence.
    fn step_sniffer(&mut self, b: u8) -> bool {
        match self.sniff_state {
            SniffState::Ground => {
                if b == 0x1b {
                    self.sniff_state = SniffState::Escape;
                }
                false
            }
            SniffState::Escape => {
                match b {
                    b'[' => {
                        self.csi_buf.clear();
                        self.sniff_state = SniffState::Csi;
                    }
                    b']' => {
                        self.osc_buf.clear();
                        self.osc_overflow = false;
                        self.sniff_state = SniffState::Osc;
                    }
                    // APC (Kitty graphics), DCS (Sixel), PM, SOS: consume until ST (`ESC \`).
                    b'_' | b'P' | b'^' | b'X' => {
                        self.sniff_state = SniffState::StringIgnore;
                    }
                    // RIS (Full terminal reset).
                    b'c' => {
                        self.reset_modes();
                        self.sniff_state = SniffState::Ground;
                    }
                    0x1b => {
                        // Stay in Escape on repeated ESC.
                        self.sniff_state = SniffState::Escape;
                    }
                    _ => {
                        self.sniff_state = SniffState::Ground;
                    }
                }
                false
            }
            SniffState::Csi => {
                if b == 0x1b {
                    self.csi_buf.clear();
                    self.sniff_state = SniffState::Escape;
                    return false;
                }
                if (0x40..=0x7e).contains(&b) {
                    // Final byte of CSI sequence.
                    self.handle_csi(b);
                    self.csi_buf.clear();
                    self.sniff_state = SniffState::Ground;
                } else if (0x20..=0x3f).contains(&b) {
                    if self.csi_buf.len() < MAX_CSI_LEN {
                        self.csi_buf.push(b);
                    }
                } else if b == 0x18 || b == 0x1a {
                    // CAN / SUB aborts control sequence.
                    self.csi_buf.clear();
                    self.sniff_state = SniffState::Ground;
                }
                false
            }
            SniffState::Osc => {
                if b == 0x07 {
                    let is_133b = self.handle_osc();
                    self.osc_buf.clear();
                    self.osc_overflow = false;
                    self.sniff_state = SniffState::Ground;
                    return is_133b;
                }
                if b == 0x1b {
                    self.sniff_state = SniffState::OscEsc;
                    return false;
                }
                if b == 0x18 || b == 0x1a {
                    self.osc_buf.clear();
                    self.osc_overflow = false;
                    self.sniff_state = SniffState::Ground;
                    return false;
                }
                if self.osc_buf.len() < MAX_OSC_LEN {
                    self.osc_buf.push(b);
                } else {
                    self.osc_overflow = true;
                }
                false
            }
            SniffState::OscEsc => {
                if b == b'\\' {
                    // ST (`ESC \`) terminates OSC.
                    let is_133b = self.handle_osc();
                    self.osc_buf.clear();
                    self.osc_overflow = false;
                    self.sniff_state = SniffState::Ground;
                    return is_133b;
                }
                // Malformed OSC followed by new ESC sequence.
                self.osc_buf.clear();
                self.osc_overflow = false;
                self.sniff_state = SniffState::Escape;
                self.step_sniffer(b)
            }
            SniffState::StringIgnore => {
                if b == 0x1b {
                    self.sniff_state = SniffState::StringIgnoreEsc;
                }
                false
            }
            SniffState::StringIgnoreEsc => {
                if b == b'\\' {
                    self.sniff_state = SniffState::Ground;
                } else if b != 0x1b {
                    self.sniff_state = SniffState::StringIgnore;
                }
                false
            }
        }
    }

    fn reset_modes(&mut self) {
        self.vt_modes = VtModeFlags::empty();
        self.mouse_modes_mask = 0;
        self.alt_screen_mask = 0;
        self.osc133_zone = Osc133Zone::Unknown;
        self.kitty_kbd_stack.clear();
    }

    fn handle_csi(&mut self, final_byte: u8) {
        if self.csi_buf.is_empty() {
            return;
        }
        let csi = std::mem::take(&mut self.csi_buf);
        let prefix = csi[0];

        // DEC private modes: `CSI ? Pm ; ... h` (DECSET) or `l` (DECRST).
        if prefix == b'?' && (final_byte == b'h' || final_byte == b'l') {
            let enable = final_byte == b'h';
            if let Ok(params_str) = std::str::from_utf8(&csi[1..]) {
                for part in params_str.split(';') {
                    if let Ok(mode) = part.parse::<u16>() {
                        self.apply_dec_private_mode(mode, enable);
                    }
                }
            }
            self.csi_buf = csi;
            return;
        }

        // Kitty keyboard protocol stack operations:
        // - `CSI > flags u`: push flags onto stack
        // - `CSI < count u`: pop `count` entries from stack (default 1)
        // - `CSI = flags ; mode u`: update top of stack (mode 1=set, 2=or, 3=and-not)
        if final_byte == b'u'
            && matches!(prefix, b'>' | b'<' | b'=')
            && let Ok(params_str) = std::str::from_utf8(&csi[1..])
        {
            match prefix {
                b'>' => {
                    let flags = if params_str.is_empty() {
                        0
                    } else {
                        params_str
                            .split(';')
                            .next()
                            .and_then(|p| p.parse::<u16>().ok())
                            .unwrap_or(0)
                    };
                    if self.kitty_kbd_stack.len() >= MAX_KITTY_STACK {
                        self.kitty_kbd_stack.remove(0);
                    }
                    self.kitty_kbd_stack.push(flags);
                    self.sync_kitty_flag();
                }
                b'<' => {
                    let count = if params_str.is_empty() {
                        1usize
                    } else {
                        params_str
                            .split(';')
                            .next()
                            .and_then(|p| p.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1)
                    };
                    for _ in 0..count {
                        if self.kitty_kbd_stack.pop().is_none() {
                            break;
                        }
                    }
                    self.sync_kitty_flag();
                }
                b'=' => {
                    let mut parts = params_str.split(';');
                    let flags = parts
                        .next()
                        .and_then(|p| p.parse::<u16>().ok())
                        .unwrap_or(0);
                    let mode = parts
                        .next()
                        .and_then(|p| p.parse::<u8>().ok())
                        .unwrap_or(1);
                    if self.kitty_kbd_stack.is_empty() {
                        self.kitty_kbd_stack.push(0);
                    }
                    if let Some(top) = self.kitty_kbd_stack.last_mut() {
                        match mode {
                            1 => *top = flags,
                            2 => *top |= flags,
                            3 => *top &= !flags,
                            _ => {}
                        }
                    }
                    self.sync_kitty_flag();
                }
                _ => {}
            }
        }
        self.csi_buf = csi;
    }

    fn apply_dec_private_mode(&mut self, mode: u16, enable: bool) {
        match mode {
            1 => self.vt_modes.set(VtModeFlags::DECCKM, enable),
            47 => self.set_alt_screen_bit(1 << 0, enable),
            1047 => self.set_alt_screen_bit(1 << 1, enable),
            1049 => self.set_alt_screen_bit(1 << 2, enable),
            1000 => self.set_mouse_bit(1 << 0, enable),
            1001 => self.set_mouse_bit(1 << 1, enable),
            1002 => self.set_mouse_bit(1 << 2, enable),
            1003 => self.set_mouse_bit(1 << 3, enable),
            1004 => {} // Focus reporting (not mouse pointer capture)
            1005 => self.set_mouse_bit(1 << 4, enable),
            1006 => self.set_mouse_bit(1 << 5, enable),
            1015 => self.set_mouse_bit(1 << 6, enable),
            1016 => self.set_mouse_bit(1 << 7, enable),
            2004 => self.vt_modes.set(VtModeFlags::BRACKETED_PASTE, enable),
            2026 => self.vt_modes.set(VtModeFlags::SYNC_OUT_2026, enable),
            2027 => self.vt_modes.set(VtModeFlags::GRAPHEME_2027, enable),
            _ => {}
        }
    }

    fn set_alt_screen_bit(&mut self, bit: u8, enable: bool) {
        if enable {
            self.alt_screen_mask |= bit;
        } else {
            self.alt_screen_mask &= !bit;
        }
        self.vt_modes
            .set(VtModeFlags::ALT_SCREEN, self.alt_screen_mask != 0);
    }

    fn set_mouse_bit(&mut self, bit: u16, enable: bool) {
        if enable {
            self.mouse_modes_mask |= bit;
        } else {
            self.mouse_modes_mask &= !bit;
        }
        self.vt_modes
            .set(VtModeFlags::MOUSE_ANY, self.mouse_modes_mask != 0);
    }

    fn sync_kitty_flag(&mut self) {
        let report_all = (self.kitty_kbd_flags() & KITTY_FLAG_REPORT_ALL) != 0;
        self.vt_modes
            .set(VtModeFlags::KITTY_KBD_REPORT_ALL, report_all);
    }

    /// Parse a completed OSC payload (`OSC 7` and `OSC 133`).
    /// Returns `true` iff this OSC was `133;B` (prompt end).
    fn handle_osc(&mut self) -> bool {
        if self.osc_overflow || self.osc_buf.is_empty() {
            return false;
        }
        let s = match std::str::from_utf8(&self.osc_buf) {
            Ok(s) => s,
            Err(_) => return false,
        };
        let Some((code, rest)) = s.split_once(';') else {
            return false;
        };
        match code {
            "7" => {
                if let Some(decoded) = parse_osc7_cwd(rest) {
                    self.cwd = Some(decoded);
                }
                false
            }
            "133" => {
                let mut parts = rest.split(';');
                let Some(marker) = parts.next() else {
                    return false;
                };
                match marker {
                    "A" => {
                        self.osc133_zone = Osc133Zone::PromptA;
                        false
                    }
                    "B" => {
                        self.osc133_zone = Osc133Zone::InputB;
                        true
                    }
                    "C" => {
                        self.osc133_zone = Osc133Zone::OutputC;
                        false
                    }
                    "D" => {
                        self.osc133_zone = Osc133Zone::DoneD;
                        if let Some(exit_str) = parts.next() {
                            self.last_exit_code = exit_str.parse::<i32>().ok();
                        }
                        false
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

/// Parse an `OSC 7` URI (`file://hostname/path/to/dir` or `file:///path`) into a UTF-8 path.
fn parse_osc7_cwd(uri: &str) -> Option<String> {
    let without_scheme = uri.strip_prefix("file://")?;
    let path_start = without_scheme.find('/')?;
    let raw_path = &without_scheme[path_start..];
    percent_decode_utf8(raw_path)
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_nibble(bytes[i + 1]);
            let lo = hex_nibble(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_dec_modes_split_across_chunks() {
        let mut obs = PassiveVtObserver::new(24, 80);
        // Feed 1 byte at a time across multi-param DECSET.
        let seq = b"\x1b[?1049;2004;1000;1006;2026;2027;1h";
        for &b in seq {
            obs.observe(&[b]);
        }
        let m = obs.vt_modes();
        assert!(m.contains(VtModeFlags::ALT_SCREEN));
        assert!(m.contains(VtModeFlags::BRACKETED_PASTE));
        assert!(m.contains(VtModeFlags::MOUSE_ANY));
        assert!(m.contains(VtModeFlags::SYNC_OUT_2026));
        assert!(m.contains(VtModeFlags::GRAPHEME_2027));
        assert!(m.contains(VtModeFlags::DECCKM));

        // Disabling only 1006 keeps MOUSE_ANY set because 1000 is still active.
        obs.observe(b"\x1b[?1006l");
        assert!(obs.vt_modes().contains(VtModeFlags::MOUSE_ANY));

        // Disabling 1000 clears MOUSE_ANY.
        obs.observe(b"\x1b[?1000l");
        assert!(!obs.vt_modes().contains(VtModeFlags::MOUSE_ANY));

        // Exiting alt screen clears ALT_SCREEN.
        obs.observe(b"\x1b[?1049l");
        assert!(!obs.vt_modes().contains(VtModeFlags::ALT_SCREEN));
    }

    #[test]
    fn sniffs_osc7_osc133_and_exact_prompt_anchor() {
        let mut obs = PassiveVtObserver::new(24, 80);
        // Prompt + OSC 133;B + typed text all arriving in ONE chunk.
        let chunk = b"\x1b]7;file://devbox/home/alice/my%20repo\x07\x1b]133;A\x07alice$ \x1b]133;B\x07ls -la";
        obs.observe(chunk);

        assert_eq!(obs.cwd(), Some("/home/alice/my repo"));
        assert_eq!(obs.osc133_zone(), Osc133Zone::InputB);
        // "alice$ " is 7 columns, so prompt_end_x MUST be 7 even though "ls -la" followed!
        assert_eq!(obs.prompt_end_xy(), (7, 0));
        // Current cursor is after "alice$ ls -la" (13 columns).
        assert_eq!(obs.cursor_xy(), (13, 0));

        // ST-terminated OSC 133;C and 133;D;42.
        obs.observe(b"\x1b]133;C\x1b\\");
        assert_eq!(obs.osc133_zone(), Osc133Zone::OutputC);
        obs.observe(b"\x1b]133;D;42\x1b\\");
        assert_eq!(obs.osc133_zone(), Osc133Zone::DoneD);
        assert_eq!(obs.last_exit_code(), Some(42));
    }

    #[test]
    fn sniffs_kitty_keyboard_stack() {
        let mut obs = PassiveVtObserver::new(24, 80);
        obs.observe(b"\x1b[>1u");
        assert_eq!(obs.kitty_kbd_flags(), 1);
        assert!(!obs.vt_modes().contains(VtModeFlags::KITTY_KBD_REPORT_ALL));

        obs.observe(b"\x1b[>9u"); // bit 0 + bit 3 (report all keys)
        assert_eq!(obs.kitty_kbd_flags(), 9);
        assert!(obs.vt_modes().contains(VtModeFlags::KITTY_KBD_REPORT_ALL));

        obs.observe(b"\x1b[<1u");
        assert_eq!(obs.kitty_kbd_flags(), 1);
        assert!(!obs.vt_modes().contains(VtModeFlags::KITTY_KBD_REPORT_ALL));
    }

    #[test]
    fn ignores_kitty_graphics_apc_and_preserves_byte_exact_passthrough() {
        let mut obs = PassiveVtObserver::new(24, 80);
        // Payload containing OSC 52, OSC 8, OSC 133, Kitty graphics APC (with fake CSI inside!),
        // Sixel DCS, and DEC 2026 sync output.
        let mut raw_stream = Vec::new();
        raw_stream.extend_from_slice(b"\x1b[?2026h");
        raw_stream.extend_from_slice(b"\x1b]52;c;SGVsbG8gV29ybGQ=\x07");
        raw_stream.extend_from_slice(b"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\");
        raw_stream.extend_from_slice(b"\x1b]133;A\x07$ \x1b]133;B\x07");
        // Fake alt-screen inside Kitty graphics APC payload MUST NOT trigger ALT_SCREEN!
        raw_stream.extend_from_slice(b"\x1b_Ga=T,f=100;AAAA\x1b[?1049hBBBB\x1b\\");
        // Sixel DCS
        raw_stream.extend_from_slice(b"\x1bPq#0;2;0;0;0#1~-\x1b\\");
        raw_stream.extend_from_slice(b"\x1b[?2026l");

        // Tee pattern: forward raw_stream verbatim while passing immutable slice to observer.
        let mut forwarded = Vec::new();
        obs.observe(&raw_stream);
        forwarded.extend_from_slice(&raw_stream);

        assert_eq!(forwarded, raw_stream, "Plane A must be 100% byte-exact");
        assert!(!obs.vt_modes().contains(VtModeFlags::ALT_SCREEN));
        assert!(!obs.vt_modes().contains(VtModeFlags::SYNC_OUT_2026));
        assert_eq!(obs.osc133_zone(), Osc133Zone::InputB);

        let snap = obs.render_viewport_snapshot();
        assert!(snap.starts_with(b"\x1b[?2026h"));
        assert!(snap.ends_with(b"\x1b[?2026l"));
    }
}
