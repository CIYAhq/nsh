//! NSH dual-plane PTY, passive VT observer, bounded zstd scrollback ring log,
//! adaptive flood coalescer, fail-closed local prediction engine, and 0 ms shadow completion index.

pub mod flood;
pub mod observer;
pub mod predictor;
pub mod ring_log;
pub mod server_pty;
pub mod shadow_index;
pub mod state;

use thiserror::Error;

/// Unified error type for `nsh-pty` operations.
#[derive(Debug, Error)]
pub enum PtyError {
    /// OS I/O error.
    #[error("PTY I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Low-level POSIX / `nix` syscall error.
    #[error("PTY syscall error: {0}")]
    Nix(#[from] nix::errno::Errno),
    /// Zstd scrollback compression or decompression failure.
    #[error("scrollback compression error: {0}")]
    Compression(String),
}

// Re-export primary public APIs at the crate root for ergonomics.
pub use flood::{AdaptiveFloodCoalescer, FloodAction, FloodConfig};
pub use observer::PassiveVtObserver;
pub use predictor::{LocalPredictionEngine, PredictionOutput, UNACKED_DIM_THRESHOLD};
pub use ring_log::{
    DEFAULT_RING_MAX_COMPRESSED_BYTES, DEFAULT_SEGMENT_BYTES, RECONNECT_RAW_THRESHOLD_BYTES,
    ScrollbackRingLog,
};
pub use server_pty::{
    KernelState, PtyAsyncReader, PtyAsyncWriter, PtyReadEvent, ServerPty, TiocpktFlags,
};
pub use shadow_index::{
    CompletionResult, DEFAULT_MAX_CWD_ENTRIES, ShadowDelta, ShadowEntry, ShadowIndex,
    build_shadow_delta, build_shadow_delta_with_path,
};
pub use state::{
    CooperativeBbox, KernelPtyFlags, Osc133Zone, PredictionTier, PtyStateSnapshot, VtModeFlags,
    classify_prediction_tier, classify_prediction_tier_with_coop,
};

#[cfg(test)]
mod integration_tests {
    use super::*;
    use bytes::Bytes;
    use nix::sys::signal::Signal;
    use std::time::{Duration, Instant};
    use tokio::time::timeout;

    /// Read from `reader` until `needle` appears in raw accumulated bytes, returning the full buffer.
    async fn read_raw_until(
        reader: &PtyAsyncReader,
        needle: &[u8],
        budget: Duration,
    ) -> Vec<u8> {
        let mut raw = Vec::new();
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                panic!(
                    "timed out waiting for {:?}; got {:?}",
                    String::from_utf8_lossy(needle),
                    String::from_utf8_lossy(&raw)
                );
            }
            match timeout(deadline - now, reader.read_event()).await {
                Ok(Ok(PtyReadEvent::Data(chunk))) => {
                    raw.extend_from_slice(&chunk);
                    if raw.windows(needle.len()).any(|w| w == needle) {
                        return raw;
                    }
                }
                Ok(Ok(PtyReadEvent::PacketStatus(_))) => continue,
                Ok(Ok(PtyReadEvent::Eof)) => {
                    if raw.windows(needle.len()).any(|w| w == needle) {
                        return raw;
                    }
                    panic!("unexpected EOF waiting for {:?}", String::from_utf8_lossy(needle));
                }
                Ok(Err(e)) => panic!("PTY read error: {e}"),
                Err(_) => panic!(
                    "timed out waiting for {:?}",
                    String::from_utf8_lossy(needle)
                ),
            }
        }
    }

    #[tokio::test]
    async fn end_to_end_real_pty_stty_noecho_leaks_zero_password_bytes() {
        // Use a non-interactive read/eval loop so macOS `/bin/sh` (bash 3.2) does not launch
        // GNU readline (which puts the PTY in raw `!ICANON !ECHO` mode at the prompt).
        let pty = ServerPty::spawn(
            "/bin/sh",
            ["-c", "while IFS= read -r line; do eval \"$line\"; done"],
            [("TERM", "xterm-256color")],
            24,
            80,
        )
        .expect("spawn /bin/sh");
        let (reader, writer) = pty.split_io();

        let mut observer = PassiveVtObserver::new(24, 80);
        let mut predictor = LocalPredictionEngine::new(80);
        let mut echo_epoch = 1u64;

        // Wait until shell is live.
        writer
            .write_all(b"printf 'LIVE_%s\\n' 'OK'\n")
            .await
            .unwrap();
        let boot_bytes = read_raw_until(&reader, b"LIVE_OK", Duration::from_secs(5)).await;
        observer.observe(&boot_bytes);

        let kstate = pty.probe_kernel_state().unwrap();
        let snap1 = kstate.to_snapshot(&observer, boot_bytes.len() as u64, 0, echo_epoch);
        predictor.on_server_state(&snap1);
        assert_eq!(predictor.active_tier(), PredictionTier::Tier1CanonicalCooked);

        // User types a command invoking `stty -echo` and presses Enter.
        let t0 = Instant::now();
        let cmd_out = predictor.on_local_input(b"stty -echo && printf 'NOECHO_%s\\n' 'ON'", t0);
        assert!(!cmd_out.overlay_ansi.is_empty());
        assert!(!cmd_out.overlay_ansi.contains(&b'\n'));
        writer.write_all(&cmd_out.wire_bytes).await.unwrap();

        let enter_out = predictor.on_local_input(b"\n", t0 + Duration::from_millis(5));
        assert!(enter_out.barrier_triggered);
        assert_eq!(enter_out.tier, PredictionTier::Tier0HardOff);
        writer.write_all(&enter_out.wire_bytes).await.unwrap();

        // Immediately type-ahead password BEFORE server confirms `stty -echo`: MUST leak ZERO bytes!
        let pw_race = predictor.on_local_input(b"EarlySecret!", t0 + Duration::from_millis(10));
        assert!(pw_race.overlay_ansi.is_empty());
        assert!(predictor.shadow_text().is_empty());

        // Wait for shell to enter `stty -echo`.
        let noecho_bytes = read_raw_until(&reader, b"NOECHO_ON", Duration::from_secs(5)).await;
        observer.observe(&noecho_bytes);

        // Server probes kernel state and ships PtyStateSnapshot with incremented echo_epoch.
        echo_epoch += 1;
        let kstate_pw = pty.probe_kernel_state().unwrap();
        assert!(kstate_pw.flags.contains(KernelPtyFlags::ICANON));
        assert!(!kstate_pw.flags.contains(KernelPtyFlags::ECHO));

        let snap_pw = kstate_pw.to_snapshot(&observer, 200, enter_out.input_seq, echo_epoch);
        assert_eq!(
            classify_prediction_tier(&snap_pw, false),
            PredictionTier::Tier0HardOff
        );
        predictor.on_server_state(&snap_pw);
        assert_eq!(predictor.active_tier(), PredictionTier::Tier0HardOff);

        // Typing password while server is in `ICANON && !ECHO`: MUST leak ZERO bytes!
        let pw_active = predictor.on_local_input(b"SuperSecretPassword42", t0 + Duration::from_millis(50));
        assert!(pw_active.overlay_ansi.is_empty());
        assert!(predictor.shadow_text().is_empty());

        let _ = pty.kill_and_wait();
    }

    #[tokio::test]
    async fn end_to_end_real_pty_byte_exact_passthrough_modern_vt_sequences() {
        // Spawn a subshell running `stty raw -echo` (disabling ONLCR / OPOST mangling) and emitting
        // OSC 52, OSC 8, OSC 133, Kitty graphics APC, and DEC 2026 verbatim!
        let pty = ServerPty::spawn(
            "/bin/sh",
            [
                "-c",
                "stty raw -echo; printf 'START_VT\x1b[?2026h\x1b]52;c;SGVsbG8=\x07\x1b]8;;https://nsh.dev\x1b\\\\nsh\x1b]8;;\x1b\\\\\x1b]133;A\x07$ \x1b]133;B\x07\x1b_Ga=T,f=100;AAAA\x1b\\\\\x1b[?2026lEND_VT'",
            ],
            [("TERM", "xterm-ghostty")],
            24,
            80,
        )
        .expect("spawn vt emitter");
        let (reader, _writer) = pty.split_io();

        let raw = read_raw_until(&reader, b"END_VT", Duration::from_secs(5)).await;

        let expected_payload = b"START_VT\x1b[?2026h\x1b]52;c;SGVsbG8=\x07\x1b]8;;https://nsh.dev\x1b\\nsh\x1b]8;;\x1b\\\x1b]133;A\x07$ \x1b]133;B\x07\x1b_Ga=T,f=100;AAAA\x1b\\\x1b[?2026lEND_VT";

        // Plane A tee: feed to PassiveVtObserver and ScrollbackRingLog without touching a single byte.
        let mut observer = PassiveVtObserver::new(24, 80);
        let mut ring = ScrollbackRingLog::default();
        observer.observe(&raw);
        let (seq_start, seq_end) = ring.append(&raw).unwrap();

        let ring_recovered = ring.read_range(seq_start, seq_end).unwrap();
        assert_eq!(ring_recovered, raw, "zstd ring log must be 100% byte-exact");
        assert!(
            raw.windows(expected_payload.len())
                .any(|w| w == expected_payload),
            "all modern VT sequences (OSC 52/8/133, Kitty APC, DEC 2026) must pass through 100% byte-exact"
        );
        assert_eq!(observer.osc133_zone(), Osc133Zone::InputB);
        assert!(!observer.vt_modes().contains(VtModeFlags::SYNC_OUT_2026));

        let _ = pty.kill_and_wait();
    }

    #[tokio::test]
    async fn end_to_end_flood_coalescer_with_real_yes_and_oob_sigint() {
        let pty = ServerPty::spawn(
            "/bin/sh",
            ["-c", "yes NSH_FLOOD_TEST_PAYLOAD_0123456789"],
            [("TERM", "xterm-256color")],
            24,
            80,
        )
        .expect("spawn yes");
        let (reader, _writer) = pty.split_io();

        let mut observer = PassiveVtObserver::new(24, 80);
        let mut ring = ScrollbackRingLog::new(256 * 1024, 8 * 1024);
        let mut coalescer = AdaptiveFloodCoalescer::new(FloodConfig {
            min_high_water_mark: 16 * 1024,
            ..FloodConfig::default()
        });

        let mut saw_coalesced = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && !saw_coalesced {
            if let Ok(Ok(PtyReadEvent::Data(chunk))) =
                timeout(Duration::from_millis(200), reader.read_event()).await
            {
                observer.observe(&chunk);
                ring.append(&chunk).unwrap();
                match coalescer.on_pty_output(Bytes::clone(&chunk), &observer, Instant::now()) {
                    FloodAction::EmitCoalesced { snapshot_ansi, .. } => {
                        assert!(snapshot_ansi.starts_with(b"\x1b[?2026h"));
                        saw_coalesced = true;
                    }
                    FloodAction::ForwardRaw(_) | FloodAction::Suppress | FloodAction::ResumeRaw { .. } => {}
                }
            }
        }
        assert!(saw_coalesced, "expected AdaptiveFloodCoalescer to enter coalescing on `yes` flood");
        assert!(coalescer.is_coalescing());

        // Deliver OOB SIGINT + TCOFLUSH and reset coalescer!
        pty.send_oob_signal(Signal::SIGINT, true).unwrap();
        let resume = coalescer.reset_on_interrupt(&observer);
        assert!(matches!(resume, Some(FloodAction::ResumeRaw { .. })));
        assert!(!coalescer.is_coalescing());

        let _ = pty.kill_and_wait();
    }
}
