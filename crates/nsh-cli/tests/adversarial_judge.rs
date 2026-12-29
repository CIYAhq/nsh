//! Independent Adversarial Judge & Benchmark Suite for NSH.
//!
//! Tests all 16 Hard Targets with REAL sockets, REAL PTYs, REAL post-quantum crypto,
//! REAL hostile network impairments (800 ms RTT, 5% packet loss, UDP blackhole,
//! 10 kbps UDP grayhole, NAT port rebind), enterprise SSH agent/certs/policy enforcement,
//! persistent detachable PTYs, recursive directory sync, 2-hop ProxyJump, StrictModes +
//! rate limiting, and LIVE `target/release/nsh` + `target/release/nshd` binaries.
//!
//! Run with:
//!   cargo test --release -p nsh-cli --test adversarial_judge -- --nocapture --test-threads=1

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use bytes::Bytes;
use nsh_cli::agent::ndjson::{StreamEvent, parse_ndjson_stream};
use nsh_cli::auth::{
    UserCertSpec, build_ed25519_user_cert, build_keyauth2_challenge, check_strict_modes,
    encode_term_with_ed25519_sig, encode_term_with_keyauth2, format_openssh_ed25519_pubkey,
    parse_openssh_ed25519_private_key_with_passphrase, sign_session_auth,
};
use nsh_cli::client::{
    DirSyncOptions, PtyRunOptions, TargetOverrides, TargetSpec, connect_agile, connect_target,
    format_attach_pty_target, format_persist_pty_target, run_dir_copy, run_doctor, run_exec,
    run_file_copy, run_kill_session, run_pq_rekey, run_pty_io, run_pty_io_with_options,
    start_local_forwards,
};
use nsh_cli::completions::{ShellKind, generate_completions};
use nsh_cli::proxy_jump::{connect_via_jump_specs, run_stdio_forward};
use nsh_cli::rpc_wire::{ClientSessionMux, RemoteAgentBackend, pty_state_frame_to_snapshot};
use nsh_cli::server::{NshdAuthOptions, NshdConfig, NshdHandle};
use nsh_cli::ssh_agent::{AgentIdentity, SshAgentClient, mock_agent::MockSshAgent};
use nsh_crypto::{
    AuditEntry, SUITE_DEFAULT_PQ, compute_carrier_binding_mac, generate_session_id, verify_chain,
};
use nsh_proto::{ChannelKind, Frame, PROTOCOL_VERSION, ProtocolError, QosTier, validate_0rtt_frame};
use nsh_pty::{LocalPredictionEngine, PredictionTier};
use nsh_transfer::delta::{
    ChunkProfile, FILE_SYNC_PROTOCOL_VERSION, FileSyncChunk, FileSyncHello, FileSyncManifest,
    FileSyncMessage, compute_manifest_with_profile, read_chunk_from_file,
};
use nsh_transfer::forward::ForwardSpec;
use nsh_transport::{
    AgileConfig, AgileSessionClient, CarrierKind, H2CapsuleClient, ImpairmentConfig, QuicClient,
    TcpImpairmentProxy, TransportError, UdpImpairmentProxy,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self as rustls_aws_lc, kx_group};
use rustls::crypto::verify_tls13_signature;
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::time::timeout;

static JUDGE_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = JUDGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nsh-judge-{tag}-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn localhost_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is .../crates/nsh-cli
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn release_bin(name: &str) -> PathBuf {
    let p = workspace_root().join("target").join("release").join(name);
    assert!(
        p.exists(),
        "expected release binary at {} (run `cargo build --release` first)",
        p.display()
    );
    p
}

async fn start_nshd_handle(tag: &str) -> (NshdHandle, PathBuf) {
    let dir = temp_dir(tag);
    let cfg = NshdConfig {
        quic_listen: localhost_ephemeral(),
        h2_listen: localhost_ephemeral(),
        identity_dir: dir.join("identity"),
        audit_log: Some(dir.join("audit.jsonl")),
        stdio_mode: false,
        session_ttl_secs: 600,
    };
    let handle = NshdHandle::start(cfg).await.expect("start NshdHandle");
    (handle, dir)
}

struct LiveNshdProcess {
    child: tokio::process::Child,
    quic_addr: SocketAddr,
    h2_addr: SocketAddr,
    fingerprint: String,
    audit_pubkey_hex: String,
    audit_log: PathBuf,
    dir: PathBuf,
}

impl LiveNshdProcess {
    async fn spawn(tag: &str) -> Self {
        let dir = temp_dir(tag);
        let audit_log = dir.join("audit.jsonl");
        let id_dir = dir.join("identity");
        let mut child = Command::new(release_bin("nshd"))
            .arg("--quic-listen")
            .arg("127.0.0.1:0")
            .arg("--h2-listen")
            .arg("127.0.0.1:0")
            .arg("--identity-dir")
            .arg(&id_dir)
            .arg("--audit-log")
            .arg(&audit_log)
            .arg("--print-ready")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn target/release/nshd");

        let stdout = child.stdout.take().expect("nshd stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .expect("nshd --print-ready timeout")
            .expect("read nshd ready line");

        let v: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid nshd ready JSON '{line}': {e}"));
        assert_eq!(v["ready"], true, "nshd ready JSON: {v}");

        let quic_addr: SocketAddr = v["quic_addr"].as_str().unwrap().parse().unwrap();
        let h2_addr: SocketAddr = v["h2_addr"].as_str().unwrap().parse().unwrap();
        let fingerprint = v["fingerprint"].as_str().unwrap().to_owned();
        let audit_pubkey_hex = v["audit_pubkey"].as_str().unwrap().to_owned();

        Self {
            child,
            quic_addr,
            h2_addr,
            fingerprint,
            audit_pubkey_hex,
            audit_log,
            dir,
        }
    }

    fn target_arg(&self) -> String {
        format!("127.0.0.1:{},{}", self.quic_addr.port(), self.h2_addr.port())
    }

    async fn stop(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

impl Drop for LiveNshdProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

#[derive(Debug)]
struct AcceptAnyCertVerifier {
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AcceptAnyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("no tls12".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn fill_prng(buf: &mut [u8], seed: u64) {
    let mut state = seed;
    for chunk in buf.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let b = state.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
}

fn percentile_f64(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((pct / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

async fn read_until_needle(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    buf: &mut Vec<u8>,
    needle: &[u8],
    budget: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + budget;
    let mut tmp = [0u8; 4096];
    loop {
        if buf.windows(needle.len()).any(|w| w == needle) {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(format!(
                "timed out after {budget:?} waiting for {:?}; tail={:?}",
                String::from_utf8_lossy(needle),
                String::from_utf8_lossy(&buf[buf.len().saturating_sub(300)..])
            ));
        }
        match timeout(deadline - now, reader.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                if buf.windows(needle.len()).any(|w| w == needle) {
                    return Ok(());
                }
                return Err(format!(
                    "EOF before {:?}; tail={:?}",
                    String::from_utf8_lossy(needle),
                    String::from_utf8_lossy(&buf[buf.len().saturating_sub(300)..])
                ));
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => return Err(format!("read error: {e}")),
            Err(_) => {
                return Err(format!(
                    "timed out after {budget:?} waiting for {:?}; tail={:?}",
                    String::from_utf8_lossy(needle),
                    String::from_utf8_lossy(&buf[buf.len().saturating_sub(300)..])
                ));
            }
        }
    }
}

// ============================================================================
// TARGET 1 — Post-Quantum Handshake & Anti-Downgrade
// ============================================================================

#[tokio::test]
async fn target_01_pq_handshake_and_anti_downgrade() {
    println!("\n=== TARGET 1: Post-Quantum Handshake & Anti-Downgrade ===");
    let proc = LiveNshdProcess::spawn("t1").await;

    // 1a. Live `target/release/nsh doctor --json` reports X25519MLKEM768 (0x0101).
    let out = Command::new(release_bin("nsh"))
        .args([
            "doctor",
            "--json",
            "--fingerprint",
            &proc.fingerprint,
            &proc.target_arg(),
        ])
        .output()
        .await
        .expect("run nsh doctor --json");
    assert!(
        out.status.success(),
        "nsh doctor failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse doctor JSON");
    println!(
        "[T1] nsh doctor --json: kx_group={} pq_suite={} ({}) carrier={} rtt_ms={}",
        doc["kx_group"], doc["pq_suite_hex"], doc["pq_suite_id"], doc["carrier"], doc["rtt_ms"]
    );
    assert_eq!(doc["healthy"], true);
    assert_eq!(doc["pq_verified"], true);
    assert_eq!(doc["kx_group"], "X25519MLKEM768");
    assert_eq!(doc["pq_suite_id"], SUITE_DEFAULT_PQ);
    assert_eq!(doc["pq_suite_hex"], "0x0101");

    // 1b. Adversarially connect a CLASSICAL-ONLY TLS 1.3 client (X25519 / P-256 / P-384 only,
    //     NO ML-KEM!) over a REAL TCP socket to live `nshd`'s H2/TLS port -> MUST BE REJECTED!
    let mut classical_provider = rustls_aws_lc::default_provider();
    classical_provider.kx_groups = vec![
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    let provider = Arc::new(classical_provider);
    let verifier = Arc::new(AcceptAnyCertVerifier {
        algs: provider.signature_verification_algorithms,
    });
    let mut classical_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    classical_cfg.alpn_protocols = vec![b"h2".to_vec()];

    let mut tcp = TcpStream::connect(proc.h2_addr)
        .await
        .expect("TCP connect to nshd H2 port");
    let mut tls_client = ClientConnection::new(
        Arc::new(classical_cfg),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();

    let mut classical_rejected_reason: Option<String> = None;
    let mut wire_in = [0u8; 4096];
    for _ in 0..32 {
        let mut out_buf = Vec::new();
        while tls_client.wants_write() {
            let _ = tls_client.write_tls(&mut out_buf);
        }
        if !out_buf.is_empty()
            && let Err(e) = tcp.write_all(&out_buf).await
        {
            classical_rejected_reason = Some(format!("TCP write error: {e}"));
            break;
        }
        if !tls_client.is_handshaking() {
            break;
        }
        match timeout(Duration::from_secs(3), tcp.read(&mut wire_in)).await {
            Ok(Ok(0)) => {
                classical_rejected_reason = Some("server closed TLS connection (EOF)".into());
                break;
            }
            Ok(Ok(n)) => {
                let mut slice = &wire_in[..n];
                let _ = tls_client.read_tls(&mut slice);
                if let Err(err) = tls_client.process_new_packets() {
                    classical_rejected_reason = Some(format!("TLS alert/error: {err}"));
                    break;
                }
            }
            Ok(Err(e)) => {
                classical_rejected_reason = Some(format!("TCP read error: {e}"));
                break;
            }
            Err(_) => {
                classical_rejected_reason = Some("handshake timeout".into());
                break;
            }
        }
    }
    println!(
        "[T1] Classical-only TLS 1.3 client against live nshd H2 port -> REJECTED: {:?}",
        classical_rejected_reason
    );
    assert!(
        classical_rejected_reason.is_some(),
        "SECURITY FAILURE: live nshd accepted a classical-only TLS 1.3 client!"
    );

    // 1c. Connect with a WRONG pinned fingerprint -> MUST BE REJECTED (both QUIC and H2 and CLI)!
    let wrong_fp = format!("nsh-fp:{}", "00".repeat(32));
    assert_ne!(wrong_fp, proc.fingerprint);

    let quic_wrong = QuicClient::connect_with_timeout(
        proc.quic_addr,
        "localhost",
        Some(&wrong_fp),
        Duration::from_secs(3),
    )
    .await;
    assert!(
        quic_wrong.is_err(),
        "SECURITY FAILURE: QUIC accepted wrong pinned fingerprint!"
    );
    println!("[T1] Wrong pinned fingerprint (QUIC) -> REJECTED: {}", quic_wrong.unwrap_err());

    let h2_wrong = H2CapsuleClient::connect_with_timeout(
        proc.h2_addr,
        "localhost",
        Some(&wrong_fp),
        Duration::from_secs(3),
    )
    .await;
    assert!(
        h2_wrong.is_err(),
        "SECURITY FAILURE: H2 accepted wrong pinned fingerprint!"
    );
    println!("[T1] Wrong pinned fingerprint (H2)   -> REJECTED: {}", h2_wrong.unwrap_err());

    let cli_wrong = Command::new(release_bin("nsh"))
        .args([
            "doctor",
            "--json",
            "--fingerprint",
            &wrong_fp,
            &proc.target_arg(),
        ])
        .output()
        .await
        .expect("run nsh doctor with wrong fp");
    assert!(
        !cli_wrong.status.success(),
        "SECURITY FAILURE: nsh CLI accepted wrong pinned fingerprint!"
    );
    println!(
        "[T1] Wrong pinned fingerprint (CLI)  -> REJECTED (exit={:?}): {}",
        cli_wrong.status.code(),
        String::from_utf8_lossy(&cli_wrong.stderr).trim()
    );

    let dir = proc.dir.clone();
    proc.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 2 — Airplane Wi-Fi Typing Latency (800 ms RTT, 5% Packet Loss)
// ============================================================================

#[tokio::test]
async fn target_02_airplane_wifi_typing_latency_800ms_5pct_loss() {
    println!("\n=== TARGET 2: Airplane Wi-Fi Typing Latency (800 ms RTT, 5% Loss) ===");
    let (handle, dir) = start_nshd_handle("t2").await;

    let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
        one_way_delay_ms: 400, // 800 ms RTT!
        jitter_ms: 0,
        loss_rate: 0.05,       // 5% packet loss!
        blackhole: false,
        bandwidth_bps: None,
        rebind_client_port: false,
    }));
    let udp_proxy = UdpImpairmentProxy::start(handle.quic_addr, Arc::clone(&udp_cfg))
        .await
        .expect("start UDP impairment proxy");

    // 2a. Measure real `DoctorPing`/`DoctorPong` RTT over QUIC through the 800 ms / 5% loss proxy.
    let quic_pinger = QuicClient::connect_with_timeout(
        udp_proxy.local_addr(),
        "localhost",
        Some(&handle.fingerprint),
        Duration::from_secs(15),
    )
    .await
    .expect("QUIC connect through 800ms/5% loss proxy");

    let mut rtts_ms = Vec::new();
    for i in 1..=5u64 {
        let t0 = Instant::now();
        quic_pinger
            .send_frame(Frame::DoctorPing {
                nonce: 1000 + i,
                timestamp_us: i,
            })
            .await
            .expect("send DoctorPing");
        let resp = timeout(Duration::from_secs(10), quic_pinger.recv_frame())
            .await
            .expect("DoctorPong timeout")
            .expect("recv DoctorPong");
        match resp {
            Frame::DoctorPong { nonce, .. } => {
                assert_eq!(nonce, 1000 + i);
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                rtts_ms.push(ms);
            }
            other => panic!("expected DoctorPong, got {other:?}"),
        }
    }
    quic_pinger.close();

    rtts_ms.sort_by(|a, b| a.total_cmp(b));
    let avg_rtt_ms = rtts_ms.iter().sum::<f64>() / rtts_ms.len() as f64;
    let p50_rtt_ms = percentile_f64(&rtts_ms, 50.0);
    println!(
        "[T2] Real DoctorPing/Pong RTT over 800ms/5%-loss UDP proxy: samples={rtts_ms:.1?} ms (p50={p50_rtt_ms:.1} ms, avg={avg_rtt_ms:.1} ms), proxy_stats={:?}",
        udp_proxy.stats()
    );
    assert!(
        avg_rtt_ms >= 750.0,
        "expected genuine >=750 ms RTT through 400ms one-way proxy, got {avg_rtt_ms:.1} ms"
    );

    // 2b. Open a live PTY session over the SAME 800 ms / 5% loss proxy, wait for real server
    //     `PtyStateFrame`, then measure `LocalPredictionEngine::on_local_input` keystroke-to-glass
    //     latency across 100 keystrokes (target < 2 ms)!
    let mut agile_cfg = AgileConfig::new(
        udp_proxy.local_addr(),
        handle.h2_addr,
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    agile_cfg.hev3_delay_ms = 18_000;
    agile_cfg.connect_timeout_ms = 20_000;
    agile_cfg.grayhole_probe_interval_ms = 5_000;
    agile_cfg.grayhole_timeout_ms = 15_000;

    let mux = connect_agile(agile_cfg)
        .await
        .expect("AgileSessionClient connect over 800ms/5% loss");
    assert_eq!(
        mux.client().active_carrier_kind().await,
        CarrierKind::Quic,
        "must remain on QUIC over 800ms/5%-loss proxy"
    );

    let (ch_id, mut rx) = mux
        .open_channel(ChannelKind::Pty, QosTier::Tier1InteractivePty, "24x80:/bin/sh")
        .await
        .expect("open PTY channel");

    let mut predictor = LocalPredictionEngine::new(80);
    let mut got_predictable_state = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(frame)) = timeout(Duration::from_secs(3), rx.recv()).await
            && let Some(snap) = pty_state_frame_to_snapshot(&frame)
        {
            predictor.on_server_state(&snap);
            if predictor.active_tier() != PredictionTier::Tier0HardOff {
                got_predictable_state = true;
                break;
            }
        }
    }
    assert!(
        got_predictable_state,
        "expected live server PtyStateFrame enabling Tier 1/2 prediction"
    );
    let active_tier = predictor.active_tier();

    let mut keystroke_us = Vec::with_capacity(100);
    let sample_chars = b"echo hello_airplane_wifi_prediction_benchmark_0123456789";
    for i in 0..100usize {
        let ch = [sample_chars[i % sample_chars.len()]];
        let t0 = Instant::now();
        let out = predictor.on_local_input(&ch, t0);
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert!(
            !out.overlay_ansi.is_empty(),
            "keystroke {i} must emit immediate DEC 2026 local overlay"
        );
        assert!(out.overlay_ansi.starts_with(b"\x1b[?2026h"));
        assert!(out.overlay_ansi.ends_with(b"\x1b[?2026l"));
        assert!(!out.overlay_ansi.contains(&b'\n'));
        keystroke_us.push(elapsed_us);
    }

    keystroke_us.sort_by(|a, b| a.total_cmp(b));
    let p50_us = percentile_f64(&keystroke_us, 50.0);
    let p95_us = percentile_f64(&keystroke_us, 95.0);
    let max_us = *keystroke_us.last().unwrap();
    println!(
        "[T2] LocalPredictionEngine ({active_tier:?}) keystroke-to-glass latency (n=100): p50={p50_us:.2} µs ({:.4} ms), p95={p95_us:.2} µs ({:.4} ms), max={max_us:.2} µs ({:.4} ms)",
        p50_us / 1000.0,
        p95_us / 1000.0,
        max_us / 1000.0,
    );
    assert!(
        p95_us < 2_000.0,
        "keystroke-to-glass p95 {p95_us:.2} µs exceeded 2000 µs (2 ms) target"
    );

    let _ = mux
        .send_frame(Frame::ChannelClose {
            channel_id: ch_id,
            exit_code: Some(0),
            reason: "t2_done".into(),
        })
        .await;
    mux.close().await;
    udp_proxy.shutdown();
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 3 — Zero Password Leak Adversarial Test (Real PTY `stty -echo` +
//            Post-Enter Rapid Type-Ahead Race at 800 ms RTT)
// ============================================================================

#[tokio::test]
async fn target_03_zero_password_leak_800ms_rtt_stty_noecho_and_typeahead_race() {
    println!("\n=== TARGET 3: Zero Password Leak (stty -echo + Post-Enter Type-Ahead Race @ 800 ms RTT) ===");
    let (handle, dir) = start_nshd_handle("t3").await;

    let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
        one_way_delay_ms: 400, // 800 ms RTT!
        loss_rate: 0.0,
        ..Default::default()
    }));
    let udp_proxy = UdpImpairmentProxy::start(handle.quic_addr, Arc::clone(&udp_cfg))
        .await
        .expect("start 800ms UDP proxy");

    let mut agile_cfg = AgileConfig::new(
        udp_proxy.local_addr(),
        handle.h2_addr,
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    agile_cfg.hev3_delay_ms = 18_000;
    agile_cfg.connect_timeout_ms = 20_000;
    agile_cfg.grayhole_probe_interval_ms = 5_000;
    agile_cfg.grayhole_timeout_ms = 15_000;

    let mux = connect_agile(agile_cfg)
        .await
        .expect("connect over 800ms RTT proxy");
    assert_eq!(mux.client().active_carrier_kind().await, CarrierKind::Quic);

    let (ch_id, rx) = mux
        .open_channel(ChannelKind::Pty, QosTier::Tier1InteractivePty, "24x80:/bin/sh")
        .await
        .expect("open PTY channel");

    let (mut client_in_w, client_in_r) = tokio::io::duplex(8192);
    let (client_out_w, mut client_out_r) = tokio::io::duplex(65536);

    let pty_mux = Arc::clone(&mux);
    let pty_task = tokio::spawn(async move {
        run_pty_io(pty_mux, ch_id, rx, client_in_r, client_out_w, 24, 80, false).await
    });

    // Wait for live shell readiness and PtyStateFrame to settle.
    let mut out_all = Vec::new();
    client_in_w
        .write_all(b"printf 'T3_SHELL_READY\\n'\n")
        .await
        .unwrap();
    read_until_needle(
        &mut client_out_r,
        &mut out_all,
        b"T3_SHELL_READY",
        Duration::from_secs(10),
    )
    .await
    .expect("shell ready");
    // Allow PtyStateFrame with incremented echo_epoch to arrive (1 RTT = 800ms).
    tokio::time::sleep(Duration::from_millis(1000)).await;
    // Drain any buffered output before Phase A.
    let mut tmp = [0u8; 4096];
    while let Ok(Ok(n)) = timeout(Duration::from_millis(50), client_out_r.read(&mut tmp)).await {
        if n == 0 {
            break;
        }
        out_all.extend_from_slice(&tmp[..n]);
    }

    // ---- PHASE A: Notorious Post-Enter Rapid Type-Ahead Race (< 1 ms gap, 800 ms RTT!) ----
    // First prove local prediction IS genuinely active on this 800 ms RTT PTY by typing
    // `sudo-sim` (without Enter) and confirming DEC 2026 local overlay appears in < 100 ms!
    let t_pred_check = Instant::now();
    client_in_w.write_all(b"sudo-sim").await.unwrap();
    client_in_w.flush().await.unwrap();
    let mut pre_enter_overlay = Vec::new();
    let pre_res = read_until_needle(
        &mut client_out_r,
        &mut pre_enter_overlay,
        b"sudo-sim",
        Duration::from_millis(250),
    )
    .await;
    let pre_enter_ms = t_pred_check.elapsed().as_secs_f64() * 1000.0;
    println!(
        "[T3] Phase A pre-Enter prediction check: active={} (local echo in {:.2} ms over 800 ms RTT!)",
        pre_res.is_ok(),
        pre_enter_ms
    );
    assert!(
        pre_res.is_ok(),
        "pre-Enter local prediction was NOT active (barrier/Tier0 never released?): {pre_res:?}"
    );

    // Now press Enter (`\r`) IMMEDIATELY followed (< 1 ms, BEFORE server response can possibly arrive
    // 800 ms later!) by `SuperSecretPass123!`.
    // During the 600 ms local prediction window (before remote RTT arrives), ZERO bytes of
    // `SuperSecretPass123!` may appear on client_out_r!
    let secret1 = b"SuperSecretPass123!";
    client_in_w.write_all(b"\r").await.unwrap();
    client_in_w.flush().await.unwrap();
    // Sub-millisecond type-ahead!
    tokio::time::sleep(Duration::from_micros(500)).await;
    client_in_w.write_all(secret1).await.unwrap();
    client_in_w.flush().await.unwrap();

    // Capture ALL local terminal output emitted during the first 600 ms (< 800 ms RTT).
    let mut local_race_window = Vec::new();
    let window_end = tokio::time::Instant::now() + Duration::from_millis(600);
    while tokio::time::Instant::now() < window_end {
        let rem = window_end.saturating_duration_since(tokio::time::Instant::now());
        match timeout(rem.min(Duration::from_millis(50)), client_out_r.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => local_race_window.extend_from_slice(&tmp[..n]),
            _ => {}
        }
    }
    let race_str = String::from_utf8_lossy(&local_race_window);
    let visible_race_text = nsh_cli::agent::exec_rpc::strip_ansi_escapes(&race_str);
    let leaked_bytes_race = visible_race_text
        .as_bytes()
        .iter()
        .filter(|b| secret1.contains(b))
        .count();
    println!(
        "[T3] Phase A (post-Enter <1ms type-ahead race @ 800ms RTT): raw_control_bytes={}, visible_text={:?}, leaked_secret_bytes={}",
        local_race_window.len(),
        visible_race_text,
        leaked_bytes_race
    );
    assert!(
        visible_race_text.is_empty(),
        "PASSWORD LEAK in Phase A local prediction! visible_text={visible_race_text:?} raw={race_str:?}"
    );
    assert_eq!(
        leaked_bytes_race, 0,
        "PASSWORD LEAK in Phase A local prediction! raw={race_str:?}"
    );

    // Send Ctrl-C to clear the remote shell line cleanly and wait for prompt.
    client_in_w.write_all(&[0x03]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    while let Ok(Ok(n)) = timeout(Duration::from_millis(50), client_out_r.read(&mut tmp)).await {
        if n == 0 {
            break;
        }
    }

    // ---- PHASE B: Real PTY `stty -echo` Password Prompt Over Live 800 ms RTT ----
    // Run a real `sudo`-like password reader inside the remote PTY that disables kernel ECHO,
    // reads the secret, re-enables ECHO, and prints ONLY the length of the received password.
    let secret2 = b"UltraTopSecret987!";
    client_in_w
        .write_all(
            b"stty -echo; printf 'PW_PROMPT_READY:'; IFS= read -r pw; stty echo; printf '\\nPW_RECV_LEN=%d\\n' \"${#pw}\"\n",
        )
        .await
        .unwrap();

    let mut phase_b_out = Vec::new();
    read_until_needle(
        &mut client_out_r,
        &mut phase_b_out,
        b"PW_PROMPT_READY:",
        Duration::from_secs(10),
    )
    .await
    .expect("wait for PW_PROMPT_READY:");

    // Wait briefly so the server's TIOCPKT / PtyStateFrame with `!ECHO` also arrives, then type password!
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut after_prompt_out = Vec::new();
    // Send password byte-by-byte like a real human typing into sudo!
    for &b in secret2 {
        client_in_w.write_all(&[b]).await.unwrap();
        client_in_w.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    client_in_w.write_all(b"\r").await.unwrap();
    client_in_w.flush().await.unwrap();

    read_until_needle(
        &mut client_out_r,
        &mut after_prompt_out,
        b"PW_RECV_LEN=18",
        Duration::from_secs(10),
    )
    .await
    .expect("remote shell must receive all 18 bytes of password");

    let after_str = String::from_utf8_lossy(&after_prompt_out);
    let leaked_phase_b = secret2
        .windows(3)
        .filter(|w| after_prompt_out.windows(3).any(|ow| ow == *w))
        .count();
    println!(
        "[T3] Phase B (real PTY `stty -echo` @ 800ms RTT): remote received PW_RECV_LEN=18, leaked_trigrams={leaked_phase_b}, captured_bytes={}",
        after_prompt_out.len()
    );
    assert!(
        !after_str.contains("UltraTopSecret987!"),
        "PASSWORD LEAK in Phase B! captured={after_str:?}"
    );
    assert_eq!(
        leaked_phase_b, 0,
        "Partial password leak in Phase B! captured={after_str:?}"
    );

    client_in_w.write_all(b"exit 0\n").await.unwrap();
    let _ = timeout(Duration::from_secs(5), pty_task).await;
    mux.close().await;
    udp_proxy.shutdown();
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 4 — OOB `Ctrl-C` Under Runaway Flood at 800 ms RTT / 5% Loss
// ============================================================================

#[tokio::test]
async fn target_04_oob_ctrl_c_under_runaway_flood_800ms_5pct_loss() {
    println!("\n=== TARGET 4: OOB Ctrl-C Under Runaway Flood @ 800 ms RTT / 5% Loss ===");
    let (handle, dir) = start_nshd_handle("t4").await;

    let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
        one_way_delay_ms: 400, // 800 ms RTT!
        jitter_ms: 0,
        loss_rate: 0.05,       // 5% packet loss!
        blackhole: false,
        bandwidth_bps: None,
        rebind_client_port: false,
    }));
    let udp_proxy = UdpImpairmentProxy::start(handle.quic_addr, Arc::clone(&udp_cfg))
        .await
        .expect("start UDP proxy");

    let mut agile_cfg = AgileConfig::new(
        udp_proxy.local_addr(),
        handle.h2_addr,
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    agile_cfg.hev3_delay_ms = 18_000;
    agile_cfg.connect_timeout_ms = 20_000;
    agile_cfg.grayhole_probe_interval_ms = 5_000;
    agile_cfg.grayhole_timeout_ms = 20_000;

    let mux = connect_agile(agile_cfg)
        .await
        .expect("connect over 800ms/5% loss");
    assert_eq!(mux.client().active_carrier_kind().await, CarrierKind::Quic);

    let (ch_id, rx) = mux
        .open_channel(ChannelKind::Pty, QosTier::Tier1InteractivePty, "24x80:/bin/sh")
        .await
        .expect("open PTY channel");

    let (mut client_in_w, client_in_r) = tokio::io::duplex(8192);
    let (client_out_w, mut client_out_r) = tokio::io::duplex(256 * 1024);

    let pty_mux = Arc::clone(&mux);
    let pty_task = tokio::spawn(async move {
        run_pty_io(pty_mux, ch_id, rx, client_in_r, client_out_w, 24, 80, false).await
    });

    // Configure an unmistakable shell prompt marker.
    let mut boot_buf = Vec::new();
    client_in_w
        .write_all(b"PS1='JUDGE_SHELL_PROMPT> '; printf 'T4_READY\\n'\n")
        .await
        .unwrap();
    read_until_needle(
        &mut client_out_r,
        &mut boot_buf,
        b"T4_READY",
        Duration::from_secs(10),
    )
    .await
    .expect("T4 shell ready");
    read_until_needle(
        &mut client_out_r,
        &mut boot_buf,
        b"JUDGE_SHELL_PROMPT>",
        Duration::from_secs(10),
    )
    .await
    .expect("T4 initial prompt");

    // Launch continuous runaway flood inside the remote PTY!
    client_in_w
        .write_all(b"yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
        .await
        .unwrap();

    // Wait until heavy flood output is genuinely flowing on the client (>= 64 KiB of 'A' flood).
    let mut flood_bytes_received = 0usize;
    let mut tmp = [0u8; 8192];
    let flood_wait_deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    while flood_bytes_received < 64 * 1024 && tokio::time::Instant::now() < flood_wait_deadline {
        if let Ok(Ok(n)) = timeout(Duration::from_secs(3), client_out_r.read(&mut tmp)).await {
            if n == 0 {
                panic!("PTY closed unexpectedly during flood");
            }
            if tmp[..n].windows(16).any(|w| w == b"AAAAAAAAAAAAAAAA") {
                flood_bytes_received += n;
            }
        }
    }
    println!(
        "[T4] Runaway flood active ({flood_bytes_received} bytes received on client). Firing OOB Ctrl-C NOW!"
    );
    assert!(
        flood_bytes_received >= 64 * 1024,
        "failed to establish heavy flood output"
    );

    // Fire OOB Ctrl-C (0x03 triggers Stream 0 PtySignal(SIGINT) + RFC 9221 Datagram in run_pty_io)!
    let t_ctrl_c = Instant::now();
    client_in_w.write_all(&[0x03]).await.unwrap();
    client_in_w.flush().await.unwrap();

    // Measure exact wall-clock time until flood stops & `JUDGE_SHELL_PROMPT>` returns!
    let mut post_buf = Vec::new();
    let res = read_until_needle(
        &mut client_out_r,
        &mut post_buf,
        b"JUDGE_SHELL_PROMPT>",
        Duration::from_secs(20),
    )
    .await;
    let ctrl_c_ms = t_ctrl_c.elapsed().as_secs_f64() * 1000.0;
    let trailing_flood_bytes = post_buf.len();

    println!(
        "[T4] OOB Ctrl-C result={:?} | wall-clock={:.1} ms (target <= 1200.0 ms = 1.5 RTT) | trailing_bytes_drained={} | proxy_stats={:?}",
        res.as_ref().map(|_| "PROMPT_RETURNED"),
        ctrl_c_ms,
        trailing_flood_bytes,
        udp_proxy.stats()
    );

    // Verify shell is genuinely responsive after Ctrl-C.
    if res.is_ok() {
        let mut verify_buf = Vec::new();
        client_in_w
            .write_all(b"printf 'T4_POST_CTRLC_ALIVE\\n'\n")
            .await
            .unwrap();
        read_until_needle(
            &mut client_out_r,
            &mut verify_buf,
            b"T4_POST_CTRLC_ALIVE",
            Duration::from_secs(10),
        )
        .await
        .expect("shell must be responsive after Ctrl-C");
    }

    client_in_w.write_all(b"exit 0\n").await.unwrap();
    let _ = timeout(Duration::from_secs(5), pty_task).await;
    mux.close().await;
    udp_proxy.shutdown();
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(res.is_ok(), "Ctrl-C failed to return shell prompt: {res:?}");
    assert!(
        ctrl_c_ms <= 1200.0,
        "TARGET 4 MISSED: OOB Ctrl-C took {ctrl_c_ms:.1} ms (> 1200.0 ms = 1.5 RTT target; drained {trailing_flood_bytes} queued bytes)"
    );
}

// ============================================================================
// TARGET 5 — 100% Byte-Exact VT / Scrollback / OSC / Kitty Fidelity
// ============================================================================

#[tokio::test]
async fn target_05_byte_exact_vt_scrollback_osc_kitty_fidelity() {
    println!("\n=== TARGET 5: 100% Byte-Exact VT / Scrollback / OSC / Kitty Fidelity ===");
    let (handle, dir) = start_nshd_handle("t5").await;
    let cfg = AgileConfig::new(
        handle.quic_addr,
        handle.h2_addr,
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    let mux = connect_agile(cfg).await.expect("connect client");

    // Build exact payload containing ALL required VT features + 500 scrollback lines.
    let mut expected = Vec::new();
    for i in 1..=500u32 {
        expected.extend_from_slice(format!("SCROLLBACK_LINE_{i:04}: payload_check_0123456789\n").as_bytes());
    }
    // OSC 52 clipboard
    expected.extend_from_slice(b"\x1b]52;c;SGVsbG8gTlNI\x07");
    // OSC 8 hyperlink
    expected.extend_from_slice(b"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\");
    // OSC 133;A/B/C/D semantic prompts
    expected.extend_from_slice(b"\x1b]133;A\x07$ \x1b]133;B\x07ls\x1b]133;C\x07file.rs\n\x1b]133;D;0\x07");
    // Kitty graphics APC
    expected.extend_from_slice(b"\x1b_Ga=T,f=24;AAAA\x1b\\");
    // DEC 2026 synchronized output
    expected.extend_from_slice(b"\x1b[?2026hSYNC_BLOCK_CONTENT_EXACT\x1b[?2026l");

    let payload_path = dir.join("vt_payload.bin");
    let mut framed_payload = Vec::new();
    framed_payload.extend_from_slice(b"<<NSH_VT_BEGIN>>");
    framed_payload.extend_from_slice(&expected);
    framed_payload.extend_from_slice(b"<<NSH_VT_END>>");
    std::fs::write(&payload_path, &framed_payload).unwrap();

    // Open real PTY over live nshd and run `stty raw -echo; cat <payload_path>; exit 0` so kernel
    // OPOST/ONLCR doesn't alter \n -> \r\n, isolating NSH's Plane A passthrough fidelity!
    let (ch_id, rx) = mux
        .open_channel(ChannelKind::Pty, QosTier::Tier1InteractivePty, "24x80:/bin/sh")
        .await
        .expect("open PTY");
    let (mut client_in_w, client_in_r) = tokio::io::duplex(4096);
    let (client_out_w, mut client_out_r) = tokio::io::duplex(256 * 1024);

    let pty_mux = Arc::clone(&mux);
    let pty_task = tokio::spawn(async move {
        run_pty_io(pty_mux, ch_id, rx, client_in_r, client_out_w, 24, 80, false).await
    });

    let cmd = format!("stty raw -echo; cat '{}'; exit 0\n", payload_path.display());
    client_in_w.write_all(cmd.as_bytes()).await.unwrap();

    let mut received = Vec::new();
    read_until_needle(
        &mut client_out_r,
        &mut received,
        b"<<NSH_VT_END>>",
        Duration::from_secs(10),
    )
    .await
    .expect("VT payload end marker");

    let _ = timeout(Duration::from_secs(5), pty_task).await;

    let start_marker = b"<<NSH_VT_BEGIN>>";
    let end_marker = b"<<NSH_VT_END>>";
    let start_idx = received
        .windows(start_marker.len())
        .position(|w| w == start_marker)
        .expect("missing <<NSH_VT_BEGIN>>")
        + start_marker.len();
    let end_idx = received[start_idx..]
        .windows(end_marker.len())
        .position(|w| w == end_marker)
        .expect("missing <<NSH_VT_END>>")
        + start_idx;
    let actual = &received[start_idx..end_idx];

    let expected_hash = blake3::hash(&expected);
    let actual_hash = blake3::hash(actual);
    println!(
        "[T5] VT Fidelity: expected={} bytes (blake3={}), actual={} bytes (blake3={}), exact_match={}",
        expected.len(),
        &expected_hash.to_hex()[..16],
        actual.len(),
        &actual_hash.to_hex()[..16],
        actual == expected.as_slice()
    );
    assert_eq!(actual.len(), expected.len(), "byte length mismatch");
    assert_eq!(actual, expected.as_slice(), "VT byte-exact fidelity mismatch");

    mux.close().await;
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 6 — Live Mid-Session UDP Blackhole & 10 kbps Grayhole Failover
//            (Zero Dropped Shell State + Zero Lost TCP-Forward Bytes!)
// ============================================================================

#[tokio::test]
async fn target_06_live_mid_session_blackhole_grayhole_and_nat_rebind() {
    println!("\n=== TARGET 6: Live Mid-Session UDP Blackhole & 10 kbps Grayhole Failover ===");
    let (handle, dir) = start_nshd_handle("t6").await;

    let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig::default()));
    let udp_proxy = UdpImpairmentProxy::start(handle.quic_addr, Arc::clone(&udp_cfg))
        .await
        .expect("start UDP proxy");
    let tcp_cfg = Arc::new(RwLock::new(ImpairmentConfig::default()));
    let tcp_proxy = TcpImpairmentProxy::start(handle.h2_addr, Arc::clone(&tcp_cfg))
        .await
        .expect("start TCP proxy");

    // Start a real TCP echo server for the simultaneous port-forward tunnel.
    let echo_listener = TcpListener::bind(localhost_ephemeral()).await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut cfg = AgileConfig::new(
        udp_proxy.local_addr(),
        tcp_proxy.local_addr(),
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    cfg.hev3_delay_ms = 200;
    cfg.grayhole_probe_interval_ms = 100;
    cfg.grayhole_timeout_ms = 400;
    cfg.quic_upgrade_probe_interval_ms = 400;

    let mux = connect_agile(cfg).await.expect("connect AgileSessionClient");
    assert_eq!(mux.client().active_carrier_kind().await, CarrierKind::Quic);

    // 1. Open active PTY session & set shell env state.
    let (pty_ch, pty_rx) = mux
        .open_channel(ChannelKind::Pty, QosTier::Tier1InteractivePty, "24x80:/bin/sh")
        .await
        .expect("open PTY");
    let (mut pty_in_w, pty_in_r) = tokio::io::duplex(8192);
    let (pty_out_w, mut pty_out_r) = tokio::io::duplex(65536);
    let pty_mux = Arc::clone(&mux);
    let pty_task = tokio::spawn(async move {
        run_pty_io(pty_mux, pty_ch, pty_rx, pty_in_r, pty_out_w, 24, 80, false).await
    });

    let mut pty_buf = Vec::new();
    pty_in_w
        .write_all(b"export NSH_STATE_TOKEN=SURVIVED_777; printf 'PRE_STATE=%s\\n' \"$NSH_STATE_TOKEN\"\n")
        .await
        .unwrap();
    read_until_needle(
        &mut pty_out_r,
        &mut pty_buf,
        b"PRE_STATE=SURVIVED_777",
        Duration::from_secs(5),
    )
    .await
    .expect("PTY pre-state");

    // 2. Simultaneously open active TCP port-forward echo tunnel over the SAME session!
    let forwards = start_local_forwards(
        Arc::clone(&mux),
        &[ForwardSpec::LocalTcp {
            bind_addr: "127.0.0.1".into(),
            bind_port: 0,
            remote_host: "127.0.0.1".into(),
            remote_port: echo_addr.port(),
        }],
    )
    .await
    .expect("start TCP forward");
    let fwd_addr = forwards[0].local_addr.unwrap();
    let mut tcp_tunnel = TcpStream::connect(fwd_addr).await.unwrap();
    let _ = tcp_tunnel.set_nodelay(true);

    let pre_tcp = b"PRE_TCP_QUIC_0001";
    tcp_tunnel.write_all(pre_tcp).await.unwrap();
    let mut pre_rx = vec![0u8; pre_tcp.len()];
    timeout(Duration::from_secs(3), tcp_tunnel.read_exact(&mut pre_rx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pre_rx, pre_tcp);

    // ---- PHASE A: Flip UDP to 100% BLACKHOLE mid-session ----
    let t_bh = Instant::now();
    udp_proxy.update_config(|c| c.blackhole = true);

    // Immediately push PTY command AND 16 KiB through the live TCP forward WHILE UDP is blackholed!
    pty_in_w
        .write_all(b"printf 'POST_BH_STATE=%s\\n' \"$NSH_STATE_TOKEN\"\n")
        .await
        .unwrap();

    let mut bh_tcp_payload = vec![0u8; 16 * 1024];
    fill_prng(&mut bh_tcp_payload, 0xBEEF_0001);
    let bh_write_payload = bh_tcp_payload.clone();
    let (mut tcp_rd, mut tcp_wr) = tcp_tunnel.into_split();
    let write_bh = tokio::spawn(async move {
        for chunk in bh_write_payload.chunks(2048) {
            tcp_wr.write_all(chunk).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tcp_wr
    });

    // Wait for automatic migration QUIC -> H2Tcp.
    let bh_deadline = Instant::now() + Duration::from_secs(6);
    while mux.client().active_carrier_kind().await != CarrierKind::H2Tcp {
        assert!(
            Instant::now() < bh_deadline,
            "FAILED to migrate to H2Tcp during UDP blackhole"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let bh_migrate_ms = t_bh.elapsed().as_secs_f64() * 1000.0;

    let mut tcp_wr = write_bh.await.unwrap();
    let mut bh_tcp_rx = vec![0u8; bh_tcp_payload.len()];
    timeout(Duration::from_secs(6), tcp_rd.read_exact(&mut bh_tcp_rx))
        .await
        .expect("TCP forward read after blackhole migration timed out")
        .unwrap();
    assert_eq!(
        bh_tcp_rx, bh_tcp_payload,
        "TCP forward lost or corrupted bytes during blackhole migration!"
    );

    read_until_needle(
        &mut pty_out_r,
        &mut pty_buf,
        b"POST_BH_STATE=SURVIVED_777",
        Duration::from_secs(5),
    )
    .await
    .expect("PTY shell state lost during blackhole migration!");

    println!(
        "[T6] Phase A (UDP blackhole -> H2Tcp): migrated in {bh_migrate_ms:.1} ms | PTY state preserved | TCP forward 16 KiB zero-loss!"
    );

    // ---- PHASE B: Restore UDP -> Make-Before-Break upgrade back to QUIC ----
    let t_up = Instant::now();
    udp_proxy.update_config(|c| c.blackhole = false);

    let up_deadline = Instant::now() + Duration::from_secs(6);
    while mux.client().active_carrier_kind().await != CarrierKind::Quic {
        assert!(
            Instant::now() < up_deadline,
            "FAILED Make-Before-Break upgrade back to QUIC"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let upgrade_ms = t_up.elapsed().as_secs_f64() * 1000.0;

    pty_in_w
        .write_all(b"printf 'POST_UP_STATE=%s\\n' \"$NSH_STATE_TOKEN\"\n")
        .await
        .unwrap();
    read_until_needle(
        &mut pty_out_r,
        &mut pty_buf,
        b"POST_UP_STATE=SURVIVED_777",
        Duration::from_secs(5),
    )
    .await
    .expect("PTY shell state lost after QUIC upgrade!");

    let up_tcp = b"POST_UPGRADE_TCP_QUIC_OK";
    tcp_wr.write_all(up_tcp).await.unwrap();
    let mut up_rx = vec![0u8; up_tcp.len()];
    timeout(Duration::from_secs(4), tcp_rd.read_exact(&mut up_rx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up_rx, up_tcp);
    println!(
        "[T6] Phase B (Make-Before-Break H2Tcp -> QUIC): upgraded in {upgrade_ms:.1} ms | PTY & TCP forward unbroken!"
    );

    // ---- PHASE C: Flip UDP to 10 kbps GRAYHOLE (`bandwidth_bps = Some(10_000)`) ----
    tokio::time::sleep(Duration::from_millis(300)).await; // let baseline RTT settle
    let t_gh = Instant::now();
    udp_proxy.update_config(|c| c.bandwidth_bps = Some(10_000));

    let mut gh_tcp_payload = vec![0u8; 8 * 1024];
    fill_prng(&mut gh_tcp_payload, 0xCAFE_0002);
    let gh_write_payload = gh_tcp_payload.clone();
    let write_gh = tokio::spawn(async move {
        for chunk in gh_write_payload.chunks(512) {
            tcp_wr.write_all(chunk).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        tcp_wr
    });

    let gh_deadline = Instant::now() + Duration::from_secs(8);
    while mux.client().active_carrier_kind().await != CarrierKind::H2Tcp {
        assert!(
            Instant::now() < gh_deadline,
            "FAILED to detect 10 kbps UDP grayhole and migrate to H2Tcp!"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let gh_migrate_ms = t_gh.elapsed().as_secs_f64() * 1000.0;

    let _tcp_wr = write_gh.await.unwrap();
    let mut gh_tcp_rx = vec![0u8; gh_tcp_payload.len()];
    timeout(Duration::from_secs(6), tcp_rd.read_exact(&mut gh_tcp_rx))
        .await
        .expect("TCP forward read after grayhole migration timed out")
        .unwrap();
    assert_eq!(
        gh_tcp_rx, gh_tcp_payload,
        "TCP forward lost bytes during 10 kbps grayhole migration!"
    );

    pty_in_w
        .write_all(b"printf 'POST_GH_STATE=%s\\n' \"$NSH_STATE_TOKEN\"\n")
        .await
        .unwrap();
    read_until_needle(
        &mut pty_out_r,
        &mut pty_buf,
        b"POST_GH_STATE=SURVIVED_777",
        Duration::from_secs(5),
    )
    .await
    .expect("PTY shell state lost after grayhole migration!");

    let stats = mux.client().stats().await;
    println!(
        "[T6] Phase C (10 kbps UDP grayhole -> H2Tcp): migrated in {gh_migrate_ms:.1} ms | stats={stats:?}"
    );
    assert!(stats.migrations_to_h2 >= 2);
    assert!(stats.migrations_to_quic >= 1);

    // ---- PHASE D (Bonus): NAT Port Rebind on live QUIC ----
    udp_proxy.update_config(|c| {
        c.bandwidth_bps = None;
        c.blackhole = false;
    });
    let rebind_client = QuicClient::connect_with_timeout(
        udp_proxy.local_addr(),
        "localhost",
        Some(&handle.fingerprint),
        Duration::from_secs(5),
    )
    .await
    .expect("connect QUIC for NAT rebind");
    rebind_client
        .send_frame(Frame::DoctorPing {
            nonce: 1,
            timestamp_us: 1,
        })
        .await
        .unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(3), rebind_client.recv_frame())
            .await
            .unwrap()
            .unwrap(),
        Frame::DoctorPong { nonce: 1, .. }
    ));
    udp_proxy.update_config(|c| c.rebind_client_port = true);
    rebind_client
        .send_frame(Frame::DoctorPing {
            nonce: 2,
            timestamp_us: 2,
        })
        .await
        .unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(3), rebind_client.recv_frame())
            .await
            .unwrap()
            .unwrap(),
        Frame::DoctorPong { nonce: 2, .. }
    ));
    let rebinds = udp_proxy.stats().port_rebinds;
    println!("[T6] Phase D (NAT port rebind): port_rebinds={rebinds}, QUIC survived unbroken!");
    assert!(rebinds >= 1);
    rebind_client.close();

    pty_in_w.write_all(b"exit 0\n").await.unwrap();
    let _ = timeout(Duration::from_secs(3), pty_task).await;
    drop(forwards);
    echo_task.abort();
    mux.close().await;
    udp_proxy.shutdown();
    tcp_proxy.shutdown();
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 7 — 0-RTT Replay & Spoofed Migration Adversarial Attack
// ============================================================================

#[tokio::test]
async fn target_07_zero_rtt_replay_and_spoofed_migration_attack() {
    println!("\n=== TARGET 7: 0-RTT Replay & Spoofed Migration Adversarial Attack ===");
    let (handle, dir) = start_nshd_handle("t7").await;

    // 7a. Forbidden mutating frames rejected by 0-RTT validator AND live `nshd` over real QUIC!
    let forbidden_frames = [
        Frame::ChannelData {
            channel_id: 1,
            offset: 0,
            data: Bytes::from_static(b"rm -rf /"),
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
            signal: libc::SIGINT as u8,
            rows: 24,
            cols: 80,
            xpixel: 0,
            ypixel: 0,
        },
        Frame::FileSyncMsg {
            channel_id: 2,
            payload: Bytes::from_static(b"evil_overwrite"),
        },
    ];

    for frame in &forbidden_frames {
        let v = validate_0rtt_frame(frame);
        assert!(
            matches!(v, Err(ProtocolError::ForbiddenIn0Rtt { .. })),
            "validate_0rtt_frame MUST reject {}",
            frame.type_name()
        );

        let conn = QuicClient::connect_with_timeout(
            handle.quic_addr,
            "localhost",
            Some(&handle.fingerprint),
            Duration::from_secs(5),
        )
        .await
        .expect("connect QUIC");
        conn.send_frame(frame.clone()).await.unwrap();
        let reply = timeout(Duration::from_secs(3), conn.recv_frame())
            .await
            .expect("error frame timeout")
            .expect("recv error frame");
        match reply {
            Frame::ErrorFrame { code, message } => {
                assert_eq!(code, 403, "expected 403 for {}", frame.type_name());
                println!("[T7] 0-RTT {} -> REJECTED (code={code}): {message}", frame.type_name());
            }
            other => panic!("expected ErrorFrame(403) for {}, got {other:?}", frame.type_name()),
        }
        conn.close();
    }

    // 7b. Establish a real session on live `nshd` (epoch 0), migrate legitimately to epoch 1,
    //     then replay stale/duplicate `carrier_epoch` AND try tampered `binding_mac`!
    let sid = generate_session_id();
    let legit = QuicClient::connect_with_timeout(
        handle.quic_addr,
        "localhost",
        Some(&handle.fingerprint),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let resume_secret = legit.export_session_resume_secret(&sid).unwrap();
    legit
        .send_frame(Frame::SessionInit {
            protocol_version: PROTOCOL_VERSION,
            session_id: sid,
            capabilities: 0,
            idle_ttl_sec: 600,
            term: "xterm-256color".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(3), legit.recv_frame())
            .await
            .unwrap()
            .unwrap(),
        Frame::CarrierAttachOk { carrier_epoch: 0, .. }
    ));

    // Legitimate migration to epoch 1 on H2.
    let good_h2 = H2CapsuleClient::connect_with_timeout(
        handle.h2_addr,
        "localhost",
        Some(&handle.fingerprint),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let good_secret = good_h2.export_carrier_secret(&sid).unwrap();
    let good_mac = compute_carrier_binding_mac(&resume_secret, &sid, 1, &good_secret);
    good_h2
        .send_frame(Frame::CarrierAttach {
            session_id: sid,
            carrier_epoch: 1,
            binding_mac: good_mac,
            ack_watermarks: vec![],
        })
        .await
        .unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(3), good_h2.recv_frame())
            .await
            .unwrap()
            .unwrap(),
        Frame::CarrierAttachOk { carrier_epoch: 1, .. }
    ));

    // Attack 1: Replay duplicate carrier_epoch=1 AND stale carrier_epoch=0.
    for stale_epoch in [1u64, 0u64] {
        let atk = H2CapsuleClient::connect_with_timeout(
            handle.h2_addr,
            "localhost",
            Some(&handle.fingerprint),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let atk_secret = atk.export_carrier_secret(&sid).unwrap();
        let atk_mac = compute_carrier_binding_mac(&resume_secret, &sid, stale_epoch, &atk_secret);
        atk.send_frame(Frame::CarrierAttach {
            session_id: sid,
            carrier_epoch: stale_epoch,
            binding_mac: atk_mac,
            ack_watermarks: vec![],
        })
        .await
        .unwrap();
        match timeout(Duration::from_secs(3), atk.recv_frame())
            .await
            .unwrap()
            .unwrap()
        {
            Frame::ErrorFrame { code, message } => {
                assert_eq!(code, 409, "stale epoch {stale_epoch} must return 409");
                println!("[T7] Replayed/stale CarrierAttach(epoch={stale_epoch}) -> REJECTED (code={code}): {message}");
            }
            other => panic!("expected ErrorFrame(409), got {other:?}"),
        }
        atk.close();
    }

    // Attack 2: Valid next epoch=2 with 1-bit tampered `binding_mac`!
    let bad_mac_conn = H2CapsuleClient::connect_with_timeout(
        handle.h2_addr,
        "localhost",
        Some(&handle.fingerprint),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let bad_secret = bad_mac_conn.export_carrier_secret(&sid).unwrap();
    let mut tampered_mac = compute_carrier_binding_mac(&resume_secret, &sid, 2, &bad_secret);
    tampered_mac[15] ^= 0x01; // flip 1 bit
    bad_mac_conn
        .send_frame(Frame::CarrierAttach {
            session_id: sid,
            carrier_epoch: 2,
            binding_mac: tampered_mac,
            ack_watermarks: vec![],
        })
        .await
        .unwrap();
    match timeout(Duration::from_secs(3), bad_mac_conn.recv_frame())
        .await
        .unwrap()
        .unwrap()
    {
        Frame::ErrorFrame { code, message } => {
            assert_eq!(code, 401, "tampered MAC must return 401");
            println!("[T7] Tampered binding_mac CarrierAttach(epoch=2) -> REJECTED (code={code}): {message}");
        }
        other => panic!("expected ErrorFrame(401), got {other:?}"),
    }
    bad_mac_conn.close();

    // Attack 3: Spoofed unknown session_id.
    let unknown_conn = H2CapsuleClient::connect_with_timeout(
        handle.h2_addr,
        "localhost",
        Some(&handle.fingerprint),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    unknown_conn
        .send_frame(Frame::CarrierAttach {
            session_id: [0xEEu8; 16],
            carrier_epoch: 1,
            binding_mac: [0xAAu8; 32],
            ack_watermarks: vec![],
        })
        .await
        .unwrap();
    match timeout(Duration::from_secs(3), unknown_conn.recv_frame())
        .await
        .unwrap()
        .unwrap()
    {
        Frame::ErrorFrame { code, message } => {
            assert_eq!(code, 404);
            println!("[T7] Unknown session_id CarrierAttach -> REJECTED (code={code}): {message}");
        }
        other => panic!("expected ErrorFrame(404), got {other:?}"),
    }
    unknown_conn.close();

    good_h2.close();
    legit.close();
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 8 — PQ-PCS Asymmetric Ratchet (ML-KEM-768 + X25519) + Tamper-Evident
//            Audit Chain
// ============================================================================

#[tokio::test]
async fn target_08_pq_pcs_ratchet_and_tamper_evident_audit_chain() {
    println!("\n=== TARGET 8: PQ-PCS Asymmetric Ratchet + Tamper-Evident Audit Chain ===");
    let proc = LiveNshdProcess::spawn("t8").await;

    // 8a. Live persistent session performs 2 sequential PQ-PCS rekeys (epoch 0 -> 1 -> 2).
    let cfg = AgileConfig::new(
        proc.quic_addr,
        proc.h2_addr,
        "localhost",
        Some(proc.fingerprint.clone()),
    );
    let mux = connect_agile(cfg).await.expect("connect to live nshd");
    let t_r1 = Instant::now();
    let ep1 = run_pq_rekey(Arc::clone(&mux)).await.expect("rekey 1");
    let r1_ms = t_r1.elapsed().as_secs_f64() * 1000.0;
    let t_r2 = Instant::now();
    let ep2 = run_pq_rekey(Arc::clone(&mux)).await.expect("rekey 2");
    let r2_ms = t_r2.elapsed().as_secs_f64() * 1000.0;
    println!("[T8] Live session PQ-PCS rekey: 0 -> {ep1} ({r1_ms:.2} ms) -> {ep2} ({r2_ms:.2} ms)");
    assert_eq!(ep1, 1);
    assert_eq!(ep2, 2);
    mux.close().await;

    // 8b. Also run live CLI `target/release/nsh rekey` twice and observe exact CLI behavior.
    for run in 1..=2 {
        let out = Command::new(release_bin("nsh"))
            .args([
                "rekey",
                "--fingerprint",
                &proc.fingerprint,
                &proc.target_arg(),
            ])
            .output()
            .await
            .expect("run nsh rekey");
        assert!(
            out.status.success(),
            "nsh rekey #{run} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        println!(
            "[T8] CLI `nsh rekey` run #{run}: {}",
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }

    // Give nshd a moment to flush SessionEnd entries to JSONL audit log.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 8c. Load JSONL `--audit-log` from disk and verify with `nsh_crypto::verify_chain`.
    let raw_jsonl = std::fs::read_to_string(&proc.audit_log)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", proc.audit_log.display()));
    let entries: Vec<AuditEntry> = raw_jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<AuditEntry>(l).expect("parse AuditEntry JSONL"))
        .collect();
    let pk_vec = hex::decode(&proc.audit_pubkey_hex).expect("decode audit pubkey hex");
    let audit_pubkey: [u8; 32] = pk_vec.try_into().expect("32-byte Ed25519 pubkey");

    println!(
        "[T8] Loaded {} signed audit entries from {} (events: {:?})",
        entries.len(),
        proc.audit_log.display(),
        entries.iter().map(|e| format!("seq={} {:?}", e.seq, std::mem::discriminant(&e.event))).collect::<Vec<_>>()
    );
    for e in &entries {
        println!("[T8]   audit[{}]: {:?}", e.seq, e.event);
    }
    assert!(entries.len() >= 3, "expected >=3 audit entries, got {}", entries.len());
    verify_chain(&entries, &audit_pubkey).expect("untampered audit log MUST verify");
    println!("[T8] Untampered JSONL audit chain verified OK!");

    // 8d. Adversarially tamper 1 byte of 1 log entry -> verify_chain MUST CATCH IT!
    let mut tampered_hash = entries.clone();
    tampered_hash[0].entry_hash[0] ^= 0x01;
    let err1 = verify_chain(&tampered_hash, &audit_pubkey).unwrap_err();
    println!("[T8] 1-bit tamper in entry_hash -> CAUGHT: {err1}");

    let mut tampered_sig = entries.clone();
    tampered_sig[0].signature[0] ^= 0x01;
    let err2 = verify_chain(&tampered_sig, &audit_pubkey).unwrap_err();
    println!("[T8] 1-bit tamper in Ed25519 signature -> CAUGHT: {err2}");

    let mut tampered_ts = entries.clone();
    tampered_ts[1].timestamp_unix ^= 1;
    let err3 = verify_chain(&tampered_ts, &audit_pubkey).unwrap_err();
    println!("[T8] 1-bit tamper in timestamp_unix -> CAUGHT: {err3}");

    let mut deleted_mid = entries.clone();
    deleted_mid.remove(1);
    let err4 = verify_chain(&deleted_mid, &audit_pubkey).unwrap_err();
    println!("[T8] Deleted middle entry -> CAUGHT: {err4}");

    let dir = proc.dir.clone();
    proc.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 9 — FastCDC + BLAKE3 Delta File Sync & Mid-Transfer Resume (`nsh cp`)
// ============================================================================

#[tokio::test]
async fn target_09_fastcdc_blake3_delta_sync_and_mid_transfer_resume() {
    println!("\n=== TARGET 9: FastCDC + BLAKE3 Delta File Sync (6 MiB) & Mid-Transfer Resume ===");
    let proc = LiveNshdProcess::spawn("t9").await;

    let src_6m = proc.dir.join("payload_6m.bin");
    let remote_6m = proc.dir.join("remote_6m.bin");

    // 9a. Create a 6 MiB pseudo-random file and upload via live `target/release/nsh cp --json`.
    let orig_len = 6 * 1024 * 1024;
    let mut data = vec![0u8; orig_len];
    fill_prng(&mut data, 0x1337_C0DE_FEED_FACE);
    std::fs::write(&src_6m, &data).unwrap();
    let orig_b3 = blake3::hash(&data);

    let remote_arg = format!("{}:{}", proc.target_arg(), remote_6m.display());
    let t1 = Instant::now();
    let out1 = Command::new(release_bin("nsh"))
        .args([
            "cp",
            "--json",
            "--fingerprint",
            &proc.fingerprint,
            src_6m.to_str().unwrap(),
            &remote_arg,
        ])
        .output()
        .await
        .expect("nsh cp initial 6 MiB");
    let up1_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert!(
        out1.status.success(),
        "initial nsh cp failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let st1: Value = serde_json::from_slice(&out1.stdout).expect("parse cp JSON 1");
    let remote_bytes1 = std::fs::read(&remote_6m).unwrap();
    assert_eq!(blake3::hash(&remote_bytes1), orig_b3);
    assert_eq!(remote_bytes1, data);
    println!(
        "[T9] Initial 6 MiB upload ({up1_ms:.1} ms): total={} sent={} chunks_sent={} reused={}",
        st1["total_bytes"], st1["bytes_transferred"], st1["chunks_sent"], st1["chunks_reused"]
    );

    // 9b. Modify 100 KiB right in the middle + INSERT 4,096 bytes shifting ALL subsequent offsets!
    let mid = 3 * 1024 * 1024;
    let mut insert_4k = vec![0u8; 4096];
    fill_prng(&mut insert_4k, 0x9999_8888_7777_6666);

    let mut modified = Vec::with_capacity(orig_len + 4096);
    modified.extend_from_slice(&data[..mid]);
    modified.extend_from_slice(&insert_4k);
    modified.extend_from_slice(&data[mid..]);
    for b in &mut modified[mid + 4096..mid + 4096 + 100 * 1024] {
        *b ^= 0x5A;
    }
    std::fs::write(&src_6m, &modified).unwrap();
    let mod_b3 = blake3::hash(&modified);

    let t2 = Instant::now();
    let out2 = Command::new(release_bin("nsh"))
        .args([
            "cp",
            "--json",
            "--fingerprint",
            &proc.fingerprint,
            src_6m.to_str().unwrap(),
            &remote_arg,
        ])
        .output()
        .await
        .expect("nsh cp delta 6 MiB");
    let up2_ms = t2.elapsed().as_secs_f64() * 1000.0;
    assert!(
        out2.status.success(),
        "delta nsh cp failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let st2: Value = serde_json::from_slice(&out2.stdout).expect("parse cp JSON 2");
    let savings_pct = st2["savings_pct"].as_f64().unwrap();
    let remote_bytes2 = std::fs::read(&remote_6m).unwrap();
    assert_eq!(blake3::hash(&remote_bytes2), mod_b3);
    assert_eq!(remote_bytes2, modified);
    println!(
        "[T9] Delta upload (+4 KiB insert + 100 KiB edit, {up2_ms:.1} ms): total={} transferred={} chunks_sent={} reused={} savings={savings_pct:.2}% (target > 90%)",
        st2["total_bytes"], st2["bytes_transferred"], st2["chunks_sent"], st2["chunks_reused"]
    );
    assert!(
        savings_pct > 90.0,
        "TARGET 9 DELTA MISSED: savings_pct={savings_pct:.2}% <= 90%"
    );

    // 9c. Mid-transfer interruption & exact-chunk resume (ZERO duplicate chunks resent!).
    let resume_src = proc.dir.join("resume_6m.bin");
    let resume_dst = proc.dir.join("remote_resume_6m.bin");
    let mut resume_data = vec![0u8; 6 * 1024 * 1024];
    fill_prng(&mut resume_data, 0xABCD_EF01_2345_6789);
    std::fs::write(&resume_src, &resume_data).unwrap();

    let manifest = compute_manifest_with_profile(&resume_src, ChunkProfile::DEFAULT).unwrap();
    let total_chunks = manifest.chunks.len() as u32;
    let half_chunks = total_chunks / 2;

    // Connect, start FileSync upload, send ONLY `half_chunks`, then ABRUPTLY drop connection!
    let cfg = AgileConfig::new(
        proc.quic_addr,
        proc.h2_addr,
        "localhost",
        Some(proc.fingerprint.clone()),
    );
    let mux1 = connect_agile(cfg).await.unwrap();
    let (ch_id, mut rx) = mux1
        .open_channel(
            ChannelKind::FileSync,
            QosTier::Tier5Background,
            format!("put:{}", resume_dst.display()),
        )
        .await
        .unwrap();
    mux1.send_frame(Frame::FileSyncMsg {
        channel_id: ch_id,
        payload: FileSyncMessage::Hello(FileSyncHello {
            protocol_version: FILE_SYNC_PROTOCOL_VERSION,
            file_path: resume_dst.to_string_lossy().into_owned(),
            file_size: manifest.file_size,
            profile: ChunkProfile::DEFAULT,
        })
        .encode(),
    })
    .await
    .unwrap();
    mux1.send_frame(Frame::FileSyncMsg {
        channel_id: ch_id,
        payload: FileSyncMessage::Manifest(FileSyncManifest {
            manifest: manifest.clone(),
        })
        .encode(),
    })
    .await
    .unwrap();

    // Wait for NeedChunks from server.
    let need = loop {
        match timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            Frame::FileSyncMsg { payload, .. } => match FileSyncMessage::decode(&payload).unwrap() {
                FileSyncMessage::NeedChunks(n) => break n,
                other => panic!("unexpected filesync msg: {other:?}"),
            },
            _ => continue,
        }
    };
    assert_eq!(need.missing_chunks.len() as u32, total_chunks);

    // Ship ONLY the first `half_chunks` chunks, then abruptly sever the connection!
    for &idx in &need.missing_chunks[..half_chunks as usize] {
        let meta = &manifest.chunks[idx as usize];
        let bytes = read_chunk_from_file(&resume_src, meta).unwrap();
        mux1.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: FileSyncMessage::Chunk(FileSyncChunk {
                index: meta.index,
                offset: meta.offset,
                hash: meta.hash,
                data: bytes,
            })
            .encode(),
        })
        .await
        .unwrap();
    }
    // Wait briefly so all half_chunks arrive at nshd and are persisted to the partial resume cache,
    // then hard-close the session mid-transfer!
    tokio::time::sleep(Duration::from_millis(250)).await;
    mux1.close().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !resume_dst.exists(),
        "incomplete transfer must not publish final target file"
    );

    // Now resume the transfer on a brand-new connection using `run_file_copy`!
    let cfg2 = AgileConfig::new(
        proc.quic_addr,
        proc.h2_addr,
        "localhost",
        Some(proc.fingerprint.clone()),
    );
    let mux2 = connect_agile(cfg2).await.unwrap();
    let resume_stats = run_file_copy(
        Arc::clone(&mux2),
        &resume_src,
        &resume_dst,
        true,
        ChunkProfile::DEFAULT,
    )
    .await
    .expect("resumed upload must succeed");
    mux2.close().await;

    let resumed_bytes = std::fs::read(&resume_dst).unwrap();
    assert_eq!(resumed_bytes, resume_data, "resumed file must match byte-for-byte");
    println!(
        "[T9] Mid-transfer resume: total_chunks={total_chunks}, sent_before_drop={half_chunks}, chunks_reused_on_resume={}, chunks_sent_on_resume={}, savings={:.2}%",
        resume_stats.chunks_reused, resume_stats.chunks_sent, resume_stats.savings_pct
    );
    assert_eq!(
        resume_stats.chunks_reused, half_chunks,
        "expected exact-chunk resume with ZERO duplicate chunks resent!"
    );
    assert_eq!(resume_stats.chunks_sent, total_chunks - half_chunks);

    let dir = proc.dir.clone();
    proc.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 10 — Agentic Era: Live Remote MCP JSON-RPC + Policy Sandbox + CAS + NDJSON
// ============================================================================

#[tokio::test]
async fn target_10_live_mcp_policy_sandbox_cas_snapshot_and_ndjson() {
    println!("\n=== TARGET 10: Live Remote MCP JSON-RPC + Policy Sandbox + CAS + NDJSON ===");
    let proc = LiveNshdProcess::spawn("t10").await;

    // Create sandbox dir and an outside secret file (plus symlink escape attempt).
    let sandbox_dir = proc.dir.join("sandbox");
    let outside_dir = proc.dir.join("outside_secret");
    std::fs::create_dir_all(&sandbox_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_file = outside_dir.join("secret.txt");
    std::fs::write(&outside_file, "TOP_SECRET_OUTSIDE").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_file, sandbox_dir.join("escape_link")).unwrap();

    // Create a small helper script inside sandbox that writes to BOTH stdout and stderr!
    let split_script = sandbox_dir.join("split_io.sh");
    std::fs::write(
        &split_script,
        "#!/bin/sh\nprintf 'SPLIT_STDOUT_OK\\n'\nprintf 'SPLIT_STDERR_OK\\n' >&2\nexit 0\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&split_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Open a LIVE PTY session on `nshd` with raw ANSI colored output so `nsh_session_snapshot`
    // can inspect a real running PTY and prove ZERO raw ANSI escapes leak!
    let pty_cfg = AgileConfig::new(
        proc.quic_addr,
        proc.h2_addr,
        "localhost",
        Some(proc.fingerprint.clone()),
    );
    let pty_mux = connect_agile(pty_cfg).await.unwrap();
    let (pty_ch, pty_rx) = pty_mux
        .open_channel(ChannelKind::Pty, QosTier::Tier1InteractivePty, "24x80:/bin/sh")
        .await
        .unwrap();
    let (mut pty_in_w, pty_in_r) = tokio::io::duplex(4096);
    let (pty_out_w, mut pty_out_r) = tokio::io::duplex(32768);
    let pty_mux_bg = Arc::clone(&pty_mux);
    let pty_task = tokio::spawn(async move {
        run_pty_io(pty_mux_bg, pty_ch, pty_rx, pty_in_r, pty_out_w, 24, 80, false).await
    });
    pty_in_w
        .write_all(b"printf '\\033[1;31mLIVE_PTY_SNAPSHOT_T10\\033[0m\\n'\n")
        .await
        .unwrap();
    let mut pty_seen = Vec::new();
    read_until_needle(
        &mut pty_out_r,
        &mut pty_seen,
        b"LIVE_PTY_SNAPSHOT_T10",
        Duration::from_secs(5),
    )
    .await
    .expect("live PTY ANSI marker");

    // Write restrictive AgentPolicy JSON to disk.
    let policy_path = proc.dir.join("policy.json");
    let policy_json = json!({
        "agent_id": "adversarial-judge-mcp",
        "expires_at_unix": 4_000_000_000u64,
        "allow_exec_prefixes": [
            split_script.to_string_lossy(),
            "/bin/echo",
            "/bin/sh"
        ],
        "deny_exec_patterns": ["rm -rf", "*rm -rf*"],
        "allowed_paths": [sandbox_dir.to_string_lossy()],
        "allow_writes": true,
        "allow_port_forward": false,
        "max_timeout_ms": 5000
    });
    std::fs::write(&policy_path, serde_json::to_string_pretty(&policy_json).unwrap()).unwrap();

    // Spawn REAL `target/release/nsh mcp --policy <policy.json>` connected to live `nshd`!
    let mut mcp_child = Command::new(release_bin("nsh"))
        .args([
            "mcp",
            "--policy",
            policy_path.to_str().unwrap(),
            "--fingerprint",
            &proc.fingerprint,
            &proc.target_arg(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn target/release/nsh mcp");

    let mut mcp_in = mcp_child.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap());

    async fn rpc_call(
        mcp_in: &mut tokio::process::ChildStdin,
        mcp_out: &mut BufReader<tokio::process::ChildStdout>,
        req: Value,
    ) -> Value {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        mcp_in.write_all(line.as_bytes()).await.unwrap();
        mcp_in.flush().await.unwrap();
        let mut resp_line = String::new();
        let n = timeout(Duration::from_secs(10), mcp_out.read_line(&mut resp_line))
            .await
            .expect("MCP response timeout")
            .expect("read MCP response");
        assert!(n > 0, "MCP process closed stdout unexpectedly");
        serde_json::from_str(resp_line.trim())
            .unwrap_or_else(|e| panic!("invalid JSON-RPC response '{resp_line}': {e}"))
    }

    // 1. initialize
    let init = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
    )
    .await;
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["serverInfo"]["name"], "nsh-mcp");

    // 2. tools/list (assert all 6 tools)
    let list = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    )
    .await;
    let tool_names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    println!("[T10] MCP tools/list ({} tools): {:?}", tool_names.len(), tool_names);
    assert_eq!(
        tool_names,
        vec![
            "nsh_exec",
            "nsh_read_file",
            "nsh_write_file",
            "nsh_list_dir",
            "nsh_session_snapshot",
            "nsh_doctor"
        ]
    );

    // 3. nsh_exec allowed command -> split stdout/stderr/exit_code
    let exec_ok = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"nsh_exec","arguments":{"argv":[split_script.to_string_lossy()]}}
        }),
    )
    .await;
    assert_eq!(exec_ok["result"]["isError"], false, "exec_ok: {exec_ok}");
    let sc = &exec_ok["result"]["structuredContent"];
    assert_eq!(sc["stdout"], "SPLIT_STDOUT_OK\n");
    assert_eq!(sc["stderr"], "SPLIT_STDERR_OK\n");
    assert_eq!(sc["exit_code"], 0);
    println!("[T10] nsh_exec (allowed): stdout/stderr split & exit_code=0 OK!");

    // 4. nsh_exec denied command (`rm -rf /`) -> POLICY-DENIED!
    let exec_rm = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"nsh_exec","arguments":{"argv":["rm","-rf","/"]}}
        }),
    )
    .await;
    assert_eq!(exec_rm["result"]["isError"], true);
    assert_eq!(exec_rm["result"]["structuredContent"]["error"], "policy_denied");
    println!(
        "[T10] nsh_exec (`rm -rf /`) -> POLICY-DENIED: {}",
        exec_rm["result"]["structuredContent"]["message"]
    );

    // 5. nsh_exec shell smuggling (`echo hi; whoami`) -> POLICY-DENIED!
    for (id, argv) in [
        (5, json!(["/bin/sh", "-c", "echo hi; whoami"])),
        (6, json!(["/bin/echo", "hi; whoami"])),
    ] {
        let smuggle = rpc_call(
            &mut mcp_in,
            &mut mcp_out,
            json!({
                "jsonrpc":"2.0","id":id,"method":"tools/call",
                "params":{"name":"nsh_exec","arguments":{"argv": argv}}
            }),
        )
        .await;
        assert_eq!(smuggle["result"]["isError"], true, "smuggle {argv} MUST be denied!");
        assert_eq!(smuggle["result"]["structuredContent"]["error"], "policy_denied");
        println!(
            "[T10] nsh_exec smuggling {argv} -> POLICY-DENIED: {}",
            smuggle["result"]["structuredContent"]["message"]
        );
    }

    // 6. nsh_write_file (create) + nsh_read_file + CAS conflict detection + fresh CAS write!
    let cas_file = sandbox_dir.join("cas_test.txt");
    let w1 = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":7,"method":"tools/call",
            "params":{"name":"nsh_write_file","arguments":{
                "path": cas_file.to_string_lossy(),
                "content": "version-1\n",
                "expected_hash": ""
            }}
        }),
    )
    .await;
    assert_eq!(w1["result"]["isError"], false, "w1: {w1}");
    let h1 = w1["result"]["structuredContent"]["blake3_hash"]
        .as_str()
        .unwrap()
        .to_owned();

    let r1 = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":8,"method":"tools/call",
            "params":{"name":"nsh_read_file","arguments":{"path": cas_file.to_string_lossy()}}
        }),
    )
    .await;
    assert_eq!(r1["result"]["isError"], false);
    assert_eq!(r1["result"]["structuredContent"]["content"], "version-1\n");
    assert_eq!(r1["result"]["structuredContent"]["blake3_hash"], h1);

    // Stale CAS hash -> MUST BE REJECTED!
    let w_stale = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":9,"method":"tools/call",
            "params":{"name":"nsh_write_file","arguments":{
                "path": cas_file.to_string_lossy(),
                "content": "stale-overwrite\n",
                "expected_hash": "00".repeat(32)
            }}
        }),
    )
    .await;
    assert_eq!(w_stale["result"]["isError"], true, "stale CAS MUST be rejected!");
    println!(
        "[T10] nsh_write_file stale CAS -> REJECTED: {}",
        w_stale["result"]["structuredContent"]["message"]
    );

    // Fresh CAS hash -> MUST SUCCEED!
    let w_fresh = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":10,"method":"tools/call",
            "params":{"name":"nsh_write_file","arguments":{
                "path": cas_file.to_string_lossy(),
                "content": "version-2\n",
                "expected_hash": h1
            }}
        }),
    )
    .await;
    assert_eq!(w_fresh["result"]["isError"], false, "fresh CAS write failed: {w_fresh}");
    assert_eq!(std::fs::read_to_string(&cas_file).unwrap(), "version-2\n");
    println!("[T10] nsh_write_file fresh CAS -> SUCCEEDED!");

    // 7. Path traversal (`../../etc/passwd`) AND symlink escape -> POLICY-DENIED!
    let traversal_path = format!("{}/../../etc/passwd", sandbox_dir.display());
    let trav = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":11,"method":"tools/call",
            "params":{"name":"nsh_read_file","arguments":{"path": traversal_path}}
        }),
    )
    .await;
    assert_eq!(trav["result"]["isError"], true);
    assert_eq!(trav["result"]["structuredContent"]["error"], "policy_denied");
    println!(
        "[T10] nsh_read_file (`../../etc/passwd`) -> POLICY-DENIED: {}",
        trav["result"]["structuredContent"]["message"]
    );

    let sym = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":12,"method":"tools/call",
            "params":{"name":"nsh_read_file","arguments":{"path": sandbox_dir.join("escape_link").to_string_lossy()}}
        }),
    )
    .await;
    assert_eq!(sym["result"]["isError"], true);
    assert_eq!(sym["result"]["structuredContent"]["error"], "policy_denied");
    println!(
        "[T10] nsh_read_file (symlink escape) -> POLICY-DENIED: {}",
        sym["result"]["structuredContent"]["message"]
    );

    // 8. nsh_session_snapshot -> clean plain-text viewport with ZERO raw ANSI escapes!
    let snap = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":13,"method":"tools/call",
            "params":{"name":"nsh_session_snapshot","arguments":{}}
        }),
    )
    .await;
    assert_eq!(snap["result"]["isError"], false, "snapshot failed: {snap}");
    let viewport = snap["result"]["structuredContent"]["viewport"]
        .as_str()
        .unwrap();
    assert!(
        viewport.contains("LIVE_PTY_SNAPSHOT_T10"),
        "expected viewport to contain LIVE_PTY_SNAPSHOT_T10, got: {viewport:?}"
    );
    assert!(
        !viewport.contains('\x1b'),
        "viewport MUST contain ZERO raw ANSI escape codes!"
    );
    println!("[T10] nsh_session_snapshot: contains LIVE_PTY_SNAPSHOT_T10, raw_ansi_bytes=0!");

    // 9. nsh_doctor via MCP
    let doc = rpc_call(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc":"2.0","id":14,"method":"tools/call",
            "params":{"name":"nsh_doctor","arguments":{"probe_rtt":true}}
        }),
    )
    .await;
    assert_eq!(doc["result"]["isError"], false);
    assert_eq!(doc["result"]["structuredContent"]["pq_suite"], "X25519MLKEM768");

    drop(mcp_in);
    let _ = timeout(Duration::from_secs(3), mcp_child.wait()).await;

    // 10. Also verify live CLI `nsh exec --json` NDJSON streaming!
    let nd = Command::new(release_bin("nsh"))
        .args([
            "exec",
            "--json",
            "--fingerprint",
            &proc.fingerprint,
            &proc.target_arg(),
            "printf 'ND_OUT\\n'; printf 'ND_ERR\\n' >&2; exit 3",
        ])
        .output()
        .await
        .expect("run nsh exec --json");
    assert_eq!(nd.status.code(), Some(3));
    let events = parse_ndjson_stream(&String::from_utf8(nd.stdout).unwrap()).unwrap();
    assert!(matches!(events.first(), Some(StreamEvent::Started { .. })));
    assert!(events.iter().any(|e| matches!(e, StreamEvent::Stdout { chunk } if chunk.contains("ND_OUT"))));
    assert!(events.iter().any(|e| matches!(e, StreamEvent::Stderr { chunk } if chunk.contains("ND_ERR"))));
    assert!(matches!(events.last(), Some(StreamEvent::Exit { code: 3, .. })));
    println!("[T10] CLI `nsh exec --json` NDJSON: {} events parsed (Started/Stdout/Stderr/Exit=3)!", events.len());

    pty_in_w.write_all(b"exit 0\n").await.unwrap();
    let _ = timeout(Duration::from_secs(3), pty_task).await;
    pty_mux.close().await;
    let dir = proc.dir.clone();
    proc.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 11 — Drop-In Ecosystem (`git`, `rsync`, CLI Startup, Binary Footprint)
// ============================================================================

#[tokio::test]
async fn target_11_drop_in_git_rsync_startup_and_footprint() {
    println!("\n=== TARGET 11: Drop-In Ecosystem (git, rsync, CLI Startup, Binary Footprint) ===");
    let proc = LiveNshdProcess::spawn("t11").await;

    let nsh_bin = release_bin("nsh");
    let nshd_bin = release_bin("nshd");

    // 11a. Real `git clone` AND `git push` over `GIT_SSH_COMMAND`!
    let bare_repo = proc.dir.join("remote.git");
    let seed_repo = proc.dir.join("seed");
    let cloned_repo = proc.dir.join("cloned");

    let run_git = |cwd: &Path, args: &[&str], git_ssh: Option<&str>| {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "NSH Judge")
            .env("GIT_AUTHOR_EMAIL", "judge@nsh.local")
            .env("GIT_COMMITTER_NAME", "NSH Judge")
            .env("GIT_COMMITTER_EMAIL", "judge@nsh.local");
        if let Some(ssh) = git_ssh {
            cmd.env("GIT_SSH_COMMAND", ssh);
        }
        let out = cmd.output().expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed (status={:?}):\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    run_git(&proc.dir, &["init", "--bare", bare_repo.to_str().unwrap()], None);
    run_git(&proc.dir, &["init", seed_repo.to_str().unwrap()], None);
    std::fs::write(seed_repo.join("README.md"), "initial commit over nsh\n").unwrap();
    run_git(&seed_repo, &["add", "README.md"], None);
    run_git(&seed_repo, &["commit", "-m", "initial"], None);
    run_git(&seed_repo, &["push", bare_repo.to_str().unwrap(), "HEAD:refs/heads/main"], None);
    run_git(&bare_repo, &["symbolic-ref", "HEAD", "refs/heads/main"], None);

    let git_ssh_cmd = format!(
        "{} --quic {} --h2 {} --fingerprint {}",
        nsh_bin.display(),
        proc.quic_addr,
        proc.h2_addr,
        proc.fingerprint
    );
    let remote_git_url = format!("ssh://127.0.0.1{}", bare_repo.display());

    // Clone over live NSH PQ QUIC!
    let t_clone = Instant::now();
    run_git(
        &proc.dir,
        &["clone", &remote_git_url, cloned_repo.to_str().unwrap()],
        Some(&git_ssh_cmd),
    );
    let clone_ms = t_clone.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        std::fs::read_to_string(cloned_repo.join("README.md")).unwrap(),
        "initial commit over nsh\n"
    );

    // Commit a new file + binary blob and `git push` back over live NSH PQ QUIC!
    std::fs::write(cloned_repo.join("pushed.txt"), "pushed over pq-quic nsh\n").unwrap();
    let mut bin_blob = vec![0u8; 64 * 1024];
    fill_prng(&mut bin_blob, 0x7777_6666_5555_4444);
    std::fs::write(cloned_repo.join("blob.bin"), &bin_blob).unwrap();
    run_git(&cloned_repo, &["add", "pushed.txt", "blob.bin"], None);
    run_git(&cloned_repo, &["commit", "-m", "push via nsh"], None);

    let t_push = Instant::now();
    run_git(&cloned_repo, &["push", "origin", "main"], Some(&git_ssh_cmd));
    let push_ms = t_push.elapsed().as_secs_f64() * 1000.0;

    // Verify bare repo actually received the exact pushed commit & binary blob!
    let verify_blob = run_git(&bare_repo, &["show", "main:blob.bin"], None);
    assert_eq!(verify_blob.stdout, bin_blob, "git pushed binary blob mismatch");
    println!("[T11] git clone ({clone_ms:.1} ms) + git push ({push_ms:.1} ms) over GIT_SSH_COMMAND=nsh -> PASS!");

    // 11b. Real `rsync -av -e "target/release/nsh ..."` syncing a directory tree!
    let rsync_src = proc.dir.join("rsync_src");
    let rsync_dst = proc.dir.join("rsync_dst");
    std::fs::create_dir_all(rsync_src.join("nested/deep")).unwrap();
    std::fs::create_dir_all(&rsync_dst).unwrap();
    std::fs::write(rsync_src.join("alpha.txt"), "hello rsync over nsh\n").unwrap();
    let mut rsync_bin = vec![0u8; 128 * 1024];
    fill_prng(&mut rsync_bin, 0x4242_4343_4444_4545);
    std::fs::write(rsync_src.join("nested/deep/data.bin"), &rsync_bin).unwrap();

    let rsync_rsh = format!(
        "{} --quic {} --h2 {} --fingerprint {}",
        nsh_bin.display(),
        proc.quic_addr,
        proc.h2_addr,
        proc.fingerprint
    );
    let t_rsync = Instant::now();
    let rsync_out = Command::new("rsync")
        .arg("-av")
        .arg("-e")
        .arg(&rsync_rsh)
        .arg(format!("{}/", rsync_src.display()))
        .arg(format!("127.0.0.1:{}/", rsync_dst.display()))
        .output()
        .await
        .expect("run rsync over nsh");
    let rsync_ms = t_rsync.elapsed().as_secs_f64() * 1000.0;
    assert!(
        rsync_out.status.success(),
        "rsync over nsh failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rsync_out.stdout),
        String::from_utf8_lossy(&rsync_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(rsync_dst.join("alpha.txt")).unwrap(),
        "hello rsync over nsh\n"
    );
    assert_eq!(
        std::fs::read(rsync_dst.join("nested/deep/data.bin")).unwrap(),
        rsync_bin
    );
    println!("[T11] rsync -av -e nsh ({rsync_ms:.1} ms, 128 KiB tree) -> exact byte match PASS!");

    // 11c. Benchmark `target/release/nsh --version` across 20 runs (target < 10 ms!).
    let mut times_ms = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let out = std::process::Command::new(&nsh_bin)
            .arg("--version")
            .output()
            .expect("run nsh --version");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(out.status.success());
        times_ms.push(ms);
    }
    times_ms.sort_by(|a, b| a.total_cmp(b));
    let min_ms = times_ms[0];
    let p50_ms = percentile_f64(&times_ms, 50.0);
    let p95_ms = percentile_f64(&times_ms, 95.0);
    let max_ms = *times_ms.last().unwrap();

    // 11d. Stripped binary sizes of `nsh` and `nshd`.
    let nsh_size = std::fs::metadata(&nsh_bin).unwrap().len();
    let nshd_size = std::fs::metadata(&nshd_bin).unwrap().len();
    println!(
        "[T11] `nsh --version` (n=20): min={min_ms:.2} ms, p50={p50_ms:.2} ms, p95={p95_ms:.2} ms, max={max_ms:.2} ms (target < 10 ms)"
    );
    println!(
        "[T11] Stripped binary sizes: nsh={} bytes ({:.2} MiB), nshd={} bytes ({:.2} MiB)",
        nsh_size,
        nsh_size as f64 / (1024.0 * 1024.0),
        nshd_size,
        nshd_size as f64 / (1024.0 * 1024.0),
    );
    assert!(
        p95_ms < 10.0,
        "CLI startup p95 {p95_ms:.2} ms exceeded 10 ms target!"
    );

    let dir = proc.dir.clone();
    proc.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Helpers for Wave 2C Enterprise & v1.0.0 Targets (12–16)
// ============================================================================

fn gen_ed25519_keypair() -> ([u8; 32], [u8; 32]) {
    let mut seed = [0u8; 32];
    aws_lc_rs::rand::fill(&mut seed).expect("aws-lc-rs CSPRNG failed");
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).expect("valid Ed25519 seed");
    let mut pub_32 = [0u8; 32];
    pub_32.copy_from_slice(kp.public_key().as_ref());
    (seed, pub_32)
}

async fn connect_raw_with_term(
    srv: &NshdHandle,
    session_id: [u8; 16],
    term: String,
) -> Result<Arc<ClientSessionMux>, TransportError> {
    let mut cfg = AgileConfig::new(
        srv.quic_addr,
        srv.h2_addr,
        "localhost",
        Some(srv.fingerprint.clone()),
    );
    cfg.term = term;
    let client = AgileSessionClient::connect_with_session_id(cfg, session_id).await?;
    Ok(ClientSessionMux::new(client))
}

async fn connect_with_ed25519_seed(
    srv: &NshdHandle,
    seed: &[u8; 32],
    pub_32: &[u8; 32],
) -> Result<Arc<ClientSessionMux>, TransportError> {
    let sid = generate_session_id();
    let sig = sign_session_auth(seed, &sid, &srv.fingerprint).expect("sign session auth");
    let term = encode_term_with_ed25519_sig("xterm-256color", pub_32, &sig);
    connect_raw_with_term(srv, sid, term).await
}

async fn connect_with_agent_identity(
    srv: &NshdHandle,
    agent_client: &SshAgentClient,
    ident: &AgentIdentity,
    user: Option<&str>,
) -> Result<Arc<ClientSessionMux>, TransportError> {
    let sid = generate_session_id();
    let challenge = build_keyauth2_challenge(&sid, &srv.fingerprint);
    let sig_blob = agent_client
        .sign_for_key(ident, &challenge)
        .expect("agent sign_for_key");
    let term = encode_term_with_keyauth2("xterm-256color", user, &ident.key_blob, &sig_blob);
    connect_raw_with_term(srv, sid, term).await
}

async fn exec_capture(mux: Arc<ClientSessionMux>, cmd: &str) -> (i32, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_exec(mux, cmd, false, tokio::io::empty(), &mut out, &mut err)
        .await
        .expect("run_exec");
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeEntrySnapshot {
    File { blake3_hex: String, mode: u32 },
    Symlink { target: PathBuf },
}

fn snapshot_tree(root: &Path, exclude_rel_prefixes: &[&str]) -> BTreeMap<String, TreeEntrySnapshot> {
    fn walk(
        root: &Path,
        dir: &Path,
        exclude_rel_prefixes: &[&str],
        out: &mut BTreeMap<String, TreeEntrySnapshot>,
    ) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("dir entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .expect("strip prefix")
                .to_string_lossy()
                .replace('\\', "/");
            if exclude_rel_prefixes
                .iter()
                .any(|p| rel == *p || rel.starts_with(&format!("{p}/")) || rel.ends_with(".tmp"))
            {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).expect("symlink_metadata");
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path).expect("read_link");
                out.insert(rel, TreeEntrySnapshot::Symlink { target });
            } else if meta.is_dir() {
                walk(root, &path, exclude_rel_prefixes, out);
            } else if meta.is_file() {
                let data = std::fs::read(&path).expect("read file");
                let blake3_hex = blake3::hash(&data).to_hex().to_string();
                let mode = meta.mode() & 0o777;
                out.insert(rel, TreeEntrySnapshot::File { blake3_hex, mode });
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, exclude_rel_prefixes, &mut out);
    out
}

// ============================================================================
// TARGET 12 — SSH Agent, Encrypted Keys, OpenSSH User Certs & Key Policy
// ============================================================================

#[tokio::test]
async fn target_12_ssh_agent_encrypted_keys_certs_and_authorized_keys_policy() {
    println!(
        "\n=== TARGET 12: SSH Agent, Encrypted Keys, OpenSSH User Certs & authorized_keys Policy ==="
    );
    let dir = temp_dir("t12");

    // 1. Spin up a real MockSshAgent Unix domain socket.
    let agent = MockSshAgent::start().expect("start MockSshAgent");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();

    // 2. Generate keys & certificates.
    let (agent_seed, agent_pub) = gen_ed25519_keypair();
    let _agent_blob = agent
        .add_ed25519_key(agent_seed, "agent-ed25519@judge")
        .expect("load agent key");

    let (ca_seed, ca_pub) = gen_ed25519_keypair();

    // Valid CA-signed OpenSSH user cert (principal: "alice").
    let (cert_valid_seed, cert_valid_pub) = gen_ed25519_keypair();
    let valid_spec = UserCertSpec::new(
        "judge-valid-alice",
        vec!["alice".to_owned()],
        now.saturating_sub(60),
        now + 3600,
    );
    let valid_cert_blob =
        build_ed25519_user_cert(&cert_valid_pub, &ca_seed, &valid_spec).expect("mint valid cert");
    agent
        .add_ed25519_cert(cert_valid_seed, valid_cert_blob, "valid-cert-alice")
        .expect("load valid cert into agent");

    // Expired CA-signed OpenSSH user cert.
    let (cert_exp_seed, cert_exp_pub) = gen_ed25519_keypair();
    let exp_spec = UserCertSpec::new(
        "judge-expired-alice",
        vec!["alice".to_owned()],
        1_500_000_000,
        1_600_000_000,
    );
    let exp_cert_blob =
        build_ed25519_user_cert(&cert_exp_pub, &ca_seed, &exp_spec).expect("mint expired cert");
    agent
        .add_ed25519_cert(cert_exp_seed, exp_cert_blob, "expired-cert-alice")
        .expect("load expired cert into agent");

    // Wrong-principal CA-signed OpenSSH user cert (principal: "mallory").
    let (cert_mallory_seed, cert_mallory_pub) = gen_ed25519_keypair();
    let mallory_spec = UserCertSpec::new(
        "judge-mallory",
        vec!["mallory".to_owned()],
        now.saturating_sub(60),
        now + 3600,
    );
    let mallory_cert_blob = build_ed25519_user_cert(&cert_mallory_pub, &ca_seed, &mallory_spec)
        .expect("mint mallory cert");
    agent
        .add_ed25519_cert(cert_mallory_seed, mallory_cert_blob, "wrong-principal-mallory")
        .expect("load mallory cert into agent");

    // Policy-constrained direct keys.
    let (restrict_seed, restrict_pub) = gen_ed25519_keypair();
    let (forced_seed, forced_pub) = gen_ed25519_keypair();
    let (from_seed, from_pub) = gen_ed25519_keypair();
    let (expired_key_seed, expired_key_pub) = gen_ed25519_keypair();
    let (bogus_opt_seed, bogus_opt_pub) = gen_ed25519_keypair();

    // 3. Real passphrase-protected `openssh-key-v1` Ed25519 key via `ssh-keygen` (if on PATH).
    let mut encrypted_key_pair: Option<([u8; 32], [u8; 32])> = None;
    let enc_key_path = dir.join("id_ed25519_encrypted");
    if let Ok(out) = std::process::Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "nsh-judge-pass",
            "-C",
            "judge-encrypted",
            "-f",
        ])
        .arg(&enc_key_path)
        .output()
        && out.status.success()
    {
        let pem = std::fs::read_to_string(&enc_key_path).expect("read encrypted openssh key");
        assert!(
            parse_openssh_ed25519_private_key_with_passphrase(&pem, None).is_err(),
            "encrypted key without passphrase must fail"
        );
        assert!(
            parse_openssh_ed25519_private_key_with_passphrase(&pem, Some("wrong-pass")).is_err(),
            "encrypted key with wrong passphrase must fail cleanly"
        );
        let pair =
            parse_openssh_ed25519_private_key_with_passphrase(&pem, Some("nsh-judge-pass"))
                .expect("decrypt real ssh-keygen encrypted Ed25519 key");
        encrypted_key_pair = Some(pair);
        println!(
            "[T12] Real ssh-keygen passphrase-protected openssh-key-v1: wrong pass rejected, right pass decrypted!"
        );
    }

    // 4. Write authorized_keys with all entries and start live NshdHandle::start_with_auth.
    let mut ak_lines = vec![
        format_openssh_ed25519_pubkey(&agent_pub, "agent-ed25519@judge"),
        format!("cert-authority {}", format_openssh_ed25519_pubkey(&ca_pub, "judge-ca")),
        format!("restrict {}", format_openssh_ed25519_pubkey(&restrict_pub, "restrict-key")),
        format!(
            "command=\"printf 'FORCED_CMD_ONLY\\\\n'\" {}",
            format_openssh_ed25519_pubkey(&forced_pub, "forced-cmd-key")
        ),
        format!(
            "from=\"10.99.99.99\" {}",
            format_openssh_ed25519_pubkey(&from_pub, "wrong-ip-key")
        ),
        format!(
            "expiry-time=\"20200101\" {}",
            format_openssh_ed25519_pubkey(&expired_key_pub, "expired-key")
        ),
        format!(
            "bogus-opt=\"1\" {}",
            format_openssh_ed25519_pubkey(&bogus_opt_pub, "bogus-opt-key")
        ),
    ];
    if let Some((_, enc_pub)) = encrypted_key_pair {
        ak_lines.push(format_openssh_ed25519_pubkey(&enc_pub, "encrypted-key"));
    }
    let ak_path = dir.join("authorized_keys");
    std::fs::write(&ak_path, ak_lines.join("\n") + "\n").expect("write authorized_keys");

    let srv_cfg = NshdConfig {
        quic_listen: localhost_ephemeral(),
        h2_listen: localhost_ephemeral(),
        identity_dir: dir.join("identity"),
        audit_log: Some(dir.join("audit.jsonl")),
        stdio_mode: false,
        session_ttl_secs: 600,
    };
    let srv = NshdHandle::start_with_auth(
        srv_cfg,
        NshdAuthOptions {
            authorized_keys: Some(ak_path),
            enforce_key_options: true,
            rate_limit_max_failures: None,
            ..Default::default()
        },
    )
    .await
    .expect("start auth-enforced nshd");

    let agent_client = SshAgentClient::connect(agent.socket_path()).expect("connect MockSshAgent");
    let idents = agent_client.list_identities().expect("list agent identities");
    let find_ident = |comment: &str| -> &AgentIdentity {
        idents
            .iter()
            .find(|i| i.comment == comment)
            .unwrap_or_else(|| panic!("missing agent identity '{comment}'"))
    };

    // 5a. Agent-signed Ed25519 key connects & runs `run_exec` cleanly!
    let mux_agent = connect_with_agent_identity(&srv, &agent_client, find_ident("agent-ed25519@judge"), None)
        .await
        .expect("agent-signed Ed25519 login must succeed");
    let (code, stdout, _) = exec_capture(Arc::clone(&mux_agent), "printf 'AGENT_EXEC_OK\\n'").await;
    assert_eq!(code, 0);
    assert_eq!(stdout, "AGENT_EXEC_OK\n");
    mux_agent.close().await;

    // 5b. Valid CA-signed OpenSSH user certificate (user=alice) connects & runs `run_exec` cleanly!
    let mux_cert = connect_with_agent_identity(
        &srv,
        &agent_client,
        find_ident("valid-cert-alice"),
        Some("alice"),
    )
    .await
    .expect("valid CA-signed cert (user=alice) login must succeed");
    let (code, stdout, _) = exec_capture(Arc::clone(&mux_cert), "printf 'CERT_ALICE_OK\\n'").await;
    assert_eq!(code, 0);
    assert_eq!(stdout, "CERT_ALICE_OK\n");
    mux_cert.close().await;

    // 5c. Decrypted passphrase-protected Ed25519 key also logs in live over PQ QUIC/H2.
    if let Some((enc_seed, enc_pub)) = encrypted_key_pair {
        let mux_enc = connect_with_ed25519_seed(&srv, &enc_seed, &enc_pub)
            .await
            .expect("decrypted passphrase key login must succeed");
        let (code, stdout, _) = exec_capture(Arc::clone(&mux_enc), "printf 'ENC_KEY_OK\\n'").await;
        assert_eq!(code, 0);
        assert_eq!(stdout, "ENC_KEY_OK\n");
        mux_enc.close().await;
    }

    // 6. Negative auth cases — ALL MUST BE REFUSED WITH 401!
    let assert_401 = |label: &str, res: Result<Arc<ClientSessionMux>, TransportError>| match res {
        Err(TransportError::CarrierAttachRejected { code: 401, message }) => {
            println!("[T12] Negative case '{label}' -> refused 401 ({message})");
        }
        Err(other) => panic!("expected 401 CarrierAttachRejected for '{label}', got: {other:?}"),
        Ok(_) => panic!("security violation: '{label}' was unexpectedly accepted!"),
    };

    assert_401(
        "direct-ca-private-key",
        connect_with_ed25519_seed(&srv, &ca_seed, &ca_pub).await,
    );
    assert_401(
        "expired-user-cert",
        connect_with_agent_identity(
            &srv,
            &agent_client,
            find_ident("expired-cert-alice"),
            Some("alice"),
        )
        .await,
    );
    assert_401(
        "wrong-principal-cert-user-bob",
        connect_with_agent_identity(
            &srv,
            &agent_client,
            find_ident("wrong-principal-mallory"),
            Some("bob"),
        )
        .await,
    );
    assert_401(
        "from-10.99.99.99",
        connect_with_ed25519_seed(&srv, &from_seed, &from_pub).await,
    );
    assert_401(
        "expiry-time-20200101",
        connect_with_ed25519_seed(&srv, &expired_key_seed, &expired_key_pub).await,
    );
    assert_401(
        "unknown-option-bogus-opt",
        connect_with_ed25519_seed(&srv, &bogus_opt_seed, &bogus_opt_pub).await,
    );

    // 7. `restrict` key connects, can run_exec, AND gets 403 on ChannelKind::Pty & ChannelKind::TcpForward!
    let mux_restrict = connect_with_ed25519_seed(&srv, &restrict_seed, &restrict_pub)
        .await
        .expect("restrict key login must succeed");
    let (code, stdout, _) =
        exec_capture(Arc::clone(&mux_restrict), "printf 'RESTRICT_EXEC_OK\\n'").await;
    assert_eq!(code, 0);
    assert_eq!(stdout, "RESTRICT_EXEC_OK\n");

    let (pty_ch, mut pty_rx) = mux_restrict
        .open_channel(ChannelKind::Pty, QosTier::Tier1InteractivePty, "24x80")
        .await
        .expect("send Pty ChannelOpen");
    let pty_frame = timeout(Duration::from_secs(3), pty_rx.recv())
        .await
        .expect("timeout waiting for 403 on Pty")
        .expect("pty_rx closed");
    assert!(
        matches!(&pty_frame, Frame::ErrorFrame { code: 403, .. }),
        "expected 403 ErrorFrame for restricted Pty, got: {pty_frame:?}"
    );
    mux_restrict.unregister_channel(pty_ch).await;

    let (fwd_ch, mut fwd_rx) = mux_restrict
        .open_channel(ChannelKind::TcpForward, QosTier::Tier3Forward, "127.0.0.1:9")
        .await
        .expect("send TcpForward ChannelOpen");
    let fwd_frame = timeout(Duration::from_secs(3), fwd_rx.recv())
        .await
        .expect("timeout waiting for 403 on TcpForward")
        .expect("fwd_rx closed");
    assert!(
        matches!(&fwd_frame, Frame::ErrorFrame { code: 403, .. }),
        "expected 403 ErrorFrame for restricted TcpForward, got: {fwd_frame:?}"
    );
    mux_restrict.unregister_channel(fwd_ch).await;
    mux_restrict.close().await;
    println!("[T12] `restrict` key: exec=OK, Pty=403, TcpForward=403 -> PASS!");

    // 8. `command="printf 'FORCED_CMD_ONLY\n'"` key overrides requested command completely!
    let mux_forced = connect_with_ed25519_seed(&srv, &forced_seed, &forced_pub)
        .await
        .expect("forced-command key login must succeed");
    let (code, stdout, _) =
        exec_capture(Arc::clone(&mux_forced), "echo SHOULD_NOT_RUN").await;
    assert_eq!(code, 0);
    assert_eq!(
        stdout, "FORCED_CMD_ONLY\n",
        "forced command must completely replace requested command"
    );
    assert!(!stdout.contains("SHOULD_NOT_RUN"));
    mux_forced.close().await;
    println!(
        "[T12] `command=\"...\"` forced command override: output={stdout:?} (requested cmd ignored) -> PASS!"
    );

    srv.shutdown();
    drop(agent);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 13 — Persistent PTY Detach, Background Job, Reattach & Kill
// ============================================================================

#[tokio::test]
async fn target_13_persistent_pty_detach_background_job_reattach_and_kill() {
    println!("\n=== TARGET 13: Persistent PTY Detach, Background Job, Reattach & Kill ===");
    let (srv, dir) = start_nshd_handle("t13").await;
    let cli_cfg = AgileConfig::new(
        srv.quic_addr,
        srv.h2_addr,
        "localhost",
        Some(srv.fingerprint.clone()),
    );

    // 1. Client 1 connects, opens named persistent PTY `"judge-dev"`, runs with tilde escapes.
    let mux1 = connect_agile(cli_cfg.clone()).await.expect("connect client 1");
    let persist_target = format_persist_pty_target(Some("judge-dev"), None);
    let (ch1, rx1) = mux1
        .open_channel(
            ChannelKind::Pty,
            QosTier::Tier1InteractivePty,
            persist_target,
        )
        .await
        .expect("open persistent PTY judge-dev");

    let (mut in1_w, in1_r) = tokio::io::duplex(4096);
    let (out1_w, mut out1_r) = tokio::io::duplex(32 * 1024);

    let mux1_pty = Arc::clone(&mux1);
    let pty1_task = tokio::spawn(async move {
        run_pty_io_with_options(
            mux1_pty,
            ch1,
            rx1,
            in1_r,
            out1_w,
            24,
            80,
            PtyRunOptions {
                watch_sigwinch: false,
                enable_tilde_escapes: true,
            },
        )
        .await
    });

    // Wait for shell readiness before launching background job.
    let mut out1_buf = Vec::new();
    in1_w
        .write_all(b"printf 'T13_%s_READY\\n' 'SHELL'\n")
        .await
        .expect("write readiness probe");
    in1_w.flush().await.expect("flush readiness probe");
    read_until_needle(&mut out1_r, &mut out1_buf, b"T13_SHELL_READY", Duration::from_secs(5))
        .await
        .expect("persistent PTY shell did not become ready");

    // Launch delayed background job (split literal so shell echo never contains the marker!)
    // then immediately detach with OpenSSH-style `\r~d`.
    in1_w
        .write_all(
            b"(sleep 0.25; printf 'PERSIST_BG_%s_99\\n' 'ALIVE') & printf 'BG_%s_OK\\n' 'LAUNCHED'\n",
        )
        .await
        .expect("launch background job");
    in1_w.flush().await.expect("flush background job");
    read_until_needle(&mut out1_r, &mut out1_buf, b"BG_LAUNCHED_OK", Duration::from_secs(5))
        .await
        .expect("background job launch ack");

    in1_w.write_all(b"\r~d").await.expect("send ~d detach escape");
    in1_w.flush().await.expect("flush ~d");

    let detach_rc = timeout(Duration::from_secs(5), pty1_task)
        .await
        .expect("Client 1 detach timed out")
        .expect("join pty1_task")
        .expect("pty1_task Ok");
    assert_eq!(detach_rc, 0, "Client 1 must detach cleanly with Ok(0)");
    mux1.unregister_channel(ch1).await;
    mux1.close().await;
    println!("[T13] Client 1 detached cleanly (rc=0) & closed transport while bg job runs");

    // 2. Wait 450 ms with ZERO clients connected so background job fires while detached!
    tokio::time::sleep(Duration::from_millis(450)).await;

    // 3. Brand-new Client 2 lists sessions & asserts `judge-dev` is persistent + detached.
    let mux2 = connect_agile(cli_cfg).await.expect("connect client 2");
    let backend2 = RemoteAgentBackend::new(Arc::clone(&mux2), "localhost");
    let sessions = backend2.list_sessions().await.expect("list_sessions");
    let judge_sess = sessions
        .iter()
        .find(|s| s.name.as_deref() == Some("judge-dev"))
        .unwrap_or_else(|| panic!("expected 'judge-dev' in list_sessions, got: {sessions:?}"));
    assert!(judge_sess.persistent, "judge-dev must have persistent == true");
    assert_eq!(
        judge_sess.state.as_deref(),
        Some("detached"),
        "judge-dev must be detached while 0 clients are connected"
    );
    println!(
        "[T13] Client 2 list_sessions: found 'judge-dev' (persistent={}, state={:?}, id={})",
        judge_sess.persistent, judge_sess.state, judge_sess.session_id
    );

    // 4. Client 2 reattaches, verifies replay delivers `PERSIST_BG_ALIVE_99`, sends live cmd, detaches.
    let attach_target = format_attach_pty_target(Some("judge-dev"));
    let (ch2, rx2) = mux2
        .open_channel(
            ChannelKind::Pty,
            QosTier::Tier1InteractivePty,
            attach_target,
        )
        .await
        .expect("reattach judge-dev");

    let (mut in2_w, in2_r) = tokio::io::duplex(4096);
    let (out2_w, mut out2_r) = tokio::io::duplex(64 * 1024);

    let mux2_pty = Arc::clone(&mux2);
    let pty2_task = tokio::spawn(async move {
        run_pty_io_with_options(
            mux2_pty,
            ch2,
            rx2,
            in2_r,
            out2_w,
            24,
            80,
            PtyRunOptions {
                watch_sigwinch: false,
                enable_tilde_escapes: true,
            },
        )
        .await
    });

    let mut out2_buf = Vec::new();
    read_until_needle(
        &mut out2_r,
        &mut out2_buf,
        b"PERSIST_BG_ALIVE_99",
        Duration::from_secs(5),
    )
    .await
    .expect("initial_replay must deliver background job output PERSIST_BG_ALIVE_99");
    println!(
        "[T13] Client 2 reattach replay delivered PERSIST_BG_ALIVE_99 ({} replay bytes)",
        out2_buf.len()
    );

    in2_w
        .write_all(b"printf 'REATTACH_%s_OK\\n' 'LIVE'\n")
        .await
        .expect("send live reattach command");
    in2_w.flush().await.expect("flush live command");
    read_until_needle(
        &mut out2_r,
        &mut out2_buf,
        b"REATTACH_LIVE_OK",
        Duration::from_secs(5),
    )
    .await
    .expect("live command after reattach must return REATTACH_LIVE_OK");

    in2_w.write_all(b"\r~d").await.expect("detach client 2");
    in2_w.flush().await.expect("flush client 2 detach");
    let detach2_rc = timeout(Duration::from_secs(5), pty2_task)
        .await
        .expect("Client 2 detach timed out")
        .expect("join pty2_task")
        .expect("pty2_task Ok");
    assert_eq!(detach2_rc, 0);
    mux2.unregister_channel(ch2).await;

    // 5. Kill session & verify it is gone from `list_sessions`.
    let killed = run_kill_session(Arc::clone(&mux2), "judge-dev")
        .await
        .expect("run_kill_session");
    assert!(killed, "run_kill_session('judge-dev') must return true");
    let after_kill = backend2.list_sessions().await.expect("list_sessions after kill");
    assert!(
        after_kill.iter().all(|s| s.name.as_deref() != Some("judge-dev")),
        "judge-dev must not remain after kill_session: {after_kill:?}"
    );
    println!("[T13] Reattach live exec + detach + run_kill_session('judge-dev')=true -> PASS!");

    mux2.close().await;
    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 14 — Recursive Dir Sync (Mini-Bundles, Incremental Skip & Delete)
// ============================================================================

#[tokio::test]
async fn target_14_recursive_dir_sync_mini_bundles_incremental_skip_and_delete() {
    println!(
        "\n=== TARGET 14: Recursive Dir Sync (Mini-Bundles, Incremental Skip & Delete) ==="
    );
    let (srv, dir) = start_nshd_handle("t14").await;
    let cli_cfg = AgileConfig::new(
        srv.quic_addr,
        srv.h2_addr,
        "localhost",
        Some(srv.fingerprint.clone()),
    );
    let mux = connect_agile(cli_cfg).await.expect("connect mux");

    let src_dir = dir.join("src");
    let remote_dir = dir.join("remote");
    let dl_dir = dir.join("download");
    std::fs::create_dir_all(&src_dir).expect("create src_dir");

    // 1. Populate rich source tree:
    //    - 120 tiny files across nested subdirectories (< 64 KiB -> Zstd mini-bundles)
    for i in 0..120u32 {
        let sub = src_dir.join(format!("pkg_{:02}/mod_{:02}", i / 20, (i / 5) % 4));
        std::fs::create_dir_all(&sub).expect("create nested dir");
        std::fs::write(
            sub.join(format!("file_{i:03}.txt")),
            format!("tiny file #{i:03} content payload for NSH Zstd mini-bundle verification\n"),
        )
        .expect("write tiny file");
    }

    //    - 2 large files (>= 256 KiB -> PQ-TCP / QUIC bulk engine)
    let mut large_rand = vec![0u8; 300 * 1024];
    fill_prng(&mut large_rand, 0x1414_2828_3C3C_5050);
    std::fs::write(src_dir.join("large_random.bin"), &large_rand).expect("write large_random.bin");

    let large_comp: Vec<u8> = b"NSH_REPEATABLE_COMPRESSIBLE_BLOCK_0123456789\n"
        .iter()
        .copied()
        .cycle()
        .take(280 * 1024)
        .collect();
    std::fs::write(src_dir.join("large_comp.log"), &large_comp).expect("write large_comp.log");

    //    - 1 executable script with 0o755 permissions
    let script_path = src_dir.join("bin/deploy.sh");
    std::fs::create_dir_all(script_path.parent().unwrap()).expect("create bin dir");
    std::fs::write(&script_path, "#!/bin/sh\necho deploy_ok\n").expect("write script");
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod 0755");

    //    - 1 relative symlink
    symlink("bin/deploy.sh", src_dir.join("current_deploy.sh")).expect("create relative symlink");

    //    - Excluded junk (`target/artifact.o`, `scratch.tmp`)
    std::fs::create_dir_all(src_dir.join("target")).expect("create target dir");
    std::fs::write(src_dir.join("target/artifact.o"), b"excluded object file").unwrap();
    std::fs::write(src_dir.join("scratch.tmp"), b"excluded temp file").unwrap();

    let opts = DirSyncOptions {
        preserve: true,
        delete: true,
        excludes: vec!["target".to_owned(), "*.tmp".to_owned()],
        ..Default::default()
    };

    // 2. First upload.
    let up1 = run_dir_copy(
        Arc::clone(&mux),
        &src_dir,
        remote_dir.to_str().unwrap(),
        true,
        &opts,
    )
    .await
    .expect("1st run_dir_copy upload");
    println!(
        "[T14] Upload #1: transferred={}, tiny_bundled={}, bundles={}, symlinks={}, total={} B, wire={} B, elapsed={} ms",
        up1.files_transferred,
        up1.tiny_bundled_files,
        up1.bundles_sent,
        up1.symlinks_created,
        up1.total_bytes,
        up1.wire_bytes,
        up1.elapsed_ms,
    );
    assert!(up1.tiny_bundled_files >= 120, "expected >=120 tiny_bundled_files, got {}", up1.tiny_bundled_files);
    assert!(up1.bundles_sent >= 1, "expected >=1 bundles_sent");
    assert!(up1.files_transferred >= 122, "expected >=122 files_transferred, got {}", up1.files_transferred);
    assert!(!remote_dir.join("target/artifact.o").exists(), "excluded target/artifact.o leaked");
    assert!(!remote_dir.join("scratch.tmp").exists(), "excluded scratch.tmp leaked");
    assert_eq!(
        std::fs::metadata(remote_dir.join("bin/deploy.sh"))
            .unwrap()
            .mode()
            & 0o777,
        0o755,
        "executable 0o755 permission not preserved remotely"
    );
    assert_eq!(
        std::fs::read_link(remote_dir.join("current_deploy.sh")).unwrap(),
        PathBuf::from("bin/deploy.sh"),
        "relative symlink target not preserved remotely"
    );
    let expected_snap = snapshot_tree(&src_dir, &["target"]);
    let remote_snap = snapshot_tree(&remote_dir, &[]);
    assert_eq!(remote_snap, expected_snap, "remote tree must be BLAKE3 + mode + symlink identical");

    // 3. Second identical upload -> 0-RTT unchanged skip!
    let up2 = run_dir_copy(
        Arc::clone(&mux),
        &src_dir,
        remote_dir.to_str().unwrap(),
        true,
        &opts,
    )
    .await
    .expect("2nd run_dir_copy upload");
    println!(
        "[T14] Upload #2 (incremental): transferred={}, skipped={}, bundles={}, elapsed={} ms",
        up2.files_transferred, up2.files_skipped, up2.bundles_sent, up2.elapsed_ms
    );
    assert_eq!(up2.files_transferred, 0, "2nd upload must transfer 0 files");
    assert!(up2.files_skipped >= 122, "2nd upload must skip >=122 files, got {}", up2.files_skipped);

    // 4. Delete 1 file locally + add 1 extraneous file remotely -> 3rd upload with delete=true.
    std::fs::remove_file(src_dir.join("pkg_00/mod_00/file_000.txt")).expect("remove local file");
    std::fs::write(remote_dir.join("extraneous_remote.txt"), b"should be deleted").unwrap();
    let up3 = run_dir_copy(
        Arc::clone(&mux),
        &src_dir,
        remote_dir.to_str().unwrap(),
        true,
        &opts,
    )
    .await
    .expect("3rd run_dir_copy upload");
    println!(
        "[T14] Upload #3 (--delete): transferred={}, skipped={}, deleted={}, elapsed={} ms",
        up3.files_transferred, up3.files_skipped, up3.files_deleted, up3.elapsed_ms
    );
    assert!(up3.files_deleted >= 2, "expected >=2 files_deleted, got {}", up3.files_deleted);
    let expected_after_del = snapshot_tree(&src_dir, &["target"]);
    let remote_after_del = snapshot_tree(&remote_dir, &[]);
    assert_eq!(
        remote_after_del, expected_after_del,
        "remote tree must mirror local exactly after --delete"
    );

    // 5. Download remote tree into fresh local dir and verify exact equivalence.
    let dl_stats = run_dir_copy(
        Arc::clone(&mux),
        &dl_dir,
        remote_dir.to_str().unwrap(),
        false,
        &opts,
    )
    .await
    .expect("run_dir_copy download");
    println!(
        "[T14] Download: transferred={}, tiny_bundled={}, bundles={}, symlinks={}, elapsed={} ms",
        dl_stats.files_transferred,
        dl_stats.tiny_bundled_files,
        dl_stats.bundles_sent,
        dl_stats.symlinks_created,
        dl_stats.elapsed_ms
    );
    let dl_snap = snapshot_tree(&dl_dir, &[]);
    assert_eq!(
        dl_snap, expected_after_del,
        "downloaded tree must match source byte-for-byte + symlink + mode"
    );
    assert_eq!(
        std::fs::metadata(dl_dir.join("bin/deploy.sh")).unwrap().mode() & 0o777,
        0o755
    );
    assert_eq!(
        std::fs::read_link(dl_dir.join("current_deploy.sh")).unwrap(),
        PathBuf::from("bin/deploy.sh")
    );

    mux.close().await;
    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TARGET 15 — Two-Hop End-to-End PQ ProxyJump & `-W` Stdio Forward
// ============================================================================

#[tokio::test]
async fn target_15_two_hop_end_to_end_pq_proxy_jump_and_stdio_forward() {
    println!("\n=== TARGET 15: Two-Hop End-to-End PQ ProxyJump & `-W` Stdio Forward ===");
    let (jump_srv, jump_dir) = start_nshd_handle("t15-jump").await;
    let (target_srv, target_dir) = start_nshd_handle("t15-target").await;
    assert_ne!(
        jump_srv.fingerprint, target_srv.fingerprint,
        "jump and target servers must have distinct host fingerprints"
    );

    let jump_spec = TargetSpec::parse(
        &format!(
            "127.0.0.1:{},{}",
            jump_srv.quic_addr.port(),
            jump_srv.h2_addr.port()
        ),
        &TargetOverrides {
            pinned_fp: Some(jump_srv.fingerprint.clone()),
            ..Default::default()
        },
    )
    .expect("parse jump_spec");

    let target_spec = TargetSpec::parse(
        &format!(
            "127.0.0.1:{},{}",
            target_srv.quic_addr.port(),
            target_srv.h2_addr.port()
        ),
        &TargetOverrides {
            pinned_fp: Some(target_srv.fingerprint.clone()),
            ..Default::default()
        },
    )
    .expect("parse target_spec");

    // 1. Connect client -> jump_srv -> target_srv with end-to-end PQ TLS & pinned target_srv FP.
    let t0 = Instant::now();
    let res = connect_via_jump_specs(std::slice::from_ref(&jump_spec), &target_spec)
        .await
        .expect("2-hop connect_via_jump_specs");
    let connect_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(res.hop_count, 1);
    assert_eq!(res.guard.hop_count(), 1);

    // 2. Verify via `run_doctor` that inner session reached `target_srv` with X25519MLKEM768.
    let doc = run_doctor(Arc::clone(&res.mux), "target-via-jump")
        .await
        .expect("run_doctor over 2-hop tunnel");
    assert_eq!(
        doc.server.fingerprint, target_srv.fingerprint,
        "inner session must terminate on target_srv, not jump_srv"
    );
    assert!(doc.pq_verified, "inner 2-hop session must verify PQ suite");
    assert!(
        doc.kx_group.contains("X25519MLKEM768") || doc.pq_suite_id == SUITE_DEFAULT_PQ,
        "expected mandatory X25519MLKEM768 on inner hop, got kx={} suite={}",
        doc.kx_group,
        doc.pq_suite_hex
    );
    println!(
        "[T15] 2-hop connect ({connect_ms:.1} ms): target_fp={} kx={} carrier={} -> VERIFIED!",
        doc.server.fingerprint, doc.kx_group, doc.carrier
    );

    // 3. Execute command over 2-hop tunnel.
    let (code, stdout, _) =
        exec_capture(Arc::clone(&res.mux), "printf 'TWO_HOP_PQ_OK\\n'").await;
    assert_eq!(code, 0);
    assert_eq!(stdout, "TWO_HOP_PQ_OK\n");

    // 4. Copy 256 KiB random file across 2-hop tunnel and verify exact BLAKE3 hash.
    let mut payload = vec![0u8; 256 * 1024];
    fill_prng(&mut payload, 0x1515_AAAA_BBBB_CCCC);
    let src_file = target_dir.join("two_hop_src.bin");
    let dst_file = target_dir.join("two_hop_dst.bin");
    std::fs::write(&src_file, &payload).expect("write 256 KiB source");
    let cp_stats = run_file_copy(
        Arc::clone(&res.mux),
        &src_file,
        &dst_file,
        true,
        ChunkProfile::DEFAULT,
    )
    .await
    .expect("run_file_copy over 2-hop tunnel");
    let dst_bytes = std::fs::read(&dst_file).expect("read copied file");
    assert_eq!(
        blake3::hash(&payload),
        blake3::hash(&dst_bytes),
        "2-hop file copy BLAKE3 mismatch"
    );
    println!(
        "[T15] 2-hop exec=OK + 256 KiB file copy ({} bytes, BLAKE3 verified) -> PASS!",
        cp_stats.total_bytes
    );

    // 5. MITM resistance: pinning `jump_srv.fingerprint` while targeting `target_srv` MUST FAIL!
    let mitm_spec = TargetSpec::parse(
        &format!(
            "127.0.0.1:{},{}",
            target_srv.quic_addr.port(),
            target_srv.h2_addr.port()
        ),
        &TargetOverrides {
            pinned_fp: Some(jump_srv.fingerprint.clone()),
            ..Default::default()
        },
    )
    .expect("parse mitm_spec");
    let mitm_err = match connect_via_jump_specs(std::slice::from_ref(&jump_spec), &mitm_spec).await {
        Ok(_) => panic!("MITM test failed: wrong pinned target fingerprint was accepted!"),
        Err(err) => err,
    };
    println!("[T15] MITM resistance (wrong target FP pinned): cleanly rejected ({mitm_err})");

    // 6. Exercise `run_stdio_forward` (`nsh -W`) through `jump_srv` to a live TCP echo listener!
    let echo_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TCP echo listener");
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = sock.shutdown().await;
        }
    });

    let jump_mux = connect_target(&jump_spec).await.expect("connect to jump_srv for -W");
    let (mut stdin_w, stdin_r) = tokio::io::duplex(4096);
    let (stdout_w, mut stdout_r) = tokio::io::duplex(4096);
    let echo_payload = b"NSH_STDIO_FORWARD_W_ECHO_PAYLOAD_12345\n";
    let fwd_mux = Arc::clone(&jump_mux);
    let target_hp = echo_addr.to_string();
    let fwd_task = tokio::spawn(async move {
        run_stdio_forward(fwd_mux, &target_hp, stdin_r, stdout_w).await
    });

    stdin_w.write_all(echo_payload).await.expect("write echo payload");
    stdin_w.shutdown().await.expect("shutdown stdin_w");
    drop(stdin_w);

    let mut echoed = Vec::new();
    timeout(Duration::from_secs(5), stdout_r.read_to_end(&mut echoed))
        .await
        .expect("timeout reading -W echo")
        .expect("read -W echo");
    timeout(Duration::from_secs(5), fwd_task)
        .await
        .expect("timeout joining run_stdio_forward")
        .expect("join run_stdio_forward")
        .expect("run_stdio_forward Ok");
    assert_eq!(echoed, echo_payload, "nsh -W stdio forward echo payload mismatch");
    let _ = timeout(Duration::from_secs(2), echo_task).await;
    println!(
        "[T15] `run_stdio_forward` (`nsh -W`) echoed {} exact bytes -> PASS!",
        echoed.len()
    );

    // 7. Clean shutdown of inner mux, jump mux, RAII JumpTunnelGuard, and both servers.
    res.mux.close().await;
    res.guard.shutdown().await;
    jump_mux.close().await;
    jump_srv.shutdown();
    target_srv.shutdown();
    let _ = std::fs::remove_dir_all(&jump_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

// ============================================================================
// TARGET 16 — StrictModes, Per-IP Rate Limiter & Shell Completions
// ============================================================================

#[tokio::test]
async fn target_16_strict_modes_rate_limiter_completions_and_packaging() {
    println!(
        "\n=== TARGET 16: StrictModes, Per-IP Rate Limiter & Shell Completions ==="
    );
    let dir = temp_dir("t16");

    // 1. StrictModes permission checks (`0o666` rejected, `0o600` accepted).
    let ssh_dir = dir.join("dot_ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create ssh_dir");
    std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 ssh_dir");

    let (valid_seed, valid_pub) = gen_ed25519_keypair();
    let (bad_seed, bad_pub) = gen_ed25519_keypair();
    let ak_path = ssh_dir.join("authorized_keys");
    std::fs::write(
        &ak_path,
        format!("{}\n", format_openssh_ed25519_pubkey(&valid_pub, "valid@judge")),
    )
    .expect("write authorized_keys");

    std::fs::set_permissions(&ak_path, std::fs::Permissions::from_mode(0o666))
        .expect("chmod 0666 authorized_keys");
    let strict_err = check_strict_modes(&ak_path)
        .expect_err("check_strict_modes MUST reject world-writable 0o666 authorized_keys");
    assert!(
        strict_err.to_string().contains("StrictModes"),
        "unexpected StrictModes error: {strict_err}"
    );

    std::fs::set_permissions(&ak_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 authorized_keys");
    check_strict_modes(&ak_path).expect("check_strict_modes MUST accept 0o600 authorized_keys");
    println!("[T16] StrictModes: 0o666 rejected ({strict_err}), 0o600 accepted -> PASS!");

    // 2. Live per-IP sliding-window rate limiter (`rate_limit_max_failures: Some(3)`).
    let srv_cfg = NshdConfig {
        quic_listen: localhost_ephemeral(),
        h2_listen: localhost_ephemeral(),
        identity_dir: dir.join("identity"),
        audit_log: Some(dir.join("audit.jsonl")),
        stdio_mode: false,
        session_ttl_secs: 600,
    };
    let srv = NshdHandle::start_with_auth(
        srv_cfg,
        NshdAuthOptions {
            authorized_keys: Some(ak_path),
            strict_modes: true,
            enforce_key_options: true,
            rate_limit_max_failures: Some(3),
            ..Default::default()
        },
    )
    .await
    .expect("start rate-limited nshd");

    for attempt in 1..=3 {
        match connect_with_ed25519_seed(&srv, &bad_seed, &bad_pub).await {
            Err(TransportError::CarrierAttachRejected { code: 401, message }) => {
                println!("[T16] Unauthorized attempt #{attempt}/3 -> 401 ({message})");
            }
            other => panic!(
                "expected 401 CarrierAttachRejected on unauthorized attempt #{attempt}, got: {}",
                other.err().map(|e| e.to_string()).unwrap_or_else(|| "Ok".into())
            ),
        }
    }

    // 4th attempt — EVEN WITH A VALID KEY from the same IP — MUST BE RATE-LIMITED (401)!
    match connect_with_ed25519_seed(&srv, &valid_seed, &valid_pub).await {
        Err(TransportError::CarrierAttachRejected { code: 401, message }) => {
            let lower = message.to_ascii_lowercase();
            assert!(
                lower.contains("rate limit") || lower.contains("too many"),
                "expected rate-limit error message on 4th attempt, got: '{message}'"
            );
            println!(
                "[T16] 4th attempt (valid key from locked-out IP) -> blocked 401 ({message}) -> PASS!"
            );
        }
        other => panic!(
            "expected 401 rate-limit rejection on 4th attempt, got: {}",
            other.err().map(|e| e.to_string()).unwrap_or_else(|| "Ok".into())
        ),
    }

    // 3. Shell completions for Bash, Zsh, and Fish cover all core v1.0.0 subcommands.
    let required_subcommands = ["attach", "kill-session", "completions", "cp", "mcp"];
    for shell in [ShellKind::Bash, ShellKind::Zsh, ShellKind::Fish] {
        let script = generate_completions(shell);
        assert!(
            !script.trim().is_empty(),
            "generated {shell:?} completion script must not be empty"
        );
        for sub in required_subcommands {
            assert!(
                script.contains(sub),
                "{shell:?} completion script missing core v1.0.0 subcommand '{sub}'"
            );
        }
        println!(
            "[T16] Completions ({shell:?}): {} bytes, contains all core subcommands {required_subcommands:?}",
            script.len()
        );
    }

    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
