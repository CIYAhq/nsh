//! End-to-end integration tests wiring `nshd` <-> `nsh` over real post-quantum
//! QUIC (`X25519MLKEM768`) + HTTP/2 Extended CONNECT and framed `--stdio` carriers.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nsh_crypto::{SUITE_DEFAULT_PQ, verify_chain};
use nsh_proto::{ChannelKind, Frame, PROTOCOL_VERSION, QosTier};
use nsh_transfer::delta::ChunkProfile;
use nsh_transfer::forward::ForwardSpec;
use nsh_transport::{AgileConfig, StdioCarrier};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::agent::mcp::handle_jsonrpc_line_with_enforcer;
use crate::agent::ndjson::{StreamEvent, parse_ndjson_stream};
use crate::agent::policy::{AgentPolicy, MemoryAuditSink, PolicyEnforcer};
use crate::client::{
    TargetOverrides, TargetSpec, connect_agile, run_doctor, run_exec, run_file_copy, run_pq_rekey,
    run_pty_io, split_cp_endpoint, start_local_forwards,
};
use crate::rpc_wire::{ClientSessionMux, RemoteAgentBackend};
use crate::server::{NshdConfig, NshdHandle, serve_stdio_carrier};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nsh-cli-e2e-{tag}-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn localhost_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

async fn start_test_nshd(tag: &str) -> (NshdHandle, PathBuf) {
    let dir = temp_dir(tag);
    let cfg = NshdConfig {
        quic_listen: localhost_ephemeral(),
        h2_listen: localhost_ephemeral(),
        identity_dir: dir.join("identity"),
        audit_log: Some(dir.join("audit.jsonl")),
        stdio_mode: false,
        session_ttl_secs: 600,
    };
    let handle = NshdHandle::start(cfg).await.expect("start nshd");
    (handle, dir)
}

async fn connect_test_client(handle: &NshdHandle) -> Arc<ClientSessionMux> {
    let cfg = AgileConfig::new(
        handle.quic_addr,
        handle.h2_addr,
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    connect_agile(cfg).await.expect("connect test client")
}

#[test]
fn target_spec_and_cp_endpoint_parsing() {
    let s1 = TargetSpec::parse("127.0.0.1:4433,4434", &TargetOverrides::default()).unwrap();
    assert_eq!(s1.quic_host_port, "127.0.0.1:4433");
    assert_eq!(s1.h2_host_port, "127.0.0.1:4434");
    assert_eq!(s1.server_name, "localhost");

    let s2 = TargetSpec::parse("alice@[::1]:5000,5001", &TargetOverrides::default()).unwrap();
    assert_eq!(s2.user.as_deref(), Some("alice"));
    assert_eq!(s2.quic_host_port, "[::1]:5000");
    assert_eq!(s2.h2_host_port, "[::1]:5001");

    let s3 = TargetSpec::parse(
        "prod-box",
        &TargetOverrides {
            quic_addr: Some("127.0.0.1:9001".into()),
            h2_addr: Some("127.0.0.1:9002".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(s3.quic_host_port, "127.0.0.1:9001");
    assert_eq!(s3.h2_host_port, "127.0.0.1:9002");

    assert_eq!(split_cp_endpoint("/tmp/local.bin"), None);
    assert_eq!(split_cp_endpoint("./relative.txt"), None);
    assert_eq!(
        split_cp_endpoint("127.0.0.1:4433,4434:/tmp/remote.bin"),
        Some((
            "127.0.0.1:4433,4434".into(),
            PathBuf::from("/tmp/remote.bin")
        ))
    );
    assert_eq!(
        split_cp_endpoint("myhost:/var/log/app.log"),
        Some(("myhost".into(), PathBuf::from("/var/log/app.log")))
    );
    assert_eq!(
        split_cp_endpoint("[::1]:4433,4434:/tmp/v6.bin"),
        Some(("[::1]:4433,4434".into(), PathBuf::from("/tmp/v6.bin")))
    );
}

#[tokio::test]
async fn e2e_exec_binary_stdio_exit_codes_and_ndjson() {
    let (handle, dir) = start_test_nshd("exec").await;
    let mux = connect_test_client(&handle).await;

    // 1. Clean 8-bit binary stdin -> stdout roundtrip (every byte 0x00..=0xFF).
    let binary_payload: Vec<u8> = (0u8..=255u8).cycle().take(4096).collect();
    let (mut in_w, in_r) = tokio::io::duplex(8192);
    let payload_clone = binary_payload.clone();
    tokio::spawn(async move {
        in_w.write_all(&payload_clone).await.unwrap();
        in_w.shutdown().await.unwrap();
    });
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let code = run_exec(
        Arc::clone(&mux),
        "cat",
        false,
        in_r,
        &mut out_buf,
        &mut err_buf,
    )
    .await
    .expect("binary cat exec");
    assert_eq!(code, 0);
    assert_eq!(out_buf, binary_payload, "8-bit binary payload must be exact");
    assert!(err_buf.is_empty());

    // 2. Exact split stdout/stderr and non-zero exit code (42).
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let code2 = run_exec(
        Arc::clone(&mux),
        "printf 'OUT_OK'; printf 'ERR_OK' >&2; exit 42",
        false,
        tokio::io::empty(),
        &mut out2,
        &mut err2,
    )
    .await
    .expect("split stdout/stderr exec");
    assert_eq!(code2, 42);
    assert_eq!(out2, b"OUT_OK");
    assert_eq!(err2, b"ERR_OK");

    // 3. `--json` NDJSON streaming events.
    let mut ndjson_out = Vec::new();
    let mut ndjson_err = Vec::new();
    let code3 = run_exec(
        Arc::clone(&mux),
        "printf 'json-hello\\n'; printf 'json-warn\\n' >&2; exit 7",
        true,
        tokio::io::empty(),
        &mut ndjson_out,
        &mut ndjson_err,
    )
    .await
    .expect("ndjson exec");
    assert_eq!(code3, 7);
    let events = parse_ndjson_stream(&String::from_utf8(ndjson_out).unwrap()).unwrap();
    assert!(matches!(events.first(), Some(StreamEvent::Started { .. })));
    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::Stdout { chunk } if chunk.contains("json-hello"))));
    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::Stderr { chunk } if chunk.contains("json-warn"))));
    assert!(matches!(
        events.last(),
        Some(StreamEvent::Exit { code: 7, .. })
    ));

    mux.close().await;
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_pty_live_session_snapshot_list_sessions_and_signals() {
    let (handle, dir) = start_test_nshd("pty").await;
    let mux = connect_test_client(&handle).await;

    let (ch_id, rx) = mux
        .open_channel(ChannelKind::Pty, QosTier::Tier1InteractivePty, "24x80:/bin/sh")
        .await
        .expect("open PTY channel");

    let (mut client_in_w, client_in_r) = tokio::io::duplex(4096);
    let (client_out_w, mut client_out_r) = tokio::io::duplex(16384);

    let pty_mux = Arc::clone(&mux);
    let pty_task = tokio::spawn(async move {
        run_pty_io(pty_mux, ch_id, rx, client_in_r, client_out_w, 24, 80, false).await
    });

    // Send a marker command to the real remote PTY shell.
    client_in_w
        .write_all(b"printf 'PTY_LIVE_MARKER_99\\n'\n")
        .await
        .unwrap();

    // Read until marker appears on client stdout.
    let mut collected = Vec::new();
    let mut tmp = [0u8; 1024];
    timeout(Duration::from_secs(5), async {
        while !collected
            .windows(b"PTY_LIVE_MARKER_99".len())
            .any(|w| w == b"PTY_LIVE_MARKER_99")
        {
            let n = client_out_r.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            collected.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("PTY marker output timed out");

    // Inspect live PTY via RemoteAgentBackend (`nsh ls` + `nsh_session_snapshot`)!
    let backend = RemoteAgentBackend::new(Arc::clone(&mux), "localhost");
    let sessions = backend.list_sessions().await.expect("list_sessions");
    assert!(!sessions.is_empty(), "expected active PTY in ListSessions");
    assert_eq!(sessions[0].kind, "pty");
    assert_eq!(sessions[0].rows, 24);
    assert_eq!(sessions[0].cols, 80);

    let snap = crate::agent::exec_rpc::AgentBackend::session_snapshot(
        &backend,
        crate::agent::exec_rpc::SessionSnapshotReq::default(),
    )
    .await
    .expect("session_snapshot");
    assert!(
        snap.viewport.contains("PTY_LIVE_MARKER_99"),
        "expected plain-text viewport to contain marker, got: {:?}",
        snap.viewport
    );
    assert!(
        !snap.viewport.contains('\x1b'),
        "session snapshot must contain zero raw ANSI escapes"
    );

    // Send clean exit to close the shell.
    client_in_w.write_all(b"exit 0\n").await.unwrap();
    let pty_exit = timeout(Duration::from_secs(5), pty_task)
        .await
        .expect("PTY exit timeout")
        .unwrap()
        .unwrap();
    assert_eq!(pty_exit, 0);

    mux.close().await;
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_fastcdc_blake3_delta_upload_and_download() {
    let (handle, dir) = start_test_nshd("cp").await;
    let mux = connect_test_client(&handle).await;

    // Generate deterministic pseudo-random 256 KiB source file (non-trivial chunks).
    let src_file = dir.join("source.bin");
    let remote_file = dir.join("remote_dst.bin");
    let dl_file = dir.join("downloaded.bin");

    let mut data = vec![0u8; 256 * 1024];
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    for chunk in data.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let b = state.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    std::fs::write(&src_file, &data).unwrap();

    // 1. Initial upload.
    let st1 = run_file_copy(
        Arc::clone(&mux),
        &src_file,
        &remote_file,
        true,
        ChunkProfile::SMALL,
    )
    .await
    .expect("initial upload");
    assert_eq!(st1.total_bytes, data.len() as u64);
    assert_eq!(std::fs::read(&remote_file).unwrap(), data);

    // 2. Edit 1 KiB in the middle -> delta upload MUST reuse most chunks!
    let mut modified = data.clone();
    for b in &mut modified[128 * 1024..129 * 1024] {
        *b ^= 0xA5;
    }
    std::fs::write(&src_file, &modified).unwrap();

    let st2 = run_file_copy(
        Arc::clone(&mux),
        &src_file,
        &remote_file,
        true,
        ChunkProfile::SMALL,
    )
    .await
    .expect("delta upload");
    assert_eq!(st2.total_bytes, modified.len() as u64);
    assert!(
        st2.chunks_reused > 0,
        "expected FastCDC delta chunk reuse, got {st2:?}"
    );
    assert!(
        st2.savings_pct > 50.0,
        "expected >50% delta savings on 1 KiB edit of 256 KiB file, got {:.1}%",
        st2.savings_pct
    );
    assert_eq!(std::fs::read(&remote_file).unwrap(), modified);

    // 3. Download remote file back to local path.
    let st3 = run_file_copy(
        Arc::clone(&mux),
        &remote_file,
        &dl_file,
        false,
        ChunkProfile::SMALL,
    )
    .await
    .expect("download");
    assert_eq!(st3.total_bytes, modified.len() as u64);
    assert_eq!(std::fs::read(&dl_file).unwrap(), modified);

    mux.close().await;
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_mcp_over_live_pq_quic_session_with_policy_and_cas() {
    let (handle, dir) = start_test_nshd("mcp").await;
    let mux = connect_test_client(&handle).await;

    let work_dir = dir.join("workspace");
    std::fs::create_dir_all(&work_dir).unwrap();
    let target_file = work_dir.join("note.txt");

    let backend = RemoteAgentBackend::new(Arc::clone(&mux), "127.0.0.1");
    let policy = AgentPolicy {
        agent_id: "judge-agent".into(),
        expires_at_unix: u64::MAX,
        allow_exec_prefixes: vec!["/bin/echo".into()],
        deny_exec_patterns: vec!["*forbidden*".into()],
        allowed_paths: vec![work_dir.to_string_lossy().into_owned()],
        allow_writes: true,
        allow_port_forward: false,
        max_timeout_ms: 5_000,
    };
    let sink = Arc::new(MemoryAuditSink::new());
    let enforcer = PolicyEnforcer::with_sink(policy, sink.clone());

    // 1. MCP nsh_write_file (atomic create-if-absent)
    let w_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "nsh_write_file",
            "arguments": {
                "path": target_file.to_string_lossy(),
                "content": "hello-over-pq-quic\n",
                "expected_hash": ""
            }
        }
    });
    let w_resp: serde_json::Value = serde_json::from_str(
        &handle_jsonrpc_line_with_enforcer(&w_req.to_string(), &backend, &enforcer)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(w_resp["result"]["isError"], false);
    let b3_hash = w_resp["result"]["structuredContent"]["blake3_hash"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. MCP nsh_read_file
    let r_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "nsh_read_file",
            "arguments": { "path": target_file.to_string_lossy() }
        }
    });
    let r_resp: serde_json::Value = serde_json::from_str(
        &handle_jsonrpc_line_with_enforcer(&r_req.to_string(), &backend, &enforcer)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r_resp["result"]["isError"], false);
    assert_eq!(
        r_resp["result"]["structuredContent"]["content"],
        "hello-over-pq-quic\n"
    );
    assert_eq!(
        r_resp["result"]["structuredContent"]["blake3_hash"],
        b3_hash
    );

    // 3. MCP nsh_exec (allowed)
    let e_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "nsh_exec",
            "arguments": { "argv": ["/bin/echo", "pq-mcp-ok"] }
        }
    });
    let e_resp: serde_json::Value = serde_json::from_str(
        &handle_jsonrpc_line_with_enforcer(&e_req.to_string(), &backend, &enforcer)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(e_resp["result"]["isError"], false);
    assert_eq!(
        e_resp["result"]["structuredContent"]["stdout"],
        "pq-mcp-ok\n"
    );

    // 4. MCP nsh_exec (policy denied!)
    let deny_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "nsh_exec",
            "arguments": { "argv": ["/bin/echo", "forbidden-token"] }
        }
    });
    let deny_resp: serde_json::Value = serde_json::from_str(
        &handle_jsonrpc_line_with_enforcer(&deny_req.to_string(), &backend, &enforcer)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(deny_resp["result"]["isError"], true);
    assert_eq!(
        deny_resp["result"]["structuredContent"]["error"],
        "policy_denied"
    );

    // 5. MCP nsh_doctor
    let d_req = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "nsh_doctor",
            "arguments": { "probe_rtt": true }
        }
    });
    let d_resp: serde_json::Value = serde_json::from_str(
        &handle_jsonrpc_line_with_enforcer(&d_req.to_string(), &backend, &enforcer)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(d_resp["result"]["isError"], false);
    assert_eq!(d_resp["result"]["structuredContent"]["healthy"], true);
    assert_eq!(
        d_resp["result"]["structuredContent"]["pq_suite"],
        "X25519MLKEM768"
    );
    assert_eq!(sink.len(), 5);

    mux.close().await;
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_pq_rekey_doctor_and_signed_audit_chain() {
    let (handle, dir) = start_test_nshd("rekey-doctor").await;
    let mux = connect_test_client(&handle).await;

    // 1. Two sequential live ML-KEM-768 + X25519 PQ-PCS rekeys!
    let ep1 = run_pq_rekey(Arc::clone(&mux)).await.expect("rekey epoch 1");
    assert_eq!(ep1, 1);
    let ep2 = run_pq_rekey(Arc::clone(&mux)).await.expect("rekey epoch 2");
    assert_eq!(ep2, 2);

    // 2. Live `nsh doctor` report verifies PQ suite & server metadata.
    let report = run_doctor(Arc::clone(&mux), "127.0.0.1")
        .await
        .expect("run_doctor");
    assert!(report.healthy);
    assert!(report.pq_verified);
    assert_eq!(report.pq_suite_id, SUITE_DEFAULT_PQ);
    assert_eq!(report.kx_group, "X25519MLKEM768");
    assert_eq!(report.server.fingerprint, handle.fingerprint);
    assert!(report.server.audit_entries >= 1);
    let pretty = report.format_pretty();
    assert!(pretty.contains("X25519MLKEM768"));
    assert!(pretty.contains("VERIFIED (PQ)"));

    mux.close().await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Verify cryptographic integrity of the server's Ed25519-signed AuditChain!
    let entries = handle.audit_entries();
    assert!(!entries.is_empty());
    verify_chain(&entries, &handle.audit_pubkey)
        .expect("AuditChain hash links & Ed25519 signatures must verify");

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_tcp_socks5_and_udp_port_forwarding() {
    let (handle, dir) = start_test_nshd("forward").await;
    let mux = connect_test_client(&handle).await;

    // Start a real TCP echo server on localhost.
    let tcp_echo = TcpListener::bind(localhost_ephemeral()).await.unwrap();
    let tcp_echo_addr = tcp_echo.local_addr().unwrap();
    let tcp_echo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Start a real UDP echo server on localhost.
    let udp_echo = UdpSocket::bind(localhost_ephemeral()).await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    let udp_echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    let specs = vec![
        ForwardSpec::LocalTcp {
            bind_addr: "127.0.0.1".into(),
            bind_port: 0,
            remote_host: "127.0.0.1".into(),
            remote_port: tcp_echo_addr.port(),
        },
        ForwardSpec::DynamicSocks5 {
            bind_addr: "127.0.0.1".into(),
            bind_port: 0,
        },
        ForwardSpec::LocalUdp {
            bind_addr: "127.0.0.1".into(),
            bind_port: 0,
            remote_host: "127.0.0.1".into(),
            remote_port: udp_echo_addr.port(),
        },
    ];
    let forwards = start_local_forwards(Arc::clone(&mux), &specs)
        .await
        .expect("start_local_forwards");
    assert_eq!(forwards.len(), 3);

    // 1. Verify TCP -L forward.
    let tcp_fwd_addr = forwards[0].local_addr.unwrap();
    let mut tcp_client = TcpStream::connect(tcp_fwd_addr).await.unwrap();
    tcp_client.write_all(b"hello-tcp-forward").await.unwrap();
    let mut tcp_rx = vec![0u8; 17];
    timeout(Duration::from_secs(3), tcp_client.read_exact(&mut tcp_rx))
        .await
        .expect("tcp forward read timeout")
        .unwrap();
    assert_eq!(&tcp_rx, b"hello-tcp-forward");
    drop(tcp_client);

    // 2. Verify Dynamic SOCKS5 -D forward.
    let socks_addr = forwards[1].local_addr.unwrap();
    let mut socks = TcpStream::connect(socks_addr).await.unwrap();
    // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
    socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet_resp = [0u8; 2];
    socks.read_exact(&mut greet_resp).await.unwrap();
    assert_eq!(greet_resp, [0x05, 0x00]);
    // CONNECT to 127.0.0.1:tcp_echo_addr.port()
    let port_be = tcp_echo_addr.port().to_be_bytes();
    socks
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
        .await
        .unwrap();
    let mut conn_resp = [0u8; 10];
    socks.read_exact(&mut conn_resp).await.unwrap();
    assert_eq!(conn_resp[0], 0x05);
    assert_eq!(conn_resp[1], 0x00);
    socks.write_all(b"hello-socks5").await.unwrap();
    let mut socks_rx = vec![0u8; 12];
    timeout(Duration::from_secs(3), socks.read_exact(&mut socks_rx))
        .await
        .expect("socks5 read timeout")
        .unwrap();
    assert_eq!(&socks_rx, b"hello-socks5");
    drop(socks);

    // 3. Verify UDP -L udp:// forward.
    let udp_fwd_addr = forwards[2].local_addr.unwrap();
    let udp_client = UdpSocket::bind(localhost_ephemeral()).await.unwrap();
    udp_client
        .send_to(b"hello-udp-dgram", udp_fwd_addr)
        .await
        .unwrap();
    let mut udp_rx = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(3), udp_client.recv_from(&mut udp_rx))
        .await
        .expect("udp forward read timeout")
        .unwrap();
    assert_eq!(&udp_rx[..n], b"hello-udp-dgram");

    drop(forwards);
    tcp_echo_task.abort();
    udp_echo_task.abort();
    mux.close().await;
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_stdio_carrier_mode_doctor_ping_and_exec() {
    let dir = temp_dir("stdio");
    let (a, b) = tokio::io::duplex(64 * 1024);
    let client_carrier = StdioCarrier::from_stream(a);
    let server_carrier = StdioCarrier::from_stream(b);

    let cfg = NshdConfig {
        identity_dir: dir.join("identity"),
        stdio_mode: true,
        ..NshdConfig::default()
    };
    let srv_task = tokio::spawn(async move { serve_stdio_carrier(server_carrier, cfg).await });

    // SessionInit handshake over framed StdioCarrier.
    let sid = nsh_crypto::generate_session_id();
    client_carrier
        .send_frame(Frame::SessionInit {
            protocol_version: PROTOCOL_VERSION,
            session_id: sid,
            capabilities: 0,
            idle_ttl_sec: 300,
            term: "xterm-256color".into(),
        })
        .await
        .unwrap();
    assert!(matches!(
        client_carrier.recv_frame().await.unwrap(),
        Frame::CarrierAttachOk {
            carrier_epoch: 0,
            ..
        }
    ));

    // DoctorPing -> DoctorPong with rich server JSON!
    client_carrier
        .send_frame(Frame::DoctorPing {
            nonce: 12345,
            timestamp_us: 999,
        })
        .await
        .unwrap();
    match client_carrier.recv_frame().await.unwrap() {
        Frame::DoctorPong {
            nonce: 12345,
            server_info_json,
            ..
        } => {
            let v: serde_json::Value = serde_json::from_str(&server_info_json).unwrap();
            assert_eq!(v["carrier"], "stdio");
            assert!(v["fingerprint"].as_str().unwrap().starts_with("nsh-fp:"));
        }
        other => panic!("expected DoctorPong, got {other:?}"),
    }

    // ChannelKind::Exec over StdioCarrier.
    client_carrier
        .send_frame(Frame::ChannelOpen {
            channel_id: 1,
            kind: ChannelKind::Exec,
            qos_tier: QosTier::Tier2Rpc,
            target: "printf 'STDIO_OK'".into(),
            resume_offset: 0,
        })
        .await
        .unwrap();

    let mut out = Vec::new();
    let exit_code = loop {
        match client_carrier.recv_frame().await.unwrap() {
            Frame::ChannelData {
                channel_id: 1,
                data,
                ..
            } => out.extend_from_slice(&data),
            Frame::ChannelClose {
                channel_id: 1,
                exit_code,
                ..
            } => break exit_code,
            _ => {}
        }
    };
    assert_eq!(out, b"STDIO_OK");
    assert_eq!(exit_code, Some(0));

    client_carrier.close();
    let _ = timeout(Duration::from_secs(2), srv_task).await;
    let _ = std::fs::remove_dir_all(&dir);
}
