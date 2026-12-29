//! Real End-to-End `nsh cp` WAN Throughput & Profiling Benchmark Suite.
//!
//! Measures end-to-end FastCDC + BLAKE3 file transfer performance over real QUIC + H2/TCP
//! sockets through userspace `UdpImpairmentProxy` + `TcpImpairmentProxy` emulating an
//! **80 ms RTT** (40 ms each way) WAN path, plus a loopback raw ceiling test.
//!
//! All tests are marked `#[ignore]` so normal `cargo test` remains instant.
//!
//! Run with:
//!   cargo test --release -p nsh-cli --test cp_throughput_bench -- --ignored --nocapture --test-threads=1

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use nsh_cli::client::{connect_agile, run_file_copy};
use nsh_cli::rpc_wire::ClientSessionMux;
use nsh_cli::server::{NshdConfig, NshdHandle};
use nsh_transfer::delta::{ChunkProfile, TransferStats};
use nsh_transport::{
    AgileConfig, AgileStats, CarrierKind, CarrierMetrics, ImpairmentConfig, ImpairmentStats,
    TcpImpairmentProxy, UdpImpairmentProxy,
};

const MIB: usize = 1024 * 1024;
const SIZE_64_MIB: usize = 64 * MIB;
const SIZE_128_MIB: usize = 128 * MIB;
const EDIT_64_KIB: usize = 64 * 1024;
const WAN_ONE_WAY_DELAY_MS: u64 = 40; // 40 ms each way = 80 ms RTT
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);

static BENCH_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> TempDirGuard {
    let seq = BENCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nsh-cp-bench-{tag}-{}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create benchmark temp dir");
    TempDirGuard(dir)
}

fn localhost_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

async fn start_nshd(tag: &str) -> (NshdHandle, TempDirGuard) {
    let dir = temp_dir(tag);
    let cfg = NshdConfig {
        quic_listen: localhost_ephemeral(),
        h2_listen: localhost_ephemeral(),
        identity_dir: dir.path().join("identity"),
        audit_log: Some(dir.path().join("audit.jsonl")),
        stdio_mode: false,
        session_ttl_secs: 600,
    };
    let handle = NshdHandle::start(cfg).await.expect("start NshdHandle");
    (handle, dir)
}

async fn start_wan_proxies(
    handle: &NshdHandle,
    one_way_delay_ms: u64,
) -> (UdpImpairmentProxy, TcpImpairmentProxy) {
    let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
        one_way_delay_ms,
        ..Default::default()
    }));
    let tcp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
        one_way_delay_ms,
        ..Default::default()
    }));
    let udp_proxy = UdpImpairmentProxy::start(handle.quic_addr, udp_cfg)
        .await
        .expect("start UdpImpairmentProxy");
    let tcp_proxy = TcpImpairmentProxy::start(handle.h2_addr, tcp_cfg)
        .await
        .expect("start TcpImpairmentProxy");
    (udp_proxy, tcp_proxy)
}

/// Stream-generates an incompressible deterministic PRNG file of exact `total_bytes`
/// using a 1 MiB scratch buffer (avoiding inflated harness RSS) and returns its BLAKE3 hash.
fn write_incompressible_file(path: &Path, total_bytes: usize, seed: u64) -> [u8; 32] {
    let file = File::create(path).expect("create incompressible file");
    let mut writer = BufWriter::with_capacity(MIB, file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; MIB];
    let mut state = seed;
    let mut remaining = total_bytes;

    while remaining > 0 {
        let n = remaining.min(buf.len());
        for chunk in buf[..n].chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = state.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        writer.write_all(&buf[..n]).expect("write PRNG chunk");
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    writer.flush().expect("flush incompressible file");
    *hasher.finalize().as_bytes()
}

/// Stream-generates a realistic compressible file (structured JSON telemetry/HTTP logs +
/// Rust-like source snippets) of exact `total_bytes` and returns its BLAKE3 hash.
fn write_compressible_file(path: &Path, total_bytes: usize) -> [u8; 32] {
    let file = File::create(path).expect("create compressible file");
    let mut writer = BufWriter::with_capacity(MIB, file);
    let mut hasher = blake3::Hasher::new();

    let endpoints = [
        "/api/v2/sessions/attach",
        "/api/v2/filesync/manifest",
        "/api/v2/filesync/chunks",
        "/api/v2/agent/exec-rpc",
        "/api/v2/telemetry/health",
    ];
    let methods = ["GET", "POST", "PUT", "PATCH"];
    let statuses = [200u16, 200, 200, 201, 204, 304, 429, 502];
    let regions = ["us-west-2", "us-east-1", "eu-central-1", "ap-northeast-1"];
    let levels = ["INFO", "INFO", "INFO", "DEBUG", "WARN"];

    let mut written = 0usize;
    let mut seq = 0u64;
    let mut line_buf = String::with_capacity(512);

    while written < total_bytes {
        line_buf.clear();
        let idx = seq as usize;
        if seq.is_multiple_of(8) {
            // Interleave realistic Rust source/config lines alongside structured JSON logs.
            use std::fmt::Write as _;
            let _ = writeln!(
                line_buf,
                "// module=nsh_transfer::delta seq={seq:08} region={} carrier=quic\n\
                 pub fn verify_chunk_window_{}(offset: u64, len: usize) -> bool {{ offset % 4096 == 0 && len <= 1_048_576 }}",
                regions[idx % regions.len()],
                seq % 64,
            );
        } else {
            use std::fmt::Write as _;
            let ts_sec = 1_767_000_000u64 + (seq / 25);
            let ts_ms = (seq * 37) % 1000;
            let latency_ms = 12 + ((seq.wrapping_mul(2654435761)) % 140);
            let req_bytes = 256 + ((seq * 131) % 16384);
            let resp_bytes = 512 + ((seq * 997) % 65536);
            let _ = writeln!(
                line_buf,
                "{{\"ts\":\"2026-12-29T15:{:02}:{:02}.{:03}Z\",\"level\":\"{}\",\"service\":\"nshd-edge\",\"region\":\"{}\",\"trace_id\":\"tr-{:016x}\",\"method\":\"{}\",\"path\":\"{}\",\"status\":{},\"latency_ms\":{},\"rx_bytes\":{},\"tx_bytes\":{},\"cipher\":\"X25519MLKEM768\",\"msg\":\"handled multiplexed channel frame cleanly\"}}",
                (ts_sec / 60) % 60,
                ts_sec % 60,
                ts_ms,
                levels[idx % levels.len()],
                regions[idx % regions.len()],
                seq.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                methods[idx % methods.len()],
                endpoints[idx % endpoints.len()],
                statuses[idx % statuses.len()],
                latency_ms,
                req_bytes,
                resp_bytes,
            );
        }

        let bytes = line_buf.as_bytes();
        let take = bytes.len().min(total_bytes - written);
        writer.write_all(&bytes[..take]).expect("write log line");
        hasher.update(&bytes[..take]);
        written += take;
        seq += 1;
    }

    writer.flush().expect("flush compressible file");
    *hasher.finalize().as_bytes()
}

/// Computes the BLAKE3 hash of a file by streaming in 1 MiB blocks (low RSS overhead).
fn hash_file_blake3(path: &Path) -> [u8; 32] {
    let file = File::open(path).expect("open file for BLAKE3 verification");
    let mut reader = BufReader::with_capacity(MIB, file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; MIB];
    loop {
        let n = reader.read(&mut buf).expect("read file for BLAKE3");
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    *hasher.finalize().as_bytes()
}

/// Reads current RSS and Peak RSS (VmRSS / VmHWM) in MiB from `/proc/self/status` on Linux.
fn read_rss_mib() -> (f64, f64) {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return (0.0, 0.0);
    };
    let mut rss_kib = 0.0f64;
    let mut hwm_kib = 0.0f64;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(val) = rest.split_whitespace().next() {
                rss_kib = val.parse::<f64>().unwrap_or(0.0);
            }
        } else if let Some(rest) = line.strip_prefix("VmHWM:")
            && let Some(val) = rest.split_whitespace().next()
        {
            hwm_kib = val.parse::<f64>().unwrap_or(0.0);
        }
    }
    (rss_kib / 1024.0, hwm_kib / 1024.0)
}

#[derive(Debug, Clone, Default)]
struct ProxyDelta {
    packets_forwarded: u64,
    packets_dropped: u64,
    packets_delayed: u64,
    bytes_forwarded: u64,
    bytes_dropped: u64,
}

impl ProxyDelta {
    fn diff(before: &ImpairmentStats, after: &ImpairmentStats) -> Self {
        Self {
            packets_forwarded: after
                .packets_forwarded
                .saturating_sub(before.packets_forwarded),
            packets_dropped: after.packets_dropped.saturating_sub(before.packets_dropped),
            packets_delayed: after.packets_delayed.saturating_sub(before.packets_delayed),
            bytes_forwarded: after.bytes_forwarded.saturating_sub(before.bytes_forwarded),
            bytes_dropped: after.bytes_dropped.saturating_sub(before.bytes_dropped),
        }
    }
}

fn format_carrier_verdict(stats: &AgileStats) -> String {
    if stats.active_carrier != CarrierKind::Quic || stats.migrations_to_h2 > 0 {
        format!(
            "carrier={} epoch={} migrations(to_h2={}, to_quic={}) [WARNING: GRAYHOLE FALSE-TRIGGER DETECTED!]",
            stats.active_carrier, stats.carrier_epoch, stats.migrations_to_h2, stats.migrations_to_quic
        )
    } else {
        format!(
            "carrier={} epoch={} migrations(to_h2={}, to_quic={}) [OK: stayed on QUIC]",
            stats.active_carrier, stats.carrier_epoch, stats.migrations_to_h2, stats.migrations_to_quic
        )
    }
}

struct TransferOutcome {
    elapsed: Duration,
    stats: TransferStats,
    agile_before: AgileStats,
    agile_after: AgileStats,
    metrics: CarrierMetrics,
    udp_delta: Option<ProxyDelta>,
    tcp_delta: Option<ProxyDelta>,
}

fn print_transfer_report(label: &str, out: &TransferOutcome) {
    let secs = out.elapsed.as_secs_f64();
    let total_mib = out.stats.total_bytes as f64 / (MIB as f64);
    let total_mb = out.stats.total_bytes as f64 / 1_000_000.0;
    let mib_s = if secs > 0.0 { total_mib / secs } else { 0.0 };
    let mb_s = if secs > 0.0 { total_mb / secs } else { 0.0 };
    let (rss_mib, hwm_mib) = read_rss_mib();

    println!("[{label}] elapsed       = {secs:.3} s");
    println!(
        "[{label}] throughput    = {mb_s:.2} MB/s ({mib_s:.2} MiB/s) | total={} bytes ({total_mib:.2} MiB)",
        out.stats.total_bytes
    );
    println!(
        "[{label}] filesync      = transferred={} bytes, chunks_sent={}, chunks_reused={}, savings={:.2}%",
        out.stats.bytes_transferred,
        out.stats.chunks_sent,
        out.stats.chunks_reused,
        out.stats.savings_pct
    );
    println!(
        "[{label}] carrier_start = {} (epoch={})",
        out.agile_before.active_carrier, out.agile_before.carrier_epoch
    );
    println!(
        "[{label}] carrier_end   = {}",
        format_carrier_verdict(&out.agile_after)
    );
    println!(
        "[{label}] metrics       = kx={} rtt_ms={:.2} loss_rate={:.4} bytes_sent={} bytes_recv={}",
        out.metrics.kx_group,
        out.metrics.rtt_ms,
        out.metrics.loss_rate,
        out.metrics.bytes_sent,
        out.metrics.bytes_recv
    );

    if let (Some(u), Some(t)) = (&out.udp_delta, &out.tcp_delta) {
        let total_wire = u.bytes_forwarded + t.bytes_forwarded;
        let wire_ratio = if out.stats.total_bytes > 0 {
            total_wire as f64 / out.stats.total_bytes as f64
        } else {
            0.0
        };
        println!(
            "[{label}] proxy_udp     = fwd_pkts={}, drop_pkts={}, delayed_pkts={}, fwd_bytes={} ({:.2} MiB), drop_bytes={}",
            u.packets_forwarded,
            u.packets_dropped,
            u.packets_delayed,
            u.bytes_forwarded,
            u.bytes_forwarded as f64 / (MIB as f64),
            u.bytes_dropped
        );
        println!(
            "[{label}] proxy_tcp     = fwd_pkts={}, drop_pkts={}, delayed_pkts={}, fwd_bytes={} ({:.2} MiB), drop_bytes={}",
            t.packets_forwarded,
            t.packets_dropped,
            t.packets_delayed,
            t.bytes_forwarded,
            t.bytes_forwarded as f64 / (MIB as f64),
            t.bytes_dropped
        );
        println!(
            "[{label}] wire_total    = {total_wire} bytes ({:.2} MiB, {:.3}x of file size)",
            total_wire as f64 / (MIB as f64),
            wire_ratio
        );
    }

    println!("[{label}] memory        = VmRSS={rss_mib:.1} MiB, Peak VmHWM={hwm_mib:.1} MiB");
}

async fn run_timed_copy(
    label: &str,
    mux: Arc<ClientSessionMux>,
    src: &Path,
    dst: &Path,
    is_upload: bool,
    udp_proxy: Option<&UdpImpairmentProxy>,
    tcp_proxy: Option<&TcpImpairmentProxy>,
) -> TransferOutcome {
    let udp_before = udp_proxy.map(UdpImpairmentProxy::stats);
    let tcp_before = tcp_proxy.map(TcpImpairmentProxy::stats);
    let agile_before = mux.client().stats().await;

    let t0 = Instant::now();
    let res = tokio::time::timeout(
        TRANSFER_TIMEOUT,
        run_file_copy(Arc::clone(&mux), src, dst, is_upload, ChunkProfile::DEFAULT),
    )
    .await;
    let elapsed = t0.elapsed();

    let agile_after = mux.client().stats().await;
    let metrics = mux.client().metrics().await;
    let udp_delta = udp_before
        .as_ref()
        .zip(udp_proxy)
        .map(|(b, p)| ProxyDelta::diff(b, &p.stats()));
    let tcp_delta = tcp_before
        .as_ref()
        .zip(tcp_proxy)
        .map(|(b, p)| ProxyDelta::diff(b, &p.stats()));

    match res {
        Ok(Ok(stats)) => TransferOutcome {
            elapsed,
            stats,
            agile_before,
            agile_after,
            metrics,
            udp_delta,
            tcp_delta,
        },
        Ok(Err(err)) => {
            println!("[{label}] ERROR after {:.3} s: {err:#}", elapsed.as_secs_f64());
            println!("[{label}] carrier_end   = {}", format_carrier_verdict(&agile_after));
            panic!("{label} failed: {err:#}");
        }
        Err(_) => {
            let (rss_mib, hwm_mib) = read_rss_mib();
            println!(
                "[{label}] TIMEOUT / STALL after {:.3} s (limit={:?})!",
                elapsed.as_secs_f64(),
                TRANSFER_TIMEOUT
            );
            println!(
                "[{label}] carrier_start = {} (epoch={})",
                agile_before.active_carrier, agile_before.carrier_epoch
            );
            println!("[{label}] carrier_end   = {}", format_carrier_verdict(&agile_after));
            println!(
                "[{label}] metrics       = kx={} rtt_ms={:.2} loss_rate={:.4} bytes_sent={} bytes_recv={}",
                metrics.kx_group, metrics.rtt_ms, metrics.loss_rate, metrics.bytes_sent, metrics.bytes_recv
            );
            if let (Some(u), Some(t)) = (&udp_delta, &tcp_delta) {
                println!(
                    "[{label}] proxy_udp     = fwd_pkts={}, drop_pkts={}, fwd_bytes={} ({:.2} MiB)",
                    u.packets_forwarded,
                    u.packets_dropped,
                    u.bytes_forwarded,
                    u.bytes_forwarded as f64 / (MIB as f64)
                );
                println!(
                    "[{label}] proxy_tcp     = fwd_pkts={}, drop_pkts={}, fwd_bytes={} ({:.2} MiB)",
                    t.packets_forwarded,
                    t.packets_dropped,
                    t.bytes_forwarded,
                    t.bytes_forwarded as f64 / (MIB as f64)
                );
            }
            println!("[{label}] memory        = VmRSS={rss_mib:.1} MiB, Peak VmHWM={hwm_mib:.1} MiB");
            panic!(
                "{label} timed out after {:?} (carrier={}, epoch={}, migrations_to_h2={})",
                TRANSFER_TIMEOUT,
                agile_after.active_carrier,
                agile_after.carrier_epoch,
                agile_after.migrations_to_h2
            );
        }
    }
}

// ============================================================================
// BASELINE 1 — 64 MiB Incompressible Random File @ 80 ms RTT (Upload & Download)
// ============================================================================

#[tokio::test]
#[ignore = "WAN throughput benchmark; run with `cargo test --release -p nsh-cli --test cp_throughput_bench -- --ignored --nocapture --test-threads=1`"]
async fn bench_01_64mib_incompressible_80ms_rtt() {
    println!("\n======================================================================");
    println!("BENCH 1: New 64 MiB Incompressible Random File @ 80 ms RTT (Upload & Download)");
    println!("======================================================================");

    let (handle, dir) = start_nshd("b1").await;
    let (udp_proxy, tcp_proxy) = start_wan_proxies(&handle, WAN_ONE_WAY_DELAY_MS).await;

    let local_src = dir.path().join("incompressible_64m.bin");
    let remote_dst = dir.path().join("remote_incompressible_64m.bin");
    let local_dl = dir.path().join("downloaded_incompressible_64m.bin");

    let expected_hash = write_incompressible_file(&local_src, SIZE_64_MIB, 0xCAFE_BABE_1234_5678);

    // ---- 1A. UPLOAD ----
    let cfg_up = AgileConfig::new(
        udp_proxy.local_addr(),
        tcp_proxy.local_addr(),
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    let mux_up = connect_agile(cfg_up)
        .await
        .expect("connect AgileSessionClient for 64 MiB upload @ 80ms RTT");

    let up_out = run_timed_copy(
        "B1-UPLOAD-64MiB-80ms",
        Arc::clone(&mux_up),
        &local_src,
        &remote_dst,
        true,
        Some(&udp_proxy),
        Some(&tcp_proxy),
    )
    .await;
    mux_up.close().await;

    assert_eq!(
        fs::metadata(&remote_dst).expect("remote_dst metadata").len(),
        SIZE_64_MIB as u64,
        "uploaded file size mismatch"
    );
    assert_eq!(
        hash_file_blake3(&remote_dst),
        expected_hash,
        "uploaded file BLAKE3 mismatch"
    );

    print_transfer_report("B1-UPLOAD-64MiB-80ms", &up_out);

    // ---- 1B. DOWNLOAD ----
    let cfg_dl = AgileConfig::new(
        udp_proxy.local_addr(),
        tcp_proxy.local_addr(),
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    let mux_dl = connect_agile(cfg_dl)
        .await
        .expect("connect AgileSessionClient for 64 MiB download @ 80ms RTT");

    let dl_out = run_timed_copy(
        "B1-DOWNLOAD-64MiB-80ms",
        Arc::clone(&mux_dl),
        &remote_dst,
        &local_dl,
        false,
        Some(&udp_proxy),
        Some(&tcp_proxy),
    )
    .await;
    mux_dl.close().await;

    assert_eq!(
        fs::metadata(&local_dl).expect("local_dl metadata").len(),
        SIZE_64_MIB as u64,
        "downloaded file size mismatch"
    );
    assert_eq!(
        hash_file_blake3(&local_dl),
        expected_hash,
        "downloaded file BLAKE3 mismatch"
    );

    println!();
    print_transfer_report("B1-DOWNLOAD-64MiB-80ms", &dl_out);

    udp_proxy.shutdown();
    tcp_proxy.shutdown();
    handle.shutdown();
    drop(dir);
}

// ============================================================================
// BASELINE 2 — 64 MiB Compressible Log/JSON/Source File @ 80 ms RTT
// ============================================================================

#[tokio::test]
#[ignore = "WAN throughput benchmark; run with `cargo test --release -p nsh-cli --test cp_throughput_bench -- --ignored --nocapture --test-threads=1`"]
async fn bench_02_64mib_compressible_80ms_rtt() {
    println!("\n======================================================================");
    println!("BENCH 2: New 64 MiB Compressible Log/JSON/Source File @ 80 ms RTT");
    println!("======================================================================");

    let (handle, dir) = start_nshd("b2").await;
    let (udp_proxy, tcp_proxy) = start_wan_proxies(&handle, WAN_ONE_WAY_DELAY_MS).await;

    let local_src = dir.path().join("compressible_logs_64m.jsonl");
    let remote_dst = dir.path().join("remote_compressible_logs_64m.jsonl");

    let expected_hash = write_compressible_file(&local_src, SIZE_64_MIB);

    let cfg = AgileConfig::new(
        udp_proxy.local_addr(),
        tcp_proxy.local_addr(),
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    let mux = connect_agile(cfg)
        .await
        .expect("connect AgileSessionClient for 64 MiB compressible upload @ 80ms RTT");

    let out = run_timed_copy(
        "B2-COMPRESSIBLE-64MiB-80ms",
        Arc::clone(&mux),
        &local_src,
        &remote_dst,
        true,
        Some(&udp_proxy),
        Some(&tcp_proxy),
    )
    .await;
    mux.close().await;

    assert_eq!(
        fs::metadata(&remote_dst).expect("remote_dst metadata").len(),
        SIZE_64_MIB as u64,
        "compressible uploaded file size mismatch"
    );
    assert_eq!(
        hash_file_blake3(&remote_dst),
        expected_hash,
        "compressible uploaded file BLAKE3 mismatch"
    );

    print_transfer_report("B2-COMPRESSIBLE-64MiB-80ms", &out);

    udp_proxy.shutdown();
    tcp_proxy.shutdown();
    handle.shutdown();
    drop(dir);
}

// ============================================================================
// BASELINE 3 — Delta Update: 64 MiB File with 64 KiB Edit in Middle @ 80 ms RTT
// ============================================================================

#[tokio::test]
#[ignore = "WAN throughput benchmark; run with `cargo test --release -p nsh-cli --test cp_throughput_bench -- --ignored --nocapture --test-threads=1`"]
async fn bench_03_64mib_delta_64kib_edit_80ms_rtt() {
    println!("\n======================================================================");
    println!("BENCH 3: Delta Update — 64 MiB File with 64 KiB Middle Edit @ 80 ms RTT");
    println!("======================================================================");

    let (handle, dir) = start_nshd("b3").await;
    let (udp_proxy, tcp_proxy) = start_wan_proxies(&handle, WAN_ONE_WAY_DELAY_MS).await;

    let local_src = dir.path().join("delta_64m.bin");
    let remote_dst = dir.path().join("remote_delta_64m.bin");

    // Seed identical 64 MiB baseline on both local and remote paths.
    let _orig_hash = write_incompressible_file(&remote_dst, SIZE_64_MIB, 0xDEAD_BEEF_9988_7766);
    fs::copy(&remote_dst, &local_src).expect("copy baseline to local_src");

    // Overwrite 64 KiB right in the middle of local_src.
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&local_src)
            .expect("open local_src for 64 KiB middle edit");
        let mid_offset = (SIZE_64_MIB / 2) as u64;
        f.seek(SeekFrom::Start(mid_offset)).expect("seek middle");
        let mut patch = vec![0u8; EDIT_64_KIB];
        let mut state = 0x55AA_33CC_1122_3344u64;
        for chunk in patch.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        f.write_all(&patch).expect("write 64 KiB middle patch");
        f.flush().expect("flush local_src");
    }
    let expected_hash = hash_file_blake3(&local_src);

    let cfg = AgileConfig::new(
        udp_proxy.local_addr(),
        tcp_proxy.local_addr(),
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    let mux = connect_agile(cfg)
        .await
        .expect("connect AgileSessionClient for 64 MiB delta @ 80ms RTT");

    let out = run_timed_copy(
        "B3-DELTA-64MiB-64KiB-80ms",
        Arc::clone(&mux),
        &local_src,
        &remote_dst,
        true,
        Some(&udp_proxy),
        Some(&tcp_proxy),
    )
    .await;
    mux.close().await;

    assert_eq!(
        fs::metadata(&remote_dst).expect("remote_dst metadata").len(),
        SIZE_64_MIB as u64,
        "delta updated file size mismatch"
    );
    assert_eq!(
        hash_file_blake3(&remote_dst),
        expected_hash,
        "delta updated file BLAKE3 mismatch"
    );
    assert!(
        out.stats.savings_pct > 95.0,
        "expected >95% delta savings for 64 KiB edit in 64 MiB file, got {:.2}%",
        out.stats.savings_pct
    );

    print_transfer_report("B3-DELTA-64MiB-64KiB-80ms", &out);

    udp_proxy.shutdown();
    tcp_proxy.shutdown();
    handle.shutdown();
    drop(dir);
}

// ============================================================================
// BASELINE 4 — Loopback / Low-RTT 128 MiB Raw Speed Ceiling
// ============================================================================

#[tokio::test]
#[ignore = "WAN throughput benchmark; run with `cargo test --release -p nsh-cli --test cp_throughput_bench -- --ignored --nocapture --test-threads=1`"]
async fn bench_04_128mib_loopback_raw_ceiling() {
    println!("\n======================================================================");
    println!("BENCH 4: Loopback / Low-RTT 128 MiB Raw Speed Ceiling (Upload & Download)");
    println!("======================================================================");

    let (handle, dir) = start_nshd("b4").await;

    let local_src = dir.path().join("ceiling_128m.bin");
    let remote_dst = dir.path().join("remote_ceiling_128m.bin");
    let local_dl = dir.path().join("downloaded_ceiling_128m.bin");

    let expected_hash = write_incompressible_file(&local_src, SIZE_128_MIB, 0x0123_4567_89AB_CDEF);

    // ---- 4A. UPLOAD ----
    let cfg_up = AgileConfig::new(
        handle.quic_addr,
        handle.h2_addr,
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    let mux_up = connect_agile(cfg_up)
        .await
        .expect("connect AgileSessionClient for 128 MiB loopback upload");

    let up_out = run_timed_copy(
        "B4-LOOPBACK-UPLOAD-128MiB",
        Arc::clone(&mux_up),
        &local_src,
        &remote_dst,
        true,
        None,
        None,
    )
    .await;
    mux_up.close().await;

    assert_eq!(
        fs::metadata(&remote_dst).expect("remote_dst metadata").len(),
        SIZE_128_MIB as u64,
        "128 MiB uploaded file size mismatch"
    );
    assert_eq!(
        hash_file_blake3(&remote_dst),
        expected_hash,
        "128 MiB uploaded file BLAKE3 mismatch"
    );

    print_transfer_report("B4-LOOPBACK-UPLOAD-128MiB", &up_out);

    // ---- 4B. DOWNLOAD ----
    let cfg_dl = AgileConfig::new(
        handle.quic_addr,
        handle.h2_addr,
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    let mux_dl = connect_agile(cfg_dl)
        .await
        .expect("connect AgileSessionClient for 128 MiB loopback download");

    let dl_out = run_timed_copy(
        "B4-LOOPBACK-DOWNLOAD-128MiB",
        Arc::clone(&mux_dl),
        &remote_dst,
        &local_dl,
        false,
        None,
        None,
    )
    .await;
    mux_dl.close().await;

    assert_eq!(
        fs::metadata(&local_dl).expect("local_dl metadata").len(),
        SIZE_128_MIB as u64,
        "128 MiB downloaded file size mismatch"
    );
    assert_eq!(
        hash_file_blake3(&local_dl),
        expected_hash,
        "128 MiB downloaded file BLAKE3 mismatch"
    );

    println!();
    print_transfer_report("B4-LOOPBACK-DOWNLOAD-128MiB", &dl_out);

    handle.shutdown();
    drop(dir);
}

// ============================================================================
// BASELINE 5 — 256 MiB Incompressible Random Upload @ 80 ms RTT (Sustained WAN)
// ============================================================================

#[tokio::test]
#[ignore = "WAN throughput benchmark; run with `cargo test --release -p nsh-cli --test cp_throughput_bench -- --ignored --nocapture --test-threads=1`"]
async fn bench_05_256mib_incompressible_80ms_rtt() {
    println!("\n======================================================================");
    println!("BENCH 5: New 256 MiB Incompressible Random File @ 80 ms RTT (Sustained Upload)");
    println!("======================================================================");

    let (handle, dir) = start_nshd("b5").await;
    let (udp_proxy, tcp_proxy) = start_wan_proxies(&handle, WAN_ONE_WAY_DELAY_MS).await;

    let size_256_mib = 256 * MIB;
    let local_src = dir.path().join("incompressible_256m.bin");
    let remote_dst = dir.path().join("remote_incompressible_256m.bin");

    let expected_hash = write_incompressible_file(&local_src, size_256_mib, 0xFACE_FEED_2560_0001);

    let cfg_up = AgileConfig::new(
        udp_proxy.local_addr(),
        tcp_proxy.local_addr(),
        "localhost",
        Some(handle.fingerprint.clone()),
    );
    let mux_up = connect_agile(cfg_up)
        .await
        .expect("connect AgileSessionClient for 256 MiB upload @ 80ms RTT");

    let up_out = run_timed_copy(
        "B5-UPLOAD-256MiB-80ms",
        Arc::clone(&mux_up),
        &local_src,
        &remote_dst,
        true,
        Some(&udp_proxy),
        Some(&tcp_proxy),
    )
    .await;
    mux_up.close().await;

    assert_eq!(
        fs::metadata(&remote_dst).expect("remote_dst metadata").len(),
        size_256_mib as u64,
        "256 MiB uploaded file size mismatch"
    );
    assert_eq!(
        hash_file_blake3(&remote_dst),
        expected_hash,
        "256 MiB uploaded file BLAKE3 mismatch"
    );

    print_transfer_report("B5-UPLOAD-256MiB-80ms", &up_out);

    udp_proxy.shutdown();
    tcp_proxy.shutdown();
    handle.shutdown();
    drop(dir);
}
