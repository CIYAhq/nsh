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

use nsh_cli::client::{
    BulkTransportPreference, FileCopyOptions, FileCopyReport, connect_agile,
    run_file_copy_with_options,
};
use nsh_cli::rpc_wire::ClientSessionMux;
use nsh_cli::server::{NshdConfig, NshdHandle};
use nsh_transfer::delta::ChunkProfile;
use nsh_transport::{
    AgileConfig, AgileStats, CarrierKind, CarrierMetrics, ImpairmentConfig, ImpairmentStats,
    TcpImpairmentProxy, UdpImpairmentProxy,
};

const MIB: usize = 1024 * 1024;
const SIZE_64_MIB: usize = 64 * MIB;
const SIZE_128_MIB: usize = 128 * MIB;
const EDIT_64_KIB: usize = 64 * 1024;
const WAN_ONE_WAY_DELAY_MS: u64 = 40; // 40 ms each way = 80 ms RTT
const LINK_20_5_MBS_BPS: u64 = 164_000_000; // 164 Mbps = 20.5 MB/s
const LINK_20_5_MBS_CEILING: f64 = 20.5;
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(90);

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
    start_wan_proxies_with_bw(handle, one_way_delay_ms, None).await
}

async fn start_wan_proxies_with_bw(
    handle: &NshdHandle,
    one_way_delay_ms: u64,
    bandwidth_bps: Option<u64>,
) -> (UdpImpairmentProxy, TcpImpairmentProxy) {
    let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
        one_way_delay_ms,
        bandwidth_bps,
        ..Default::default()
    }));
    let tcp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
        one_way_delay_ms,
        bandwidth_bps,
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
    report: FileCopyReport,
    agile_before: AgileStats,
    agile_after: AgileStats,
    metrics: CarrierMetrics,
    udp_delta: Option<ProxyDelta>,
    tcp_delta: Option<ProxyDelta>,
}

impl TransferOutcome {
    fn total_wire_bytes(&self) -> u64 {
        if let (Some(u), Some(t)) = (&self.udp_delta, &self.tcp_delta) {
            u.bytes_forwarded.saturating_add(t.bytes_forwarded)
        } else {
            self.report.telemetry.wire_bytes
        }
    }

    fn wire_ratio(&self) -> f64 {
        if self.report.stats.total_bytes > 0 {
            self.total_wire_bytes() as f64 / self.report.stats.total_bytes as f64
        } else {
            0.0
        }
    }
}

fn print_transfer_report(label: &str, out: &TransferOutcome) {
    print_transfer_report_with_ceiling(label, out, None);
}

fn print_transfer_report_with_ceiling(
    label: &str,
    out: &TransferOutcome,
    ceiling_mb_s: Option<f64>,
) {
    let secs = out.elapsed.as_secs_f64();
    let total_mib = out.report.stats.total_bytes as f64 / (MIB as f64);
    let total_mb = out.report.stats.total_bytes as f64 / 1_000_000.0;
    let mib_s = if secs > 0.0 { total_mib / secs } else { 0.0 };
    let mb_s = if secs > 0.0 { total_mb / secs } else { 0.0 };
    let (rss_mib, hwm_mib) = read_rss_mib();
    let t = &out.report.telemetry;

    println!("[{label}] elapsed       = {secs:.3} s");
    if let Some(ceil) = ceiling_mb_s {
        let pct = (mb_s / ceil) * 100.0;
        println!(
            "[{label}] throughput    = {mb_s:.2} MB/s ({mib_s:.2} MiB/s, {pct:.1}% of {ceil:.1} MB/s ceiling) | total={} bytes ({total_mib:.2} MiB)",
            out.report.stats.total_bytes
        );
    } else {
        println!(
            "[{label}] throughput    = {mb_s:.2} MB/s ({mib_s:.2} MiB/s) | total={} bytes ({total_mib:.2} MiB)",
            out.report.stats.total_bytes
        );
    }
    println!(
        "[{label}] telemetry     = mode={} transport={} stripes={} phases(hs={:.1}ms data={:.1}ms sync={:.1}ms total={:.1}ms) speed(eff={:.2}MB/s data={:.2}MB/s)",
        t.sync_mode,
        t.bulk_transport,
        t.stripes,
        t.handshake_ms,
        t.data_ms,
        t.finalize_sync_ms,
        t.total_ms,
        t.effective_mb_s,
        t.data_mb_s,
    );
    if let Some(ref q) = t.quic {
        println!(
            "[{label}] quic_stats    = conns={} tx_ios={} tx_dgrams={}(batch={:.1}) rx_ios={} rx_dgrams={}(batch={:.1}) sent={} lost={}({:.2}%) cong={} cwnd={:.0}KiB rtt={:.1}ms(min={:.1}ms) mtu={}",
            q.quic_connections,
            q.udp_tx_ios,
            q.udp_tx_datagrams,
            q.avg_tx_batch,
            q.udp_rx_ios,
            q.udp_rx_datagrams,
            q.avg_rx_batch,
            q.sent_packets,
            q.lost_packets,
            q.loss_pct,
            q.congestion_events,
            q.cwnd_bytes as f64 / 1024.0,
            q.rtt_ms,
            q.min_rtt_ms,
            q.current_mtu,
        );
    }
    println!(
        "[{label}] filesync      = transferred={} bytes, chunks_sent={}, chunks_reused={}, savings={:.2}%",
        out.report.stats.bytes_transferred,
        out.report.stats.chunks_sent,
        out.report.stats.chunks_reused,
        out.report.stats.savings_pct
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

    if let (Some(u), Some(t_p)) = (&out.udp_delta, &out.tcp_delta) {
        let total_wire = u.bytes_forwarded + t_p.bytes_forwarded;
        let wire_ratio = out.wire_ratio();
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
            t_p.packets_forwarded,
            t_p.packets_dropped,
            t_p.packets_delayed,
            t_p.bytes_forwarded,
            t_p.bytes_forwarded as f64 / (MIB as f64),
            t_p.bytes_dropped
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
    run_timed_copy_with_opts(
        label,
        mux,
        src,
        dst,
        is_upload,
        FileCopyOptions::default(),
        udp_proxy,
        tcp_proxy,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_timed_copy_with_opts(
    label: &str,
    mux: Arc<ClientSessionMux>,
    src: &Path,
    dst: &Path,
    is_upload: bool,
    opts: FileCopyOptions,
    udp_proxy: Option<&UdpImpairmentProxy>,
    tcp_proxy: Option<&TcpImpairmentProxy>,
) -> TransferOutcome {
    let udp_before = udp_proxy.map(UdpImpairmentProxy::stats);
    let tcp_before = tcp_proxy.map(TcpImpairmentProxy::stats);
    let agile_before = mux.client().stats().await;

    let t0 = Instant::now();
    let res = tokio::time::timeout(
        TRANSFER_TIMEOUT,
        run_file_copy_with_options(Arc::clone(&mux), src, dst, is_upload, opts),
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
        Ok(Ok(report)) => TransferOutcome {
            elapsed,
            report,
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
        out.report.stats.savings_pct > 95.0,
        "expected >95% delta savings for 64 KiB edit in 64 MiB file, got {:.2}%",
        out.report.stats.savings_pct
    );

    print_transfer_report("B3-DELTA-64MiB-64KiB-80ms", &out);

    udp_proxy.shutdown();
    tcp_proxy.shutdown();
    handle.shutdown();
    drop(dir);
}

// ============================================================================
// BASELINE 4 — Loopback / Low-RTT 128 MiB Raw Speed Ceiling (QUIC vs PQ-TCP)
// ============================================================================

#[tokio::test]
#[ignore = "WAN throughput benchmark; run with `cargo test --release -p nsh-cli --test cp_throughput_bench -- --ignored --nocapture --test-threads=1`"]
async fn bench_04_128mib_loopback_raw_ceiling() {
    println!("\n======================================================================");
    println!("BENCH 4: Loopback / Low-RTT 128 MiB Raw Speed Ceiling (QUIC vs PQ-TCP)");
    println!("======================================================================");

    let (handle, dir) = start_nshd("b4").await;

    let local_src = dir.path().join("ceiling_128m.bin");
    let expected_hash = write_incompressible_file(&local_src, SIZE_128_MIB, 0x0123_4567_89AB_CDEF);

    for (tag, pref) in [
        ("QUIC", BulkTransportPreference::Quic),
        ("PQ-TCP", BulkTransportPreference::Tcp),
    ] {
        let remote_dst = dir.path().join(format!("remote_ceiling_128m_{tag}.bin"));
        let local_dl = dir.path().join(format!("downloaded_ceiling_128m_{tag}.bin"));
        let opts = FileCopyOptions {
            profile: ChunkProfile::DEFAULT,
            bulk_transport: pref,
            stripes: Some(2),
        };

        // ---- UPLOAD ----
        let cfg_up = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux_up = connect_agile(cfg_up)
            .await
            .expect("connect AgileSessionClient for 128 MiB loopback upload");

        let up_label = format!("B4-LOOPBACK-{tag}-UPLOAD-128MiB");
        let up_out = run_timed_copy_with_opts(
            &up_label,
            Arc::clone(&mux_up),
            &local_src,
            &remote_dst,
            true,
            opts,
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

        println!();
        print_transfer_report(&up_label, &up_out);

        // ---- DOWNLOAD ----
        let cfg_dl = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux_dl = connect_agile(cfg_dl)
            .await
            .expect("connect AgileSessionClient for 128 MiB loopback download");

        let dl_label = format!("B4-LOOPBACK-{tag}-DOWNLOAD-128MiB");
        let dl_out = run_timed_copy_with_opts(
            &dl_label,
            Arc::clone(&mux_dl),
            &remote_dst,
            &local_dl,
            false,
            opts,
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
        print_transfer_report(&dl_label, &dl_out);

        let _ = fs::remove_file(&remote_dst);
        let _ = fs::remove_file(&local_dl);
    }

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

// ============================================================================
// BASELINE 6 — Realistic 20.5 MB/s (164 Mbps) + 80 ms RTT A/B Shootout
// ============================================================================

struct ShootoutRow {
    case: String,
    direction: &'static str,
    transport: String,
    stripes: u16,
    elapsed_s: f64,
    mb_s: f64,
    pct_ceiling: f64,
    wire_ratio: f64,
    hs_ms: f64,
    data_ms: f64,
    sync_ms: f64,
    detail: String,
    hwm_mib: f64,
}

fn summarize_row(case: String, direction: &'static str, out: &TransferOutcome) -> ShootoutRow {
    let secs = out.elapsed.as_secs_f64().max(1e-6);
    let mb_s = (out.report.stats.total_bytes as f64 / 1_000_000.0) / secs;
    let pct_ceiling = (mb_s / LINK_20_5_MBS_CEILING) * 100.0;
    let t = &out.report.telemetry;
    let (_, hwm_mib) = read_rss_mib();
    let detail = if let Some(ref q) = t.quic {
        format!(
            "conns={} tx_io={} batch={:.1} lost={:.2}% cong={} cwnd={:.0}K rtt={:.0}ms",
            q.quic_connections,
            q.udp_tx_ios,
            q.avg_tx_batch,
            q.loss_pct,
            q.congestion_events,
            q.cwnd_bytes as f64 / 1024.0,
            q.rtt_ms,
        )
    } else {
        format!("mode={} savings={:.1}%", t.sync_mode, out.report.stats.savings_pct)
    };
    ShootoutRow {
        case,
        direction,
        transport: t.bulk_transport.clone(),
        stripes: t.stripes,
        elapsed_s: secs,
        mb_s,
        pct_ceiling,
        wire_ratio: out.wire_ratio(),
        hs_ms: t.handshake_ms,
        data_ms: t.data_ms,
        sync_ms: t.finalize_sync_ms,
        detail,
        hwm_mib,
    }
}

#[tokio::test]
#[ignore = "WAN throughput benchmark; run with `cargo test --release -p nsh-cli --test cp_throughput_bench -- --ignored --nocapture --test-threads=1`"]
async fn bench_06_20mbs_80ms_rtt_ab_shootout() {
    println!("\n======================================================================");
    println!("BENCH 6: 20.5 MB/s (164 Mbps) + 80 ms RTT Realistic WAN A/B Shootout");
    println!("======================================================================");

    let (handle, dir) = start_nshd("b6-shootout").await;
    let (udp_proxy, tcp_proxy) =
        start_wan_proxies_with_bw(&handle, WAN_ONE_WAY_DELAY_MS, Some(LINK_20_5_MBS_BPS)).await;

    let incomp_src = dir.path().join("shootout_incomp_64m.bin");
    let incomp_hash = write_incompressible_file(&incomp_src, SIZE_64_MIB, 0x9988_7766_5544_3322);

    let mut rows: Vec<ShootoutRow> = Vec::new();

    // Cases 1..=6: 64 MiB Incompressible Upload & Download across QUIC (1/2/4) & PQ-TCP (1/2/4).
    let matrix = [
        ("QUIC 1-stripe", BulkTransportPreference::Quic, 1u16),
        ("QUIC 2-stripe", BulkTransportPreference::Quic, 2u16),
        ("QUIC 4-stripe", BulkTransportPreference::Quic, 4u16),
        ("PQ-TCP 1-stripe", BulkTransportPreference::Tcp, 1u16),
        ("PQ-TCP 2-stripe", BulkTransportPreference::Tcp, 2u16),
        ("PQ-TCP 4-stripe", BulkTransportPreference::Tcp, 4u16),
    ];

    for (idx, (name, pref, stripes)) in matrix.into_iter().enumerate() {
        let remote_dst = dir.path().join(format!("shootout_remote_{idx}.bin"));
        let local_dl = dir.path().join(format!("shootout_dl_{idx}.bin"));
        let opts = FileCopyOptions {
            profile: ChunkProfile::DEFAULT,
            bulk_transport: pref,
            stripes: Some(stripes),
        };

        // Upload
        let cfg_up = AgileConfig::new(
            udp_proxy.local_addr(),
            tcp_proxy.local_addr(),
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux_up = connect_agile(cfg_up)
            .await
            .expect("connect for shootout upload");
        let up_label = format!("B6-{name}-UP");
        let up_out = run_timed_copy_with_opts(
            &up_label,
            Arc::clone(&mux_up),
            &incomp_src,
            &remote_dst,
            true,
            opts,
            Some(&udp_proxy),
            Some(&tcp_proxy),
        )
        .await;
        mux_up.close().await;

        assert_eq!(fs::metadata(&remote_dst).unwrap().len(), SIZE_64_MIB as u64);
        assert_eq!(hash_file_blake3(&remote_dst), incomp_hash);
        println!();
        print_transfer_report_with_ceiling(&up_label, &up_out, Some(LINK_20_5_MBS_CEILING));
        rows.push(summarize_row(name.to_owned(), "UP", &up_out));

        // Download
        let cfg_dl = AgileConfig::new(
            udp_proxy.local_addr(),
            tcp_proxy.local_addr(),
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux_dl = connect_agile(cfg_dl)
            .await
            .expect("connect for shootout download");
        let dl_label = format!("B6-{name}-DL");
        let dl_out = run_timed_copy_with_opts(
            &dl_label,
            Arc::clone(&mux_dl),
            &remote_dst,
            &local_dl,
            false,
            opts,
            Some(&udp_proxy),
            Some(&tcp_proxy),
        )
        .await;
        mux_dl.close().await;

        assert_eq!(fs::metadata(&local_dl).unwrap().len(), SIZE_64_MIB as u64);
        assert_eq!(hash_file_blake3(&local_dl), incomp_hash);
        println!();
        print_transfer_report_with_ceiling(&dl_label, &dl_out, Some(LINK_20_5_MBS_CEILING));
        rows.push(summarize_row(name.to_owned(), "DL", &dl_out));

        let _ = fs::remove_file(&remote_dst);
        let _ = fs::remove_file(&local_dl);
    }

    // Case 7: Auto (PQ-TCP) 64 MiB Compressible @ 20.5 MB/s, 80 ms RTT.
    {
        let comp_src = dir.path().join("shootout_comp_64m.jsonl");
        let comp_dst = dir.path().join("shootout_comp_remote_64m.jsonl");
        let comp_hash = write_compressible_file(&comp_src, SIZE_64_MIB);

        let cfg = AgileConfig::new(
            udp_proxy.local_addr(),
            tcp_proxy.local_addr(),
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux = connect_agile(cfg)
            .await
            .expect("connect for compressible shootout");
        let out = run_timed_copy_with_opts(
            "B6-Auto-Compressible-64MiB",
            Arc::clone(&mux),
            &comp_src,
            &comp_dst,
            true,
            FileCopyOptions::default(),
            Some(&udp_proxy),
            Some(&tcp_proxy),
        )
        .await;
        mux.close().await;

        assert_eq!(fs::metadata(&comp_dst).unwrap().len(), SIZE_64_MIB as u64);
        assert_eq!(hash_file_blake3(&comp_dst), comp_hash);
        assert_eq!(out.report.telemetry.bulk_transport, "pq-tcp");
        println!();
        print_transfer_report_with_ceiling(
            "B6-Auto-Compressible-64MiB",
            &out,
            Some(LINK_20_5_MBS_CEILING),
        );
        rows.push(summarize_row(
            "Auto 64MiB Compressible".into(),
            "UP",
            &out,
        ));
    }

    // Case 8: Auto (PQ-TCP) 64 MiB Delta (64 KiB edit) @ 20.5 MB/s, 80 ms RTT.
    {
        let delta_src = dir.path().join("shootout_delta_64m.bin");
        let delta_dst = dir.path().join("shootout_delta_remote_64m.bin");
        fs::copy(&incomp_src, &delta_dst).expect("seed remote baseline");
        fs::copy(&incomp_src, &delta_src).expect("seed local baseline");
        {
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&delta_src)
                .expect("open delta_src for 64 KiB middle edit");
            f.seek(SeekFrom::Start((SIZE_64_MIB / 2) as u64))
                .expect("seek middle");
            let mut patch = vec![0u8; EDIT_64_KIB];
            let mut state = 0x1122_3344_5566_7788u64;
            for chunk in patch.chunks_mut(8) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                chunk.copy_from_slice(&state.to_le_bytes());
            }
            f.write_all(&patch).expect("write middle patch");
            f.flush().expect("flush delta_src");
        }
        let delta_hash = hash_file_blake3(&delta_src);

        let cfg = AgileConfig::new(
            udp_proxy.local_addr(),
            tcp_proxy.local_addr(),
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux = connect_agile(cfg)
            .await
            .expect("connect for delta shootout");
        let out = run_timed_copy_with_opts(
            "B6-Auto-Delta-64KiB-Edit",
            Arc::clone(&mux),
            &delta_src,
            &delta_dst,
            true,
            FileCopyOptions::default(),
            Some(&udp_proxy),
            Some(&tcp_proxy),
        )
        .await;
        mux.close().await;

        assert_eq!(fs::metadata(&delta_dst).unwrap().len(), SIZE_64_MIB as u64);
        assert_eq!(hash_file_blake3(&delta_dst), delta_hash);
        assert!(out.report.stats.savings_pct > 95.0);
        println!();
        print_transfer_report_with_ceiling(
            "B6-Auto-Delta-64KiB-Edit",
            &out,
            Some(LINK_20_5_MBS_CEILING),
        );
        rows.push(summarize_row(
            "Auto 64MiB Delta (64KiB)".into(),
            "UP",
            &out,
        ));
    }

    println!("\n=========================================================================================================================================");
    println!("SUMMARY TABLE: 20.5 MB/s (164 Mbps) + 80 ms RTT A/B SHOOTOUT (64 MiB)");
    println!("=========================================================================================================================================");
    println!(
        "{:<26} {:<3} {:<13} {:>2} {:>7} {:>8} {:>7} {:>6} {:>23} {:>7}  Diagnostics",
        "Case",
        "Dir",
        "Transport",
        "St",
        "Time(s)",
        "MB/s",
        "%Ceil",
        "WireX",
        "Phases(hs/data/sync)ms",
        "HWM(M)",
    );
    println!("{}", "-".repeat(137));
    for r in &rows {
        let phases = format!("{:.0}/{:.0}/{:.0}", r.hs_ms, r.data_ms, r.sync_ms);
        println!(
            "{:<26} {:<3} {:<13} {:>2} {:>7.2} {:>8.2} {:>6.1}% {:>5.3}x {:>23} {:>7.1}  {}",
            r.case,
            r.direction,
            r.transport,
            r.stripes,
            r.elapsed_s,
            r.mb_s,
            r.pct_ceiling,
            r.wire_ratio,
            phases,
            r.hwm_mib,
            r.detail,
        );
    }
    println!("=========================================================================================================================================\n");

    udp_proxy.shutdown();
    tcp_proxy.shutdown();
    handle.shutdown();
    drop(dir);
}
