//! Real userspace hostile network impairment proxies for UDP and TCP.
//!
//! Supports live mid-session mutation of latency, jitter, packet loss, 100% blackhole,
//! bandwidth policing (e.g., 10 kbps UDP grayhole), and NAT/CGNAT client port rebinding.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::error::Result;
use crate::quic::bind_tuned_udp_socket;

/// Mutable live network impairment parameters shared via `Arc<std::sync::RwLock<ImpairmentConfig>>`.
#[derive(Debug, Clone)]
pub struct ImpairmentConfig {
    /// Fixed one-way propagation delay added in each direction (ms).
    pub one_way_delay_ms: u64,
    /// Uniform symmetric jitter applied around `one_way_delay_ms` (±ms).
    pub jitter_ms: u64,
    /// Independent packet drop probability in `[0.0, 1.0]`.
    pub loss_rate: f64,
    /// When `true`, drops 100% of packets in both directions (UDP/TCP blackhole).
    pub blackhole: bool,
    /// Optional bandwidth policer in bits per second (e.g. `Some(10_000)` = 10 kbps grayhole).
    pub bandwidth_bps: Option<u64>,
    /// When flipped to `true`, rebinds the proxy's upstream UDP socket to a fresh ephemeral port
    /// to simulate NAT/CGNAT port rebinding.
    pub rebind_client_port: bool,
}

impl Default for ImpairmentConfig {
    fn default() -> Self {
        Self {
            one_way_delay_ms: 0,
            jitter_ms: 0,
            loss_rate: 0.0,
            blackhole: false,
            bandwidth_bps: None,
            rebind_client_port: false,
        }
    }
}

/// Live traffic and impairment telemetry counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImpairmentStats {
    pub packets_forwarded: u64,
    pub packets_dropped: u64,
    pub packets_delayed: u64,
    pub bytes_forwarded: u64,
    pub bytes_dropped: u64,
    pub port_rebinds: u64,
}

#[derive(Default)]
struct AtomicStats {
    packets_forwarded: AtomicU64,
    packets_dropped: AtomicU64,
    packets_delayed: AtomicU64,
    bytes_forwarded: AtomicU64,
    bytes_dropped: AtomicU64,
    port_rebinds: AtomicU64,
}

impl AtomicStats {
    fn snapshot(&self) -> ImpairmentStats {
        ImpairmentStats {
            packets_forwarded: self.packets_forwarded.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
            packets_delayed: self.packets_delayed.load(Ordering::Relaxed),
            bytes_forwarded: self.bytes_forwarded.load(Ordering::Relaxed),
            bytes_dropped: self.bytes_dropped.load(Ordering::Relaxed),
            port_rebinds: self.port_rebinds.load(Ordering::Relaxed),
        }
    }
}

struct BandwidthPolicer {
    tokens_bytes: f64,
    last_refill: Instant,
    last_bps: Option<u64>,
}

impl BandwidthPolicer {
    fn new() -> Self {
        Self {
            tokens_bytes: 0.0,
            last_refill: Instant::now(),
            last_bps: None,
        }
    }

    /// Evaluates a packet of `pkt_bytes` under `bandwidth_bps`.
    ///
    /// Returns:
    /// - `None` if the packet should be tail-dropped by the policer.
    /// - `Some(delay)` for additional serialization/queuing delay to apply before forwarding.
    fn admit(&mut self, pkt_bytes: usize, bandwidth_bps: Option<u64>) -> Option<Duration> {
        let Some(bps) = bandwidth_bps else {
            self.last_bps = None;
            return Some(Duration::ZERO);
        };
        if bps == 0 {
            return None;
        }

        let now = Instant::now();
        let rate_bytes_per_sec = (bps as f64) / 8.0;
        let high_speed = bps > 1_000_000;
        let (burst_cap, max_queue_ms) = if high_speed {
            // Realistic high-speed Wi-Fi / ISP router FIFO queue (e.g., 160 Mbps = 20 MB/s):
            // 10 ms token burst clamped to [32 KiB, 512 KiB], 120 ms tail-drop queue depth.
            ((rate_bytes_per_sec * 0.01).clamp(32_768.0, 512_000.0), 120.0)
        } else {
            // Preserve exact low-bandwidth grayhole policer behavior (e.g., 10 kbps grayhole).
            ((rate_bytes_per_sec * 0.25).clamp(256.0, 4096.0), 600.0)
        };

        if self.last_bps != Some(bps) {
            self.last_bps = Some(bps);
            self.tokens_bytes = if high_speed {
                burst_cap
            } else {
                burst_cap.min(256.0)
            };
            self.last_refill = now;
        } else {
            let elapsed = now.duration_since(self.last_refill).as_secs_f64();
            self.tokens_bytes = (self.tokens_bytes + elapsed * rate_bytes_per_sec).min(burst_cap);
            self.last_refill = now;
        }

        let cost = pkt_bytes as f64;
        if self.tokens_bytes >= cost {
            self.tokens_bytes -= cost;
            Some(Duration::ZERO)
        } else {
            let deficit = cost - self.tokens_bytes;
            let wait_ms = (deficit / rate_bytes_per_sec) * 1000.0;
            if wait_ms <= max_queue_ms {
                self.tokens_bytes -= cost;
                if high_speed {
                    Some(Duration::from_micros((wait_ms * 1000.0).ceil() as u64))
                } else {
                    Some(Duration::from_millis(wait_ms.ceil() as u64))
                }
            } else {
                None
            }
        }
    }
}

fn sample_delay_ms(one_way_delay_ms: u64, jitter_ms: u64) -> u64 {
    if jitter_ms == 0 {
        return one_way_delay_ms;
    }
    let mut rng = rand::rng();
    let j = jitter_ms.min(i64::MAX as u64) as i64;
    let delta: i64 = rng.random_range(-j..=j);
    let base = one_way_delay_ms.min(i64::MAX as u64) as i64;
    base.saturating_add(delta).max(0) as u64
}

fn should_drop_random(loss_rate: f64) -> bool {
    if loss_rate <= 0.0 {
        return false;
    }
    if loss_rate >= 1.0 {
        return true;
    }
    rand::rng().random::<f64>() < loss_rate
}

fn loopback_for(upstream: SocketAddr) -> SocketAddr {
    match upstream.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    }
}

#[inline]
fn enqueue_delayed<T>(queue: &mut VecDeque<(Instant, Bytes, T)>, due: Instant, pkt: Bytes, target: T) {
    if queue.back().is_none_or(|(last_due, _, _)| due >= *last_due) {
        queue.push_back((due, pkt, target));
    } else {
        let pos = queue.partition_point(|(d, _, _)| *d <= due);
        queue.insert(pos, (due, pkt, target));
    }
}

struct ClientUdpSession {
    upstream_sock: Arc<UdpSocket>,
    c2s_tx: tokio::sync::mpsc::UnboundedSender<(Instant, Bytes)>,
    c2s_abort: tokio::task::AbortHandle,
    reader_abort: tokio::task::AbortHandle,
    rebind_latched: bool,
}

/// Real userspace UDP impairment proxy forwarding between local clients and `upstream_addr`.
pub struct UdpImpairmentProxy {
    local_addr: SocketAddr,
    config: Arc<StdRwLock<ImpairmentConfig>>,
    stats: Arc<AtomicStats>,
    shutdown: Arc<AtomicBool>,
    main_abort: tokio::task::AbortHandle,
}

impl UdpImpairmentProxy {
    /// Starts a live UDP impairment proxy forwarding to `upstream_addr`.
    pub async fn start(
        upstream_addr: SocketAddr,
        config: Arc<StdRwLock<ImpairmentConfig>>,
    ) -> Result<Self> {
        let frontend_std = bind_tuned_udp_socket(loopback_for(upstream_addr), false)?;
        let frontend = Arc::new(UdpSocket::from_std(frontend_std)?);
        let local_addr = frontend.local_addr()?;
        let stats = Arc::new(AtomicStats::default());
        let shutdown = Arc::new(AtomicBool::new(false));

        let s2c_policer = Arc::new(StdMutex::new(BandwidthPolicer::new()));

        let task_frontend = Arc::clone(&frontend);
        let task_cfg = Arc::clone(&config);
        let task_stats = Arc::clone(&stats);
        let task_shutdown = Arc::clone(&shutdown);

        let handle = tokio::spawn(async move {
            let mut sessions: HashMap<SocketAddr, ClientUdpSession> = HashMap::new();
            let mut c2s_policer = BandwidthPolicer::new();
            let mut rx_buf = BytesMut::with_capacity(2 * 1024 * 1024);
            let mut drained: Vec<(Bytes, SocketAddr)> = Vec::with_capacity(512);

            while !task_shutdown.load(Ordering::Relaxed) {
                if rx_buf.capacity() - rx_buf.len() < 65_536 {
                    rx_buf = BytesMut::with_capacity(2 * 1024 * 1024);
                }

                // Dedicated non-blocking frontend reader: first drains all immediately-ready
                // datagrams out of the kernel UDP socket into `drained` before taking any lock
                // or doing per-packet HashMap/channel work, preventing 208 KiB SO_RCVBUF drops
                // when multiple parallel QUIC connections burst simultaneously.
                drained.clear();
                match task_frontend.recv_buf_from(&mut rx_buf).await {
                    Ok((n, client_addr)) => {
                        drained.push((rx_buf.split_to(n).freeze(), client_addr));
                    }
                    Err(_) => break,
                }
                while drained.len() < 512 {
                    if rx_buf.capacity() - rx_buf.len() < 65_536 {
                        rx_buf = BytesMut::with_capacity(2 * 1024 * 1024);
                    }
                    match task_frontend.try_recv_buf_from(&mut rx_buf) {
                        Ok((n, addr)) => drained.push((rx_buf.split_to(n).freeze(), addr)),
                        Err(_) => break,
                    }
                }

                let cfg = task_cfg.read().expect("impairment config poisoned").clone();
                let batch_now = Instant::now();

                for (pkt, client_addr) in drained.drain(..) {
                    let n = pkt.len();

                    if cfg.blackhole || should_drop_random(cfg.loss_rate) {
                        task_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        task_stats
                            .bytes_dropped
                            .fetch_add(n as u64, Ordering::Relaxed);
                    } else if let Some(bw_delay) = c2s_policer.admit(n, cfg.bandwidth_bps) {
                        // Look up or create per-client upstream socket (supporting NAT port rebinding).
                        let needs_rebind = sessions
                            .get(&client_addr)
                            .is_some_and(|s| cfg.rebind_client_port && !s.rebind_latched);

                        if needs_rebind {
                            if let Some(old) = sessions.remove(&client_addr) {
                                old.c2s_abort.abort();
                                old.reader_abort.abort();
                            }
                            task_stats.port_rebinds.fetch_add(1, Ordering::Relaxed);
                        } else if !cfg.rebind_client_port
                            && let Some(s) = sessions.get_mut(&client_addr)
                        {
                            s.rebind_latched = false;
                        }

                        if let std::collections::hash_map::Entry::Vacant(entry) =
                            sessions.entry(client_addr)
                        {
                            let created = bind_tuned_udp_socket(loopback_for(upstream_addr), false)
                                .and_then(UdpSocket::from_std);
                            if let Ok(sock) = created
                                && sock.connect(upstream_addr).await.is_ok()
                            {
                                let sock = Arc::new(sock);
                                let (c2s_tx, c2s_rx) =
                                    tokio::sync::mpsc::unbounded_channel::<(Instant, Bytes)>();
                                let c2s_abort = spawn_udp_c2s_flusher(
                                    Arc::clone(&sock),
                                    c2s_rx,
                                    Arc::clone(&task_cfg),
                                    Arc::clone(&task_stats),
                                    Arc::clone(&task_shutdown),
                                );
                                let reader_abort = spawn_udp_upstream_reader(
                                    Arc::clone(&sock),
                                    Arc::clone(&task_frontend),
                                    client_addr,
                                    Arc::clone(&task_cfg),
                                    Arc::clone(&task_stats),
                                    Arc::clone(&s2c_policer),
                                    Arc::clone(&task_shutdown),
                                );
                                entry.insert(ClientUdpSession {
                                    upstream_sock: sock,
                                    c2s_tx,
                                    c2s_abort,
                                    reader_abort,
                                    rebind_latched: cfg.rebind_client_port,
                                });
                            }
                        }

                        if let Some(sess) = sessions.get(&client_addr) {
                            let total_delay =
                                Duration::from_millis(sample_delay_ms(cfg.one_way_delay_ms, cfg.jitter_ms))
                                    .saturating_add(bw_delay);

                            if !total_delay.is_zero() {
                                task_stats.packets_delayed.fetch_add(1, Ordering::Relaxed);
                                let due = batch_now + total_delay;
                                let _ = sess.c2s_tx.send((due, pkt));
                            } else {
                                let sent = match sess.upstream_sock.try_send(&pkt) {
                                    Ok(_) => true,
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                        sess.upstream_sock.send(&pkt).await.is_ok()
                                    }
                                    Err(_) => false,
                                };
                                if sent {
                                    task_stats.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                                    task_stats
                                        .bytes_forwarded
                                        .fetch_add(n as u64, Ordering::Relaxed);
                                }
                            }
                        }
                    } else {
                        task_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        task_stats
                            .bytes_dropped
                            .fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }

            for sess in sessions.values() {
                sess.c2s_abort.abort();
                sess.reader_abort.abort();
            }
        });

        Ok(Self {
            local_addr,
            config,
            stats,
            shutdown,
            main_abort: handle.abort_handle(),
        })
    }

    /// Local UDP address clients should connect to in order to traverse the proxy.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Shared live impairment configuration handle.
    #[inline]
    pub fn config(&self) -> &Arc<StdRwLock<ImpairmentConfig>> {
        &self.config
    }

    /// Returns a live snapshot of proxy packet/byte statistics.
    pub fn stats(&self) -> ImpairmentStats {
        self.stats.snapshot()
    }

    /// Convenience helper to update impairment config live mid-session.
    pub fn update_config(&self, f: impl FnOnce(&mut ImpairmentConfig)) {
        let mut guard = self.config.write().expect("impairment config poisoned");
        f(&mut guard);
    }

    /// Stops the proxy and aborts background forwarding tasks.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.main_abort.abort();
    }
}

impl Drop for UdpImpairmentProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn spawn_udp_c2s_flusher(
    upstream_sock: Arc<UdpSocket>,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<(Instant, Bytes)>,
    config: Arc<StdRwLock<ImpairmentConfig>>,
    stats: Arc<AtomicStats>,
    shutdown: Arc<AtomicBool>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let mut delay_queue: VecDeque<(Instant, Bytes, ())> = VecDeque::with_capacity(4096);
        let sleep = tokio::time::sleep(Duration::from_secs(3600));
        tokio::pin!(sleep);
        let mut armed_due: Option<Instant> = None;

        const MAX_FLUSH_BURST: usize = 16;

        while !shutdown.load(Ordering::Relaxed) {
            let mut flush_capped = false;
            if !delay_queue.is_empty() {
                let now = Instant::now();
                let is_blackholed = config.read().expect("config lock").blackhole;
                let mut flushed = 0usize;
                while let Some((due, _, _)) = delay_queue.front() {
                    if *due > now {
                        break;
                    }
                    if flushed >= MAX_FLUSH_BURST {
                        flush_capped = true;
                        break;
                    }
                    let (_, pkt, ()) = delay_queue.pop_front().unwrap();
                    flushed += 1;
                    if is_blackholed {
                        stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        stats
                            .bytes_dropped
                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        continue;
                    }
                    let sent = match upstream_sock.try_send(&pkt) {
                        Ok(_) => true,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            upstream_sock.send(&pkt).await.is_ok()
                        }
                        Err(_) => false,
                    };
                    if sent {
                        stats.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                        stats
                            .bytes_forwarded
                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    }
                }
            }

            // Drain any already-queued packets from the frontend reader channel.
            let mut drained = 0usize;
            while drained < 256 {
                match rx.try_recv() {
                    Ok((due, pkt)) => {
                        enqueue_delayed(&mut delay_queue, due, pkt, ());
                        drained += 1;
                    }
                    Err(_) => break,
                }
            }

            if flush_capped {
                tokio::task::yield_now().await;
                continue;
            }

            let next_due = delay_queue.front().map(|(due, _, _)| *due);
            if next_due != armed_due {
                if let Some(due) = next_due {
                    sleep.as_mut().reset(tokio::time::Instant::from_std(due));
                }
                armed_due = next_due;
            }

            tokio::select! {
                biased;
                _ = &mut sleep, if armed_due.is_some() => {
                    armed_due = None;
                }
                maybe_item = rx.recv() => {
                    match maybe_item {
                        Some((due, pkt)) => {
                            enqueue_delayed(&mut delay_queue, due, pkt, ());
                        }
                        None => break,
                    }
                }
            }
        }
    })
    .abort_handle()
}

fn spawn_udp_upstream_reader(
    upstream_sock: Arc<UdpSocket>,
    frontend: Arc<UdpSocket>,
    client_addr: SocketAddr,
    config: Arc<StdRwLock<ImpairmentConfig>>,
    stats: Arc<AtomicStats>,
    policer: Arc<StdMutex<BandwidthPolicer>>,
    shutdown: Arc<AtomicBool>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let mut delay_queue: VecDeque<(Instant, Bytes, SocketAddr)> =
            VecDeque::with_capacity(8192);
        let mut rx_buf = BytesMut::with_capacity(512 * 1024);

        let sleep = tokio::time::sleep(Duration::from_secs(3600));
        tokio::pin!(sleep);
        let mut armed_due: Option<Instant> = None;

        const MAX_FLUSH_BURST: usize = 24;

        while !shutdown.load(Ordering::Relaxed) {
            // 1. Flush due s2c packets in bounded bursts so we never overflow a default-sized
            //    208 KiB UDP SO_RCVBUF with timer-coalesced microbursts.
            let mut flush_capped = false;
            if !delay_queue.is_empty() {
                let now = Instant::now();
                let is_blackholed = config.read().expect("config lock").blackhole;
                let mut flushed = 0usize;
                while let Some((due, _, _)) = delay_queue.front() {
                    if *due > now {
                        break;
                    }
                    if flushed >= MAX_FLUSH_BURST {
                        flush_capped = true;
                        break;
                    }
                    let (_, pkt, dst) = delay_queue.pop_front().unwrap();
                    flushed += 1;
                    if is_blackholed {
                        stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        stats
                            .bytes_dropped
                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        continue;
                    }
                    let sent = match frontend.try_send_to(&pkt, dst) {
                        Ok(_) => true,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            frontend.send_to(&pkt, dst).await.is_ok()
                        }
                        Err(_) => false,
                    };
                    if sent {
                        stats.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                        stats
                            .bytes_forwarded
                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    }
                }
            }

            // 2. Arm pinned sleep only when the front deadline changes.
            let next_due = delay_queue.front().map(|(due, _, _)| *due);
            if next_due != armed_due {
                if let Some(due) = next_due {
                    sleep.as_mut().reset(tokio::time::Instant::from_std(due));
                }
                armed_due = next_due;
            }

            if rx_buf.capacity() - rx_buf.len() < 65_536 {
                rx_buf = BytesMut::with_capacity(512 * 1024);
            }

            // 3. Wait for either the next due delayed packet (biased) or an incoming packet.
            let first_pkt = if flush_capped {
                match upstream_sock.try_recv_buf(&mut rx_buf) {
                    Ok(n) => Some(rx_buf.split_to(n).freeze()),
                    Err(_) => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = &mut sleep, if armed_due.is_some() => {
                        armed_due = None;
                        continue;
                    }
                    res = upstream_sock.recv_buf(&mut rx_buf) => {
                        match res {
                            Ok(n) => Some(rx_buf.split_to(n).freeze()),
                            Err(_) => break,
                        }
                    }
                }
            };

            // 4. Process first_pkt + up to 31 immediately-ready packets in a tight batch.
            let mut batch_count = 0usize;
            let mut current = first_pkt;
            while let Some(pkt) = current.take() {
                let n = pkt.len();
                let cfg = config.read().expect("config poisoned").clone();

                if cfg.blackhole || should_drop_random(cfg.loss_rate) {
                    stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    stats.bytes_dropped.fetch_add(n as u64, Ordering::Relaxed);
                } else {
                    let bw_delay = if cfg.bandwidth_bps.is_some() {
                        let mut p = policer.lock().expect("policer lock");
                        p.admit(n, cfg.bandwidth_bps)
                    } else {
                        Some(Duration::ZERO)
                    };
                    if let Some(bw_delay) = bw_delay {
                        let total_delay =
                            Duration::from_millis(sample_delay_ms(cfg.one_way_delay_ms, cfg.jitter_ms))
                                .saturating_add(bw_delay);

                        if !total_delay.is_zero() {
                            stats.packets_delayed.fetch_add(1, Ordering::Relaxed);
                            let due = Instant::now() + total_delay;
                            enqueue_delayed(&mut delay_queue, due, pkt, client_addr);
                        } else {
                            let sent = match frontend.try_send_to(&pkt, client_addr) {
                                Ok(_) => true,
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    frontend.send_to(&pkt, client_addr).await.is_ok()
                                }
                                Err(_) => false,
                            };
                            if sent {
                                stats.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                                stats
                                    .bytes_forwarded
                                    .fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                    } else {
                        stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        stats.bytes_dropped.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }

                batch_count += 1;
                if batch_count < 32 {
                    if !flush_capped && armed_due.is_some_and(|due| Instant::now() >= due) {
                        break;
                    }
                    if rx_buf.capacity() - rx_buf.len() < 65_536 {
                        rx_buf = BytesMut::with_capacity(512 * 1024);
                    }
                    if let Ok(n) = upstream_sock.try_recv_buf(&mut rx_buf) {
                        current = Some(rx_buf.split_to(n).freeze());
                    }
                }
            }
            if flush_capped {
                tokio::task::yield_now().await;
            }
        }
    })
    .abort_handle()
}

/// Real userspace TCP impairment proxy forwarding between local clients and `upstream_addr`.
pub struct TcpImpairmentProxy {
    local_addr: SocketAddr,
    config: Arc<StdRwLock<ImpairmentConfig>>,
    stats: Arc<AtomicStats>,
    shutdown: Arc<AtomicBool>,
    main_abort: tokio::task::AbortHandle,
}

struct TcpSharedShaper {
    next_tx_available: Instant,
    last_bps: Option<u64>,
}

impl TcpSharedShaper {
    fn new() -> Self {
        Self {
            next_tx_available: Instant::now(),
            last_bps: None,
        }
    }

    fn reset(&mut self, now: Instant) {
        self.next_tx_available = now;
    }

    fn schedule(&mut self, now: Instant, bytes: usize, bps: u64) -> (Instant, Option<Instant>) {
        if self.last_bps != Some(bps) {
            self.last_bps = Some(bps);
            self.next_tx_available = now;
        }
        let ser_time = Duration::from_secs_f64((bytes as f64 * 8.0) / (bps as f64));
        let depart = self.next_tx_available.max(now) + ser_time;
        self.next_tx_available = depart;
        let max_queue = if bps > 1_000_000 {
            Duration::from_millis(120)
        } else {
            Duration::from_millis(600)
        };
        let queue_depth = depart.saturating_duration_since(now);
        let bp = if queue_depth > max_queue {
            depart.checked_sub(max_queue)
        } else {
            None
        };
        (depart, bp)
    }
}

impl TcpImpairmentProxy {
    /// Starts a live TCP impairment proxy forwarding to `upstream_addr`.
    pub async fn start(
        upstream_addr: SocketAddr,
        config: Arc<StdRwLock<ImpairmentConfig>>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(loopback_for(upstream_addr)).await?;
        let local_addr = listener.local_addr()?;
        let stats = Arc::new(AtomicStats::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let c2u_shaper = Arc::new(StdMutex::new(TcpSharedShaper::new()));
        let u2c_shaper = Arc::new(StdMutex::new(TcpSharedShaper::new()));

        let task_cfg = Arc::clone(&config);
        let task_stats = Arc::clone(&stats);
        let task_shutdown = Arc::clone(&shutdown);

        let handle = tokio::spawn(async move {
            while !task_shutdown.load(Ordering::Relaxed) {
                let Ok((client_stream, _)) = listener.accept().await else {
                    break;
                };
                if task_cfg.read().expect("config lock").blackhole {
                    task_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    drop(client_stream);
                    continue;
                }
                let cfg_c = Arc::clone(&task_cfg);
                let stats_c = Arc::clone(&task_stats);
                let shut_c = Arc::clone(&task_shutdown);
                let c2u_sh = Arc::clone(&c2u_shaper);
                let u2c_sh = Arc::clone(&u2c_shaper);

                tokio::spawn(async move {
                    let _ = client_stream.set_nodelay(true);
                    let Ok(upstream_stream) = TcpStream::connect(upstream_addr).await else {
                        return;
                    };
                    let _ = upstream_stream.set_nodelay(true);

                    let (c_read, c_write) = client_stream.into_split();
                    let (u_read, u_write) = upstream_stream.into_split();

                    let c2u = tokio::spawn(relay_tcp_half(
                        c_read,
                        u_write,
                        Arc::clone(&cfg_c),
                        Arc::clone(&stats_c),
                        Arc::clone(&shut_c),
                        c2u_sh,
                    ));
                    let u2c = tokio::spawn(relay_tcp_half(
                        u_read,
                        c_write,
                        cfg_c,
                        stats_c,
                        shut_c,
                        u2c_sh,
                    ));
                    let _ = tokio::join!(c2u, u2c);
                });
            }
        });

        Ok(Self {
            local_addr,
            config,
            stats,
            shutdown,
            main_abort: handle.abort_handle(),
        })
    }

    /// Local TCP address clients should connect to in order to traverse the proxy.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Shared live impairment configuration handle.
    #[inline]
    pub fn config(&self) -> &Arc<StdRwLock<ImpairmentConfig>> {
        &self.config
    }

    /// Returns a live snapshot of proxy statistics.
    pub fn stats(&self) -> ImpairmentStats {
        self.stats.snapshot()
    }

    /// Convenience helper to update impairment config live mid-session.
    pub fn update_config(&self, f: impl FnOnce(&mut ImpairmentConfig)) {
        let mut guard = self.config.write().expect("impairment config poisoned");
        f(&mut guard);
    }

    /// Stops the TCP proxy and aborts its accept loop.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.main_abort.abort();
    }
}

impl Drop for TcpImpairmentProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

const TCP_RELAY_CHUNK_BYTES: usize = 32 * 1024;
const TCP_RELAY_QUEUE_CAP: usize = 512;

async fn relay_tcp_half<R, W>(
    mut reader: R,
    mut writer: W,
    config: Arc<StdRwLock<ImpairmentConfig>>,
    stats: Arc<AtomicStats>,
    shutdown: Arc<AtomicBool>,
    shared_shaper: Arc<StdMutex<TcpSharedShaper>>,
) where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Instant, Bytes)>(TCP_RELAY_QUEUE_CAP);

    let cfg_w = Arc::clone(&config);
    let stats_w = Arc::clone(&stats);
    let shut_w = Arc::clone(&shutdown);

    let writer_task = tokio::spawn(async move {
        while let Some((due, chunk)) = rx.recv().await {
            if shut_w.load(Ordering::Relaxed) {
                break;
            }
            let now = Instant::now();
            if due > now {
                tokio::time::sleep_until(tokio::time::Instant::from_std(due)).await;
            }
            if shut_w.load(Ordering::Relaxed) {
                break;
            }
            if cfg_w.read().expect("config lock").blackhole {
                stats_w.packets_dropped.fetch_add(1, Ordering::Relaxed);
                stats_w
                    .bytes_dropped
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                while cfg_w.read().expect("config lock").blackhole
                    && !shut_w.load(Ordering::Relaxed)
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                if shut_w.load(Ordering::Relaxed) {
                    break;
                }
            }
            if writer.write_all(&chunk).await.is_err() {
                break;
            }
            stats_w.packets_forwarded.fetch_add(1, Ordering::Relaxed);
            stats_w
                .bytes_forwarded
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
        }
        let _ = writer.shutdown().await;
    });

    let mut read_buf = BytesMut::with_capacity(256 * 1024);
    let mut prev_due = Instant::now();

    while !shutdown.load(Ordering::Relaxed) {
        if read_buf.capacity() - read_buf.len() < TCP_RELAY_CHUNK_BYTES {
            read_buf = BytesMut::with_capacity(256 * 1024);
        }
        read_buf.resize(TCP_RELAY_CHUNK_BYTES, 0);
        let Ok(n) = reader.read(&mut read_buf[..TCP_RELAY_CHUNK_BYTES]).await else {
            break;
        };
        if n == 0 {
            break;
        }
        read_buf.truncate(n);
        let chunk = read_buf.split_to(n).freeze();

        let cfg = config.read().expect("config lock").clone();
        if cfg.blackhole {
            stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
            stats.bytes_dropped.fetch_add(n as u64, Ordering::Relaxed);
            while config.read().expect("config lock").blackhole
                && !shutdown.load(Ordering::Relaxed)
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            shared_shaper.lock().expect("shaper lock").reset(Instant::now());
        }

        let now = Instant::now();
        let prop_delay =
            Duration::from_millis(sample_delay_ms(cfg.one_way_delay_ms, cfg.jitter_ms));

        let (depart, backpressure_until) = match cfg.bandwidth_bps {
            Some(0) => {
                stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                stats.bytes_dropped.fetch_add(n as u64, Ordering::Relaxed);
                continue;
            }
            Some(bps) => shared_shaper
                .lock()
                .expect("shaper lock")
                .schedule(now, n, bps),
            None => (now, None),
        };

        // Preserve strict FIFO ordering on TCP even when symmetric jitter is enabled.
        let due = (depart + prop_delay).max(prev_due);
        prev_due = due;

        if due > now {
            stats.packets_delayed.fetch_add(1, Ordering::Relaxed);
        }

        if tx.send((due, chunk)).await.is_err() {
            break;
        }

        // Apply realistic bottleneck backpressure when virtual router FIFO exceeds max_queue
        // so TCP's receive window throttles the sender cleanly to `bandwidth_bps`.
        if let Some(resume_at) = backpressure_until {
            let now2 = Instant::now();
            if resume_at > now2 {
                tokio::time::sleep_until(tokio::time::Instant::from_std(resume_at)).await;
            }
        }
    }

    drop(tx);
    let _ = writer_task.await;
}
