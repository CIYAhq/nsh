//! Real userspace hostile network impairment proxies for UDP and TCP.
//!
//! Supports live mid-session mutation of latency, jitter, packet loss, 100% blackhole,
//! bandwidth policing (e.g., 10 kbps UDP grayhole), and NAT/CGNAT client port rebinding.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

use crate::error::Result;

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
    /// - `Some(delay_ms)` for additional serialization/queuing delay to apply before forwarding.
    fn admit(&mut self, pkt_bytes: usize, bandwidth_bps: Option<u64>) -> Option<u64> {
        let Some(bps) = bandwidth_bps else {
            self.last_bps = None;
            return Some(0);
        };
        if bps == 0 {
            return None;
        }

        let now = Instant::now();
        let rate_bytes_per_sec = (bps as f64) / 8.0;
        let burst_cap = (rate_bytes_per_sec * 0.25).clamp(256.0, 4096.0);

        if self.last_bps != Some(bps) {
            self.last_bps = Some(bps);
            self.tokens_bytes = burst_cap.min(256.0);
            self.last_refill = now;
        } else {
            let elapsed = now.duration_since(self.last_refill).as_secs_f64();
            self.tokens_bytes = (self.tokens_bytes + elapsed * rate_bytes_per_sec).min(burst_cap);
            self.last_refill = now;
        }

        let cost = pkt_bytes as f64;
        if self.tokens_bytes >= cost {
            self.tokens_bytes -= cost;
            Some(0)
        } else {
            let deficit = cost - self.tokens_bytes;
            let wait_ms = (deficit / rate_bytes_per_sec) * 1000.0;
            // Bounded virtual queue (600 ms max queuing delay; anything beyond is tail-dropped).
            if wait_ms <= 600.0 {
                self.tokens_bytes -= cost;
                Some(wait_ms.ceil() as u64)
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

struct ClientUdpSession {
    upstream_sock: Arc<UdpSocket>,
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
        let frontend = Arc::new(UdpSocket::bind(loopback_for(upstream_addr)).await?);
        let local_addr = frontend.local_addr()?;
        let stats = Arc::new(AtomicStats::default());
        let shutdown = Arc::new(AtomicBool::new(false));

        let c2s_policer = Arc::new(StdMutex::new(BandwidthPolicer::new()));
        let s2c_policer = Arc::new(StdMutex::new(BandwidthPolicer::new()));

        let task_frontend = Arc::clone(&frontend);
        let task_cfg = Arc::clone(&config);
        let task_stats = Arc::clone(&stats);
        let task_shutdown = Arc::clone(&shutdown);

        let handle = tokio::spawn(async move {
            let sessions: Arc<Mutex<HashMap<SocketAddr, ClientUdpSession>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let mut buf = vec![0u8; 65_536];

            while !task_shutdown.load(Ordering::Relaxed) {
                let Ok((n, client_addr)) = task_frontend.recv_from(&mut buf).await else {
                    break;
                };
                let pkt = buf[..n].to_vec();

                let cfg = task_cfg.read().expect("impairment config poisoned").clone();

                if cfg.blackhole || should_drop_random(cfg.loss_rate) {
                    task_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    task_stats
                        .bytes_dropped
                        .fetch_add(n as u64, Ordering::Relaxed);
                    continue;
                }

                let policer_delay = {
                    let mut p = c2s_policer.lock().expect("policer lock poisoned");
                    p.admit(n, cfg.bandwidth_bps)
                };
                let Some(bw_delay_ms) = policer_delay else {
                    task_stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                    task_stats
                        .bytes_dropped
                        .fetch_add(n as u64, Ordering::Relaxed);
                    continue;
                };

                // Look up or create per-client upstream socket (supporting NAT port rebinding).
                let upstream_sock = {
                    let mut map = sessions.lock().await;
                    let needs_rebind = map
                        .get(&client_addr)
                        .is_some_and(|s| cfg.rebind_client_port && !s.rebind_latched);

                    if needs_rebind {
                        if let Some(old) = map.remove(&client_addr) {
                            old.reader_abort.abort();
                        }
                        task_stats.port_rebinds.fetch_add(1, Ordering::Relaxed);
                    } else if !cfg.rebind_client_port
                        && let Some(s) = map.get_mut(&client_addr)
                    {
                        s.rebind_latched = false;
                    }

                    if let Some(existing) = map.get(&client_addr) {
                        Arc::clone(&existing.upstream_sock)
                    } else {
                        let Ok(sock) = UdpSocket::bind(loopback_for(upstream_addr)).await else {
                            continue;
                        };
                        if sock.connect(upstream_addr).await.is_err() {
                            continue;
                        }
                        let sock = Arc::new(sock);
                        let reader_abort = spawn_udp_upstream_reader(
                            Arc::clone(&sock),
                            Arc::clone(&task_frontend),
                            client_addr,
                            Arc::clone(&task_cfg),
                            Arc::clone(&task_stats),
                            Arc::clone(&s2c_policer),
                            Arc::clone(&task_shutdown),
                        );
                        map.insert(
                            client_addr,
                            ClientUdpSession {
                                upstream_sock: Arc::clone(&sock),
                                reader_abort,
                                rebind_latched: cfg.rebind_client_port,
                            },
                        );
                        sock
                    }
                };

                let total_delay_ms =
                    sample_delay_ms(cfg.one_way_delay_ms, cfg.jitter_ms).saturating_add(bw_delay_ms);

                if total_delay_ms > 0 {
                    task_stats.packets_delayed.fetch_add(1, Ordering::Relaxed);
                    let stats_c = Arc::clone(&task_stats);
                    let cfg_c = Arc::clone(&task_cfg);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(total_delay_ms)).await;
                        if cfg_c.read().expect("config lock").blackhole {
                            stats_c.packets_dropped.fetch_add(1, Ordering::Relaxed);
                            stats_c
                                .bytes_dropped
                                .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                            return;
                        }
                        if upstream_sock.send(&pkt).await.is_ok() {
                            stats_c.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                            stats_c
                                .bytes_forwarded
                                .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        }
                    });
                } else if upstream_sock.send(&pkt).await.is_ok() {
                    task_stats.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                    task_stats
                        .bytes_forwarded
                        .fetch_add(n as u64, Ordering::Relaxed);
                }
            }

            let map = sessions.lock().await;
            for sess in map.values() {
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
        let mut buf = vec![0u8; 65_536];
        while !shutdown.load(Ordering::Relaxed) {
            let Ok(n) = upstream_sock.recv(&mut buf).await else {
                break;
            };
            let pkt = buf[..n].to_vec();
            let cfg = config.read().expect("config poisoned").clone();

            if cfg.blackhole || should_drop_random(cfg.loss_rate) {
                stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                stats.bytes_dropped.fetch_add(n as u64, Ordering::Relaxed);
                continue;
            }

            let bw_delay = {
                let mut p = policer.lock().expect("policer lock");
                p.admit(n, cfg.bandwidth_bps)
            };
            let Some(bw_delay_ms) = bw_delay else {
                stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
                stats.bytes_dropped.fetch_add(n as u64, Ordering::Relaxed);
                continue;
            };

            let total_delay_ms =
                sample_delay_ms(cfg.one_way_delay_ms, cfg.jitter_ms).saturating_add(bw_delay_ms);

            if total_delay_ms > 0 {
                stats.packets_delayed.fetch_add(1, Ordering::Relaxed);
                let frontend_c = Arc::clone(&frontend);
                let stats_c = Arc::clone(&stats);
                let cfg_c = Arc::clone(&config);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(total_delay_ms)).await;
                    if cfg_c.read().expect("config lock").blackhole {
                        stats_c.packets_dropped.fetch_add(1, Ordering::Relaxed);
                        stats_c
                            .bytes_dropped
                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        return;
                    }
                    if frontend_c.send_to(&pkt, client_addr).await.is_ok() {
                        stats_c.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                        stats_c
                            .bytes_forwarded
                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    }
                });
            } else if frontend.send_to(&pkt, client_addr).await.is_ok() {
                stats.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                stats.bytes_forwarded.fetch_add(n as u64, Ordering::Relaxed);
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
                    ));
                    let u2c = tokio::spawn(relay_tcp_half(
                        u_read,
                        c_write,
                        cfg_c,
                        stats_c,
                        shut_c,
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

async fn relay_tcp_half<R, W>(
    mut reader: R,
    mut writer: W,
    config: Arc<StdRwLock<ImpairmentConfig>>,
    stats: Arc<AtomicStats>,
    shutdown: Arc<AtomicBool>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    while !shutdown.load(Ordering::Relaxed) {
        let Ok(n) = reader.read(&mut buf).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let cfg = config.read().expect("config lock").clone();
        if cfg.blackhole {
            stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
            stats.bytes_dropped.fetch_add(n as u64, Ordering::Relaxed);
            // Stall while blackholed until cleared or shutdown.
            while config.read().expect("config lock").blackhole
                && !shutdown.load(Ordering::Relaxed)
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
        }

        let mut delay_ms = sample_delay_ms(cfg.one_way_delay_ms, cfg.jitter_ms);
        if let Some(bps) = cfg.bandwidth_bps
            && bps > 0
        {
            let pace_ms = ((n as f64 * 8.0) / (bps as f64) * 1000.0).ceil() as u64;
            delay_ms = delay_ms.saturating_add(pace_ms);
        }

        if delay_ms > 0 {
            stats.packets_delayed.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        if writer.write_all(&buf[..n]).await.is_err() {
            break;
        }
        stats.packets_forwarded.fetch_add(1, Ordering::Relaxed);
        stats.bytes_forwarded.fetch_add(n as u64, Ordering::Relaxed);
    }
    let _ = writer.shutdown().await;
}
