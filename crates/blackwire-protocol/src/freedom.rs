//! Freedom outbound — direct TCP connection to the destination.
//!
//! "Freedom" means no proxy protocol: the proxy connects directly to the
//! destination server without wrapping the traffic in any additional protocol.
//!
//! When the top-level `dns` block is configured (Xray/sing-box style), domain
//! lookups use that module (e.g. Docker embedded DNS). Otherwise freedom falls
//! back to shared system resolution, using protected DNS sockets when outbound
//! protection is active.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use futures::stream::{self, StreamExt};
use parking_lot::Mutex;
use tokio::net::TcpStream;
use tracing::debug;

use blackwire_app::context::Context;
use blackwire_app::dns::DnsModule;
use blackwire_app::features::{
    OutboundConnectResult, OutboundHandler, UdpOutboundResponse, UdpOutboundSession,
};
use blackwire_common::{tcp_connect, udp_bind, Address, BoxedStream, PooledStream, ProxyError};

struct FreedomUdpSession {
    socket: tokio::net::UdpSocket,
    remote: SocketAddr,
}

#[async_trait]
impl UdpOutboundSession for FreedomUdpSession {
    async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
        self.socket.send(&payload).await?;
        Ok(())
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        let mut buf = vec![0; 65535];
        let n = self.socket.recv(&mut buf).await?;
        buf.truncate(n);
        Ok(UdpOutboundResponse {
            source: Address::from(self.remote),
            data: Bytes::from(buf),
        })
    }
}

const UDP_ROUNDTRIP_TIMEOUT: Duration = Duration::from_secs(3);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const HAPPY_EYEBALLS_MAX_CONCURRENT: usize = 4;

/// Address-family policy for direct Freedom connects.
///
/// `Auto` keeps the current behavior: domains resolve to all returned addresses
/// and TCP uses Happy Eyeballs when both IPv4 and IPv6 are available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreedomIpStrategy {
    /// Use all resolved addresses and race IPv6/IPv4 with Happy Eyeballs.
    Auto,
    /// Use the resolved IP order without applying an address-family preference.
    UseIp,
    /// Prefer IPv4 while still allowing IPv6 fallback.
    PreferIpv4,
    /// Prefer IPv6 while still allowing IPv4 fallback.
    PreferIpv6,
    /// Use only IPv4 addresses.
    UseIpv4,
    /// Use only IPv6 addresses.
    UseIpv6,
}

// ── Adaptive connection pool ─────────────────────────────────────────────────

/// Configuration for the adaptive TCP connection pool.
///
/// Pass to `FreedomOutbound::new_pooled` / `new_with_dns_pooled` to enable
/// pooling in Fast Profile. In Compat mode use `new` / `new_with_dns` instead.
pub struct PoolConfig {
    /// Per-destination ceiling. Effective capacity starts at 0 and ramps
    /// geometrically with recent traffic; this is never pre-allocated.
    pub max_per_dest: usize,
    /// Maximum combined idle + in-flight-refill sockets across all destinations.
    pub max_global_idle: usize,
    /// Maximum number of distinct destination pools to maintain.
    /// When full, the least-recently-used pool is evicted.
    pub max_dests: usize,
    /// Discard idle connections older than this (prevents stale-socket reuse).
    pub idle_ttl: Duration,
    /// Length of the sliding window used to measure destination hotness.
    /// Traffic older than this fully decays; a destination with no traffic in
    /// 2× this window resets to cold (capacity 0).
    pub hotness_window: Duration,
    /// Number of recent requests before this destination is allowed to keep
    /// preconnected sockets. This keeps Fast Profile from paying pool overhead
    /// on tiny one-shot flows.
    pub min_hotness_for_pool: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_per_dest: 4,
            max_global_idle: 128,
            max_dests: 256,
            idle_ttl: Duration::from_secs(5),
            hotness_window: Duration::from_secs(10),
            min_hotness_for_pool: 32,
        }
    }
}

impl PoolConfig {
    /// Adaptive defaults for Fast Profile production traffic.
    ///
    /// Compared to `Default`, this ramps to a higher steady-state capacity and
    /// starts pooling earlier so short benchmark windows can reach warm behavior.
    pub fn fast_profile() -> Self {
        Self {
            max_per_dest: 8,
            max_global_idle: 256,
            max_dests: 512,
            idle_ttl: Duration::from_secs(8),
            hotness_window: Duration::from_secs(12),
            min_hotness_for_pool: 8,
        }
    }

    /// Explicit numeric `poolSize` override for lab/debug configs.
    ///
    /// Unlike adaptive defaults, this starts pooling immediately so controlled
    /// benchmarks can compare a forced pool against adaptive behavior.
    pub fn fixed(max_per_dest: usize) -> Self {
        Self {
            max_per_dest,
            max_global_idle: max_per_dest.saturating_mul(64).max(max_per_dest),
            min_hotness_for_pool: 1,
            ..Self::fast_profile()
        }
    }
}

// ── Hotness meter ─────────────────────────────────────────────────────────────

/// Two-bucket sliding-window hit counter.
///
/// Divides time into windows of `window_duration`. On each `record_and_get`
/// call the current hit count is incremented; after one window elapses the
/// previous window's count contributes fully, after two windows the
/// destination is considered cold (count = 0). This lets hot destinations
/// cool naturally when traffic stops.
struct HotnessMeter {
    current: u64,
    previous: u64,
    window_start: Instant,
    window_duration: Duration,
}

impl HotnessMeter {
    fn new(window_duration: Duration) -> Self {
        Self {
            current: 0,
            previous: 0,
            window_start: Instant::now(),
            window_duration,
        }
    }

    /// Record one connection and return the current sliding-window hit count.
    fn record_and_get(&mut self) -> u64 {
        let now = Instant::now();
        let elapsed = now.duration_since(self.window_start);
        if elapsed >= self.window_duration * 2 {
            // More than 2 windows with no calls: fully cold.
            self.previous = 0;
            self.current = 1;
            self.window_start = now;
        } else if elapsed >= self.window_duration {
            // One window elapsed: rotate.
            self.previous = self.current;
            self.current = 1;
            self.window_start = now;
        } else {
            self.current += 1;
        }
        // Sliding estimate: previous + current covers the last full window.
        self.previous.saturating_add(self.current)
    }

    /// Return the sliding-window estimate without recording a hit.
    /// Used by `replenish` to read capacity without mutating state.
    fn estimate(&self) -> u64 {
        let elapsed = self.window_start.elapsed();
        if elapsed >= self.window_duration * 2 {
            0
        } else if elapsed >= self.window_duration {
            self.current
        } else {
            self.previous.saturating_add(self.current)
        }
    }
}

fn tier_from_count(count: u64, max: usize, min_hotness_for_pool: u64) -> usize {
    if count < min_hotness_for_pool {
        return 0;
    }
    let tier = match count {
        0 => 0,
        1..=3 => 1,
        4..=7 => 2,
        8..=15 => 4,
        16..=31 => 8,
        32..=63 => 16,
        _ => max,
    };
    tier.min(max)
}

// ── Per-destination pool ───────────────────────────────────────────────────────

/// Check whether a `TcpStream` is in the `TCP_ESTABLISHED` state via
/// `getsockopt(TCP_INFO)`.
///
/// `try_read` returning `WouldBlock` only proves the receive buffer is empty;
/// it cannot distinguish an idle-but-alive socket from a half-open connection
/// (peer dead, no FIN/RST received yet). `TCP_INFO.tcpi_state` reflects the
/// kernel TCP state machine and catches the half-open case.
///
/// Return semantics:
/// - `true` — socket is confirmed ESTABLISHED, or probe was inconclusive
///   (getsockopt failed: platform/kernel oddity). We never discard
///   a socket we cannot inspect.
/// - `false` — socket is confirmed NOT in ESTABLISHED state. Discard.
///
/// Only a successful getsockopt with a non-ESTABLISHED state causes a discard.
/// A failed probe is treated as inconclusive, not as stale.
fn tcp_is_established(stream: &TcpStream) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        unsafe {
            let mut info: libc::tcp_info = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
            let rc = libc::getsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                &mut info as *mut libc::tcp_info as *mut libc::c_void,
                &mut len,
            );
            // rc != 0: getsockopt failed (inconclusive) → pass through.
            // rc == 0: we have a confirmed state; accept only TCP_ESTABLISHED (1).
            rc != 0 || info.tcpi_state == 1
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        true
    }
}

/// Epoch for `last_used_ms` — set once on first pool creation.
static POOL_EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
fn pool_epoch() -> Instant {
    *POOL_EPOCH.get_or_init(Instant::now)
}
fn now_ms() -> u64 {
    pool_epoch().elapsed().as_millis() as u64
}

struct DestPool {
    addr: SocketAddr,
    /// Sliding-window hit count; drives adaptive capacity tier.
    hotness: Mutex<HotnessMeter>,
    /// Background refill tasks currently in flight (per-destination).
    in_flight: AtomicUsize,
    /// Idle pre-established connections with their last-use timestamps.
    idle: Mutex<VecDeque<(TcpStream, Instant)>>,
    /// Milliseconds since POOL_EPOCH of the last `try_take` call.
    /// Used for LRU eviction without locking.
    last_used_ms: AtomicU64,
}

impl DestPool {
    fn new(addr: SocketAddr, window_duration: Duration) -> Arc<Self> {
        Arc::new(Self {
            addr,
            hotness: Mutex::new(HotnessMeter::new(window_duration)),
            in_flight: AtomicUsize::new(0),
            idle: Mutex::new(VecDeque::new()),
            last_used_ms: AtomicU64::new(now_ms()),
        })
    }

    /// Record one connection and return `(effective_capacity, hotness_count)`.
    fn record_and_cap(&self, max: usize, min_hotness_for_pool: u64) -> (usize, u64) {
        let count = self.hotness.lock().record_and_get();
        (tier_from_count(count, max, min_hotness_for_pool), count)
    }

    /// Return the current effective capacity without recording a hit.
    fn current_cap(&self, max: usize, min_hotness_for_pool: u64) -> usize {
        let count = self.hotness.lock().estimate();
        tier_from_count(count, max, min_hotness_for_pool)
    }

    /// Pop the next live, non-expired idle connection.
    ///
    /// Returns `(stream, stale_count)` where `stale_count` is the number of
    /// slots discarded; caller must subtract that from `AdaptivePool::global_idle`.
    fn try_take(&self, idle_ttl: Duration) -> (Option<(TcpStream, Duration)>, usize) {
        // Update LRU timestamp unconditionally so a destination with all-stale
        // or empty idle slots is not treated as cold by evict_lru().
        self.last_used_ms.store(now_ms(), Ordering::Relaxed);
        let mut guard = self.idle.lock();
        let now = Instant::now();
        let mut stale = 0usize;
        while let Some((stream, last_use)) = guard.pop_front() {
            if now.duration_since(last_use) > idle_ttl {
                stale += 1;
                continue;
            }
            // Two-stage liveness probe:
            //
            // Stage 1 — try_read: catches closed connections (peer sent FIN/RST)
            // by reading any buffered data. WouldBlock means the socket is idle
            // and alive from the kernel's receive-buffer perspective.
            //
            // Stage 2 — TCP_INFO (Linux): checks the kernel TCP state machine.
            // Catches half-open connections where the peer is dead but no FIN/RST
            // has arrived yet (e.g. network partition, OS crash). try_read returns
            // WouldBlock in those cases because the receive buffer is empty, but
            // the TCP state will not be ESTABLISHED.
            let mut probe = [0u8; 1];
            let alive = match stream.try_read(&mut probe) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => tcp_is_established(&stream),
                _ => false, // EOF or error: definitely stale.
            };
            if alive {
                return (Some((stream, now.duration_since(last_use))), stale);
            }
            stale += 1;
        }
        (None, stale)
    }

    /// Spawn background tasks to refill toward effective capacity.
    ///
    /// **Pre-reservation**: each slot to spawn is claimed in `global_idle`
    /// before the task is launched. This prevents two concurrent `replenish`
    /// calls from both passing the budget check and over-filling the pool.
    /// The task releases the reservation if it fails or the per-dest queue
    /// is already full.
    ///
    /// **Refill formula**: `needed = effective_cap − (idle.len + in_flight)`.
    /// Including `in_flight` prevents duplicate spawning when earlier tasks
    /// are still connecting.
    fn replenish(self: Arc<Self>, pool: Arc<AdaptivePool>) {
        let cap = self.current_cap(pool.max_per_dest, pool.min_hotness_for_pool);
        let (idle_len, in_flight) = {
            let guard = self.idle.lock();
            (guard.len(), self.in_flight.load(Ordering::Relaxed))
        };

        // global_idle counts both actual idle sockets AND reserved slots
        // (in-flight refills). This is the total "committed" count.
        let committed = pool.global_idle.load(Ordering::Relaxed);
        let global_budget = (pool.max_global_idle as i64)
            .saturating_sub(committed)
            .max(0) as usize;

        let needed = cap.saturating_sub(idle_len + in_flight).min(global_budget);

        if needed == 0 {
            return;
        }

        // Pre-reserve slots with a CAS loop so two concurrent replenish() calls
        // cannot both read the same global_idle and both claim the full budget.
        let to_spawn = loop {
            let cur = pool.global_idle.load(Ordering::Relaxed);
            let budget = (pool.max_global_idle as i64 - cur).max(0) as usize;
            let want = needed.min(budget);
            if want == 0 {
                return;
            }
            if pool
                .global_idle
                .compare_exchange(cur, cur + want as i64, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break want;
            }
        };

        for _ in 0..to_spawn {
            let dp = Arc::clone(&self);
            let p = Arc::clone(&pool);
            dp.in_flight.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                match tcp_connect(dp.addr).await {
                    Ok(stream) => {
                        {
                            let mut guard = dp.idle.lock();
                            if guard.len() < p.max_per_dest {
                                guard.push_back((stream, Instant::now()));
                                metrics::counter!(
                                    "freedom_pool_refill_success_total",
                                    "outbound" => p.tag.clone()
                                )
                                .increment(1);
                                // Reservation held — no extra global_idle increment.
                            } else {
                                // Per-dest queue is full; release the reservation.
                                p.global_idle.fetch_sub(1, Ordering::Relaxed);
                                metrics::counter!(
                                    "freedom_pool_refill_dropped_total",
                                    "outbound" => p.tag.clone(),
                                    "reason" => "destination_full"
                                )
                                .increment(1);
                                // Stream drops here, closing the connection.
                            }
                        }
                        dp.in_flight.fetch_sub(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        // Release reservation for this failed slot.
                        p.global_idle.fetch_sub(1, Ordering::Relaxed);
                        metrics::counter!(
                            "freedom_pool_errors_total",
                            "outbound" => p.tag.clone()
                        )
                        .increment(1);
                        dp.in_flight.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            });
        }
    }
}

// ── Global pool manager ───────────────────────────────────────────────────────

/// Global adaptive pool shared across all outbound requests in Fast Profile.
///
/// Per-destination capacity ramps with recent traffic and decays when traffic
/// stops. Hard limits bound memory use. All metrics are exported via the
/// `metrics` crate (Prometheus-compatible).
///
/// Metrics emitted (tagged `outbound = <tag>`):
/// - `freedom_pool_hits_total`   — pre-established connection reused
/// - `freedom_pool_misses_total` — pool empty; fell through to cold connect
/// - `freedom_pool_stales_total` — idle connections discarded (TTL / dead peer)
/// - `freedom_pool_errors_total` — background refill connect failures
struct AdaptivePool {
    tag: String,
    dests: DashMap<SocketAddr, Arc<DestPool>>,
    max_per_dest: usize,
    max_global_idle: usize,
    max_dests: usize,
    idle_ttl: Duration,
    hotness_window: Duration,
    min_hotness_for_pool: u64,
    /// Committed slots: actual idle sockets + in-flight refill reservations.
    /// Signed to absorb transient races without wrapping.
    global_idle: AtomicI64,
}

impl AdaptivePool {
    fn new(tag: String, cfg: PoolConfig) -> Arc<Self> {
        Arc::new(Self {
            tag,
            dests: DashMap::new(),
            max_per_dest: cfg.max_per_dest,
            max_global_idle: cfg.max_global_idle,
            max_dests: cfg.max_dests,
            idle_ttl: cfg.idle_ttl,
            hotness_window: cfg.hotness_window,
            min_hotness_for_pool: cfg.min_hotness_for_pool,
            global_idle: AtomicI64::new(0),
        })
    }

    /// Return the pool for `addr`, creating it if needed.
    ///
    /// When `max_dests` is reached the least-recently-used pool is evicted
    /// to make room, freeing its idle sockets and global budget.
    fn get_or_create(&self, addr: SocketAddr) -> Arc<DestPool> {
        if let Some(entry) = self.dests.get(&addr) {
            return Arc::clone(&*entry);
        }
        if self.dests.len() >= self.max_dests {
            self.evict_lru();
        }
        Arc::clone(
            &*self
                .dests
                .entry(addr)
                .or_insert_with(|| DestPool::new(addr, self.hotness_window)),
        )
    }

    /// Remove the least-recently-used destination pool and return its idle
    /// sockets to the global budget.
    fn evict_lru(&self) {
        let lru_key = self
            .dests
            .iter()
            .min_by_key(|e| e.value().last_used_ms.load(Ordering::Relaxed))
            .map(|e| *e.key());

        if let Some(key) = lru_key {
            if let Some((_, evicted)) = self.dests.remove(&key) {
                // Slots in the idle queue were counted in global_idle; return them.
                let idle_count = evicted.idle.lock().len() as i64;
                if idle_count > 0 {
                    self.global_idle.fetch_sub(idle_count, Ordering::Relaxed);
                }
            }
        }
    }
}

// ── FreedomOutbound ───────────────────────────────────────────────────────────

/// The freedom outbound: connects directly to the destination.
pub struct FreedomOutbound {
    tag: String,
    dns: Option<Arc<DnsModule>>,
    /// Present only in Fast Profile (pool disabled when `None`).
    pool: Option<Arc<AdaptivePool>>,
    /// Reject connections to loopback addresses after DNS resolution.
    deny_loopback: bool,
    /// Address-family policy applied after domain resolution.
    ip_strategy: FreedomIpStrategy,
    /// Fail fast when a client sends a literal IPv6 destination on an IPv4-only deployment.
    reject_ipv6_literal: bool,
}

impl FreedomOutbound {
    /// Compat mode: no connection pooling.
    pub fn new(tag: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            dns: None,
            pool: None,
            deny_loopback: false,
            ip_strategy: FreedomIpStrategy::Auto,
            reject_ipv6_literal: false,
        })
    }

    /// Fast Profile: adaptive connection pooling.
    pub fn new_pooled(tag: impl Into<String>, cfg: PoolConfig) -> Arc<Self> {
        let tag = tag.into();
        let pool = AdaptivePool::new(tag.clone(), cfg);
        Arc::new(Self {
            tag,
            dns: None,
            pool: Some(pool),
            deny_loopback: false,
            ip_strategy: FreedomIpStrategy::Auto,
            reject_ipv6_literal: false,
        })
    }

    /// Compat mode with custom DNS: no connection pooling.
    pub fn new_with_dns(tag: impl Into<String>, dns: Arc<DnsModule>) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            dns: Some(dns),
            pool: None,
            deny_loopback: false,
            ip_strategy: FreedomIpStrategy::Auto,
            reject_ipv6_literal: false,
        })
    }

    /// Fast Profile with custom DNS: adaptive connection pooling.
    pub fn new_with_dns_pooled(
        tag: impl Into<String>,
        dns: Arc<DnsModule>,
        cfg: PoolConfig,
    ) -> Arc<Self> {
        let tag = tag.into();
        let pool = AdaptivePool::new(tag.clone(), cfg);
        Arc::new(Self {
            tag,
            dns: Some(dns),
            pool: Some(pool),
            deny_loopback: false,
            ip_strategy: FreedomIpStrategy::Auto,
            reject_ipv6_literal: false,
        })
    }

    /// Enable or disable loopback destination blocking for this freedom outbound.
    pub fn with_deny_loopback(mut self: Arc<Self>, deny_loopback: bool) -> Arc<Self> {
        if let Some(outbound) = Arc::get_mut(&mut self) {
            outbound.deny_loopback = deny_loopback;
        }
        self
    }

    /// Select how resolved domain addresses are filtered before dialing.
    pub fn with_ip_strategy(mut self: Arc<Self>, ip_strategy: FreedomIpStrategy) -> Arc<Self> {
        if let Some(outbound) = Arc::get_mut(&mut self) {
            outbound.ip_strategy = ip_strategy;
        }
        self
    }

    /// Reject literal IPv6 destinations before dialing.
    pub fn with_reject_ipv6_literal(mut self: Arc<Self>, reject_ipv6_literal: bool) -> Arc<Self> {
        if let Some(outbound) = Arc::get_mut(&mut self) {
            outbound.reject_ipv6_literal = reject_ipv6_literal;
        }
        self
    }

    async fn resolve_all(&self, dest: &Address) -> Result<Vec<SocketAddr>, ProxyError> {
        match dest {
            Address::Ipv4(ip, port) => Ok(vec![SocketAddr::new(IpAddr::V4(*ip), *port)]),
            Address::Ipv6(ip, port) => {
                if self.reject_ipv6_literal {
                    return Err(ProxyError::Protocol(format!(
                        "freedom outbound '{}' rejected literal IPv6 destination [{}]:{}",
                        self.tag, ip, port
                    )));
                }
                Ok(vec![SocketAddr::new(IpAddr::V6(*ip), *port)])
            }
            Address::Domain(name, _) => {
                let addrs = blackwire_app::dns::DestinationResolver::new(self.dns.as_deref())
                    .resolve_all(dest)
                    .await?;
                self.filter_resolved_addrs(name, addrs)
            }
        }
    }

    fn filter_resolved_addrs(
        &self,
        name: &str,
        mut addrs: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, ProxyError> {
        match self.ip_strategy {
            FreedomIpStrategy::Auto
            | FreedomIpStrategy::UseIp
            | FreedomIpStrategy::PreferIpv4
            | FreedomIpStrategy::PreferIpv6 => {}
            FreedomIpStrategy::UseIpv4 => addrs.retain(SocketAddr::is_ipv4),
            FreedomIpStrategy::UseIpv6 => addrs.retain(SocketAddr::is_ipv6),
        }
        if addrs.is_empty() {
            let reason = match self.ip_strategy {
                FreedomIpStrategy::UseIpv4 => "no IPv4 records returned",
                FreedomIpStrategy::UseIpv6 => "no IPv6 records returned",
                FreedomIpStrategy::Auto
                | FreedomIpStrategy::UseIp
                | FreedomIpStrategy::PreferIpv4
                | FreedomIpStrategy::PreferIpv6 => "no records returned",
            };
            Err(ProxyError::DnsResolutionFailed(format!("{name}: {reason}")))
        } else {
            Ok(addrs)
        }
    }

    fn ordered_addrs(&self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let prefer_ipv6 = matches!(
            self.ip_strategy,
            FreedomIpStrategy::PreferIpv6 | FreedomIpStrategy::UseIpv6
        );
        interleave_address_families(addrs, prefer_ipv6)
    }

    async fn connect_resolved(
        &self,
        dest: &Address,
        addr: SocketAddr,
    ) -> Result<BoxedStream, ProxyError> {
        if self.deny_loopback && addr.ip().is_loopback() {
            return Err(ProxyError::Protocol(format!(
                "freedom outbound '{}' rejected loopback destination {}",
                self.tag, addr
            )));
        }

        debug!(dest = %dest, resolved = %addr, "freedom: connecting");

        if let Some(pool) = &self.pool {
            let dest_pool = pool.get_or_create(addr);

            // Record this connection, get current adaptive capacity tier.
            let (cap, hotness) =
                dest_pool.record_and_cap(pool.max_per_dest, pool.min_hotness_for_pool);
            metrics::gauge!(
                "freedom_pool_capacity",
                "outbound" => pool.tag.clone()
            )
            .set(cap as f64);
            metrics::gauge!(
                "freedom_pool_hotness",
                "outbound" => pool.tag.clone()
            )
            .set(hotness as f64);

            let (taken, stale) = dest_pool.try_take(pool.idle_ttl);

            // Stale pops held a reservation in global_idle; release them.
            if stale > 0 {
                pool.global_idle.fetch_sub(stale as i64, Ordering::Relaxed);
                metrics::counter!(
                    "freedom_pool_stales_total",
                    "outbound" => pool.tag.clone()
                )
                .increment(stale as u64);
            }

            // Trigger background refill regardless of hit/miss.
            Arc::clone(&dest_pool).replenish(Arc::clone(pool));

            if let Some((stream, age)) = taken {
                // The socket was a real idle slot counted in global_idle; decrement
                // now that it has left the pool.
                pool.global_idle.fetch_sub(1, Ordering::Relaxed);
                metrics::histogram!(
                    "freedom_pool_idle_age_seconds",
                    "outbound" => pool.tag.clone()
                )
                .record(age.as_secs_f64());
                metrics::counter!(
                    "freedom_pool_leases_total",
                    "outbound" => pool.tag.clone()
                )
                .increment(1);
                return Ok(Box::new(PooledStream::with_pool_metadata(
                    stream,
                    pool.tag.clone(),
                    addr,
                )));
            }
            metrics::counter!(
                "freedom_pool_misses_total",
                "outbound" => pool.tag.clone()
            )
            .increment(1);
        }

        // Cold path: dial a fresh connection (pool disabled or miss).
        let stream = tcp_connect(addr).await?;
        Ok(Box::new(stream))
    }

    async fn connect_happy_eyeballs(
        &self,
        dest: &Address,
        addrs: Vec<SocketAddr>,
    ) -> Result<BoxedStream, ProxyError> {
        let started = tokio::time::Instant::now();
        let attempts =
            stream::iter(addrs.into_iter().enumerate()).map(|(index, addr)| async move {
                if index != 0 {
                    let delay = HAPPY_EYEBALLS_DELAY.saturating_mul(index as u32);
                    tokio::time::sleep_until(started + delay).await;
                }
                self.connect_resolved(dest, addr).await
            });
        let mut attempts = attempts.buffer_unordered(HAPPY_EYEBALLS_MAX_CONCURRENT);
        let mut last_err = None;

        while let Some(result) = attempts.next().await {
            match result {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ProxyError::Transport("TCP connect failed: address resolved to no endpoints".into())
        }))
    }

    async fn udp_roundtrip_resolved(
        &self,
        dest: &Address,
        addr: SocketAddr,
        payload: Bytes,
    ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
        debug!(dest = %dest, resolved = %addr, "freedom: UDP send");
        let bind_addr = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = udp_bind(bind_addr).await?;
        socket
            .send_to(payload.as_ref(), addr)
            .await
            .map_err(ProxyError::Io)?;

        let mut buf = vec![0u8; 65535];
        let reply = tokio::time::timeout(UDP_ROUNDTRIP_TIMEOUT, socket.recv_from(&mut buf)).await;
        match reply {
            Err(_) => Ok(None),
            Ok(Err(e)) => Err(ProxyError::Io(e)),
            Ok(Ok((n, source))) => Ok(Some(UdpOutboundResponse {
                source: Address::from(source),
                data: Bytes::copy_from_slice(&buf[..n]),
            })),
        }
    }
}

#[async_trait]
impl OutboundHandler for FreedomOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect(&self, _ctx: &Context, dest: &Address) -> Result<BoxedStream, ProxyError> {
        let addrs = self.ordered_addrs(self.resolve_all(dest).await?);
        if addrs.len() > 1 {
            return self.connect_happy_eyeballs(dest, addrs).await;
        }

        let mut last_err = None;

        for addr in addrs {
            match self.connect_resolved(dest, addr).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ProxyError::Transport("TCP connect failed: address resolved to no endpoints".into())
        }))
    }

    async fn connect_with_early_payload(
        &self,
        ctx: &Context,
        dest: &Address,
        _early_payload: Option<&[u8]>,
    ) -> Result<OutboundConnectResult, ProxyError> {
        // Leave early bytes in the dispatcher path so pooled Freedom sockets
        // still get first-use stale-socket retry protection.
        Ok(OutboundConnectResult::stream(
            self.connect(ctx, dest).await?,
        ))
    }

    async fn open_udp_session(
        &self,
        _ctx: &Context,
        dest: &Address,
    ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        let addrs = self.ordered_addrs(self.resolve_all(dest).await?);
        let mut last_error = None;
        for remote in addrs {
            let result = async {
                if self.deny_loopback && remote.ip().is_loopback() {
                    return Err(ProxyError::Protocol(format!(
                        "freedom outbound '{}' rejected loopback destination {remote}",
                        self.tag
                    )));
                }
                let bind = if remote.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                let socket = udp_bind(bind).await?;
                // Connected UDP preserves a stable source port and filters
                // replies from peers outside this destination-bound flow.
                socket.connect(remote).await?;
                Ok::<_, ProxyError>(
                    Arc::new(FreedomUdpSession { socket, remote }) as Arc<dyn UdpOutboundSession>
                )
            }
            .await;
            match result {
                Ok(session) => return Ok(Some(session)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            ProxyError::Transport("UDP session resolved to no endpoints".into())
        }))
    }

    async fn udp_roundtrip(
        &self,
        _ctx: &Context,
        dest: &Address,
        payload: Bytes,
    ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
        let addrs = self.ordered_addrs(self.resolve_all(dest).await?);
        let mut last_err = None;

        for addr in addrs {
            match self
                .udp_roundtrip_resolved(dest, addr, payload.clone())
                .await
            {
                Ok(response) => return Ok(response),
                Err(err) => last_err = Some(err),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ProxyError::Transport("UDP send failed: address resolved to no endpoints".into())
        }))
    }
}

fn interleave_address_families(addrs: Vec<SocketAddr>, prefer_ipv6: bool) -> Vec<SocketAddr> {
    let mut ipv4 = VecDeque::new();
    let mut ipv6 = VecDeque::new();
    for addr in addrs {
        if addr.is_ipv6() {
            ipv6.push_back(addr);
        } else {
            ipv4.push_back(addr);
        }
    }

    let mut ordered = Vec::with_capacity(ipv4.len() + ipv6.len());
    while !ipv4.is_empty() || !ipv6.is_empty() {
        if prefer_ipv6 {
            ordered.extend(ipv6.pop_front());
            ordered.extend(ipv4.pop_front());
        } else {
            ordered.extend(ipv4.pop_front());
            ordered.extend(ipv6.pop_front());
        }
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn persistent_udp_rejects_loopback_and_ipv6_policy_before_binding() {
        let loopback = FreedomOutbound::new("direct").with_deny_loopback(true);
        assert!(matches!(
            loopback
                .open_udp_session(&Context::default(), &Address::Ipv4(Ipv4Addr::LOCALHOST, 53))
                .await,
            Err(ProxyError::Protocol(_))
        ));
        let ipv6 = FreedomOutbound::new("direct").with_reject_ipv6_literal(true);
        assert!(matches!(
            ipv6.open_udp_session(&Context::default(), &Address::Ipv6(Ipv6Addr::LOCALHOST, 53))
                .await,
            Err(ProxyError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn persistent_udp_filters_foreign_peer_and_preserves_empty_datagrams() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let foreign = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = peer.local_addr().unwrap();
        let session = FreedomOutbound::new("direct")
            .open_udp_session(&Context::default(), &Address::from(address))
            .await
            .unwrap()
            .unwrap();
        session.send(Bytes::new()).await.unwrap();
        let mut buf = [0; 32];
        let (n, source) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        foreign.send_to(b"foreign", source).await.unwrap();
        peer.send_to(b"valid", source).await.unwrap();
        let response = tokio::time::timeout(Duration::from_secs(1), session.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.source, Address::from(address));
        assert_eq!(response.data.as_ref(), b"valid");
        peer.send_to(b"", source).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), session.recv())
            .await
            .unwrap()
            .unwrap()
            .data
            .is_empty());
    }

    #[tokio::test]
    async fn deny_loopback_rejects_loopback_destinations_before_dialing() {
        let outbound = FreedomOutbound::new("direct").with_deny_loopback(true);
        let dest = Address::Ipv4(Ipv4Addr::LOCALHOST, 62789);
        let result = outbound.connect(&Context::default(), &dest).await;

        match result {
            Ok(_) => panic!("loopback destination should be rejected"),
            Err(err) => match err {
                ProxyError::Protocol(message) => {
                    assert!(message.contains("rejected loopback destination"));
                }
                other => panic!("unexpected error: {other:?}"),
            },
        }
    }

    #[test]
    fn use_ipv4_filters_resolved_domain_addresses() {
        let outbound = FreedomOutbound::new("direct").with_ip_strategy(FreedomIpStrategy::UseIpv4);
        let addrs = vec![
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 443),
        ];

        let filtered = outbound
            .filter_resolved_addrs("example.com", addrs)
            .unwrap();

        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].is_ipv4());
    }

    #[test]
    fn prefer_ipv6_orders_addresses_without_filtering() {
        let outbound =
            FreedomOutbound::new("direct").with_ip_strategy(FreedomIpStrategy::PreferIpv6);
        let addrs = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 443),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        ];

        let filtered = outbound
            .filter_resolved_addrs("example.com", addrs)
            .unwrap();
        let ordered = outbound.ordered_addrs(filtered);

        assert_eq!(ordered.len(), 2);
        assert!(ordered[0].is_ipv6());
        assert!(ordered[1].is_ipv4());
    }

    #[test]
    fn happy_eyeballs_interleaves_each_address_family() {
        let v4_first = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 443);
        let v4_second = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)), 443);
        let v6_first = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        let v6_second = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443);

        assert_eq!(
            interleave_address_families(vec![v4_first, v4_second, v6_first, v6_second], false,),
            vec![v4_first, v6_first, v4_second, v6_second]
        );
        assert_eq!(
            interleave_address_families(vec![v4_first, v4_second, v6_first, v6_second], true,),
            vec![v6_first, v4_first, v6_second, v4_second]
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_reaches_later_same_family_address() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let reachable = listener.local_addr().unwrap();
        let unused_listener_one = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let unused_one = unused_listener_one.local_addr().unwrap();
        let unused_listener_two = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let unused_two = unused_listener_two.local_addr().unwrap();
        drop(unused_listener_one);
        drop(unused_listener_two);
        let outbound = FreedomOutbound::new("direct");
        let dest = Address::Domain("example.test".into(), reachable.port());

        let connected = outbound
            .connect_happy_eyeballs(&dest, vec![unused_one, unused_two, reachable])
            .await
            .expect("a later address should be attempted");
        drop(connected);
        let _ = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .expect("listener should receive the winning connection")
            .unwrap();
    }

    #[tokio::test]
    async fn reject_ipv6_literal_fails_before_dialing() {
        let outbound = FreedomOutbound::new("direct").with_reject_ipv6_literal(true);
        let dest = Address::Ipv6(Ipv6Addr::LOCALHOST, 443);
        let result = outbound.resolve_all(&dest).await;

        match result {
            Ok(_) => panic!("literal IPv6 destination should be rejected"),
            Err(ProxyError::Protocol(message)) => {
                assert!(message.contains("rejected literal IPv6 destination"));
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
}
