//! Dispatcher: the connection between inbounds and outbounds.
//!
//! After an inbound handler decodes a connection's destination address, it
//! hands the connection to the dispatcher. The dispatcher:
//!
//!   1. Asks the router which outbound to use.
//!   2. Calls `OutboundHandler::connect()` to open a connection to the destination.
//!   3. Relays bytes bidirectionally between the inbound and outbound connections.
//!   4. Records statistics (bytes transferred, connection duration).
//!
//! # The relay loop
//!
//! The default relay is implemented by the app relay helper. The legacy
//! userspace path runs two pooled copy loops:
//!   - Inbound → Outbound: read from the client, write to the server
//!   - Outbound → Inbound: read from the server, write to the client
//!
//! Relay Engine v2 can instead drive both directions from one future with
//! growable ring buffers. Both userspace engines run until either side closes
//! the connection or an error occurs.
//!
//! # Linux splice(2)
//!
//! On Linux, raw TCP-to-TCP relays may use `splice(2)`, which moves bytes through
//! kernel pipes without copying them into userspace. Non-Linux builds, non-raw
//! streams, and splice fallbacks use the configured userspace relay engine.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use blackwire_connmgr::{global_manager, CloseReason, Protocol, RelayPath, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

macro_rules! relay_log {
    ($profile:expr, $($args:tt)*) => {
        let _ = $profile;
        debug!($($args)*);
    };
}

/// DNS resolution budget for routing decisions (IPOnDemand / IPIfNonMatch).
///
/// Slow DNS during routing would stall the entire connection dispatch, so we cap
/// the budget well below the connection handshake timeout.
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time Fast Profile waits for client bytes before validating a pooled socket.
///
/// The first-use guard needs client bytes so it can retry with a fresh dial if
/// a pooled socket is stale. Server-first protocols do not send client bytes
/// immediately, so this guard must be bounded to avoid blocking the relay.
const POOLED_FIRST_WRITE_GUARD_TIMEOUT: Duration = Duration::from_millis(1);
const POOLED_FIRST_WRITE_GUARD_BUF_SIZE: usize = 2048;
const LIVE_TRAFFIC_FLUSH_BYTES: u64 = 64 * 1024;

use std::collections::HashMap;

use blackwire_common::{
    relay::RelayTrafficRecorder, tcp_connect, Address, BoxedStream, PooledStream, PrependedStream,
    ProxyError,
};
use blackwire_config::schema::{
    FastConfig, FastLinuxConfig, FastRelayConfig, FastSplicePolicy, FirstPacketBoostConfig,
    ProfileMode, SniffingConfig, VisionConfig,
};
use smallvec::SmallVec;
use tokio::net::TcpStream;

use crate::context::Context;
use crate::dns::DnsModule;
use crate::features::{OutboundHandler, UdpOutboundResponse, UdpOutboundSession};
use crate::metrics::{
    record_connection_accepted, record_connection_closed, record_connection_plan_selected,
    record_dns, record_dns_prefetch, record_early_payload, record_early_payload_written,
    record_first_byte_latency, record_first_packet_boost, record_handshake_kick,
    record_outbound_connect, record_relay_error, record_route,
};
use crate::router::{normalize_routing_domain_strategy, Router, RoutingDomainStrategy};
use crate::runtime_stats;
use crate::user_bandwidth::{shape_stream_writes_for_user, wait_for_user_write_budget};

struct RoutedOutboundConnectResult {
    connect: crate::features::OutboundConnectResult,
    outbound_tag: Arc<str>,
}

struct BufferedTrafficRecorder {
    inbound_tag: Arc<str>,
    user: Option<Arc<str>>,
    pending_up: AtomicU64,
    pending_down: AtomicU64,
    saw_live_traffic: AtomicBool,
}

impl BufferedTrafficRecorder {
    fn new(inbound_tag: Arc<str>, user: Option<Arc<str>>) -> Self {
        Self {
            inbound_tag,
            user,
            pending_up: AtomicU64::new(0),
            pending_down: AtomicU64::new(0),
            saw_live_traffic: AtomicBool::new(false),
        }
    }

    fn record(&self, up: u64, down: u64) {
        if up == 0 && down == 0 {
            return;
        }
        self.saw_live_traffic.store(true, Ordering::Relaxed);

        let pending_up = if up > 0 {
            self.pending_up.fetch_add(up, Ordering::Relaxed) + up
        } else {
            self.pending_up.load(Ordering::Relaxed)
        };
        let pending_down = if down > 0 {
            self.pending_down.fetch_add(down, Ordering::Relaxed) + down
        } else {
            self.pending_down.load(Ordering::Relaxed)
        };

        if pending_up.saturating_add(pending_down) >= LIVE_TRAFFIC_FLUSH_BYTES {
            self.flush();
        }
    }

    fn flush(&self) {
        let up = self.pending_up.swap(0, Ordering::Relaxed);
        let down = self.pending_down.swap(0, Ordering::Relaxed);
        if up > 0 || down > 0 {
            runtime_stats::record_relay_traffic(
                self.inbound_tag.as_ref(),
                self.user.as_deref(),
                up,
                down,
            );
        }
    }

    fn saw_live_traffic(&self) -> bool {
        self.saw_live_traffic.load(Ordering::Relaxed)
    }
}

/// A routed UDP target, after FakeIP restoration and shared route selection.
/// Consumers may reuse a session only while destination and handler identity
/// remain unchanged. Selection itself does not open an association or send data.
pub struct UdpOutboundRoute {
    /// Connection metadata used when opening the outbound.
    pub context: Context,
    /// Resolved target address for this route.
    pub destination: Address,
    /// Tag of the selected outbound.
    pub outbound_tag: Arc<str>,
    /// Selected outbound handler retained for this route.
    pub handler: Arc<dyn OutboundHandler>,
}

impl UdpOutboundRoute {
    /// Open a persistent UDP session for the selected route.
    pub async fn open_session(&self) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        let started = Instant::now();
        let result = tokio::time::timeout(
            OUTBOUND_CONNECT_TIMEOUT,
            self.handler
                .open_udp_session(&self.context, &self.destination),
        )
        .await
        .map_err(|_| ProxyError::Timeout)
        .and_then(|result| result);
        if !matches!(&result, Ok(None)) {
            record_outbound_connect(
                &self.context.inbound_tag,
                &self.outbound_tag,
                started.elapsed(),
            );
        }
        result
    }

    /// Send one UDP packet and receive its response through this route.
    pub async fn roundtrip(
        &self,
        payload: bytes::Bytes,
    ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
        let started = Instant::now();
        let result = tokio::time::timeout(OUTBOUND_CONNECT_TIMEOUT,
            self.handler.udp_roundtrip(&self.context, &self.destination, payload)).await
            .map_err(|_| ProxyError::Timeout).and_then(|result| result)
            .map_err(|error| {
                warn!(outbound = %self.outbound_tag, dest = %self.destination, %error, "UDP outbound failed");
                error
            });
        record_outbound_connect(
            &self.context.inbound_tag,
            &self.outbound_tag,
            started.elapsed(),
        );
        result
    }

    /// Return whether both routes use the same destination and handler.
    pub fn same_target(&self, other: &Self) -> bool {
        self.destination == other.destination
            && self.outbound_tag == other.outbound_tag
            && Arc::ptr_eq(&self.handler, &other.handler)
    }
}

/// The dispatcher connects inbounds to outbounds by consulting the router
/// and relaying bytes.
#[async_trait]
pub trait Dispatcher: Send + Sync + 'static {
    /// Dispatch a connection to the appropriate outbound.
    ///
    /// # Arguments
    /// * `ctx` — connection context (inbound tag, user, source address)
    /// * `dest` — the destination the client wants to reach
    /// * `inbound_stream` — the byte stream from the inbound side
    async fn dispatch(
        &self,
        ctx: Context,
        dest: Address,
        inbound_stream: BoxedStream,
    ) -> Result<(), ProxyError>;

    /// Dispatch with bytes already read past the inbound handshake.
    async fn dispatch_with_early_payload(
        &self,
        ctx: Context,
        dest: Address,
        inbound_stream: BoxedStream,
        early_payload: Option<Vec<u8>>,
    ) -> Result<(), ProxyError> {
        let inbound_stream = match early_payload {
            Some(payload) if !payload.is_empty() => {
                Box::new(PrependedStream::new(inbound_stream, payload)) as BoxedStream
            }
            _ => inbound_stream,
        };
        self.dispatch(ctx, dest, inbound_stream).await
    }

    /// Route and open an outbound stream without relaying (Mux.Cool sub-connections).
    async fn connect_outbound(
        &self,
        ctx: &Context,
        dest: &Address,
    ) -> Result<BoxedStream, ProxyError>;

    /// Prepare shared UDP routing for a session-capable consumer. Custom
    /// dispatchers may return `None` to keep their existing datagram behavior.
    async fn prepare_udp_route(
        &self,
        _ctx: Context,
        _dest: Address,
    ) -> Result<Option<UdpOutboundRoute>, ProxyError> {
        Ok(None)
    }

    /// Payload-aware route preparation; default preserves custom dispatchers.
    async fn prepare_udp_route_with_payload(
        &self,
        ctx: Context,
        dest: Address,
        _payload: &[u8],
    ) -> Result<Option<UdpOutboundRoute>, ProxyError> {
        self.prepare_udp_route(ctx, dest).await
    }

    /// Route one UDP datagram through the selected outbound and wait for one reply.
    async fn dispatch_udp_datagram(
        &self,
        ctx: Context,
        dest: Address,
        payload: bytes::Bytes,
    ) -> Result<Option<UdpOutboundResponse>, ProxyError>;
}

/// The standard dispatcher implementation.
///
/// Uses the router to pick an outbound, then relays bytes between
/// the inbound and outbound connections.
pub struct DefaultDispatcher {
    router: Arc<dyn Router>,
    outbounds: std::collections::HashMap<String, Arc<dyn OutboundHandler>>,
    dns: Option<Arc<DnsModule>>,
    sniffing: Arc<ArcSwap<HashMap<String, Arc<SniffingConfig>>>>,
    /// Operating profile for relay and splice policy selection.
    profile: ProfileMode,
    splice_policy: FastSplicePolicy,
    relay_policy: FastRelayConfig,
    linux_policy: FastLinuxConfig,
    vision_policy: VisionConfig,
    first_packet_boost: FirstPacketBoostConfig,
    connection_plans: Arc<HashMap<String, Arc<str>>>,
}

fn splice_policy_for_profile(profile: ProfileMode, fast: Option<&FastConfig>) -> FastSplicePolicy {
    if profile == ProfileMode::Fast {
        fast.map(|f| f.splice).unwrap_or_default()
    } else {
        FastSplicePolicy::Adaptive
    }
}

fn relay_policy_for_profile(profile: ProfileMode, fast: Option<&FastConfig>) -> FastRelayConfig {
    if profile == ProfileMode::Fast {
        fast.map(|f| f.relay)
            .unwrap_or_else(|| FastConfig::default().relay)
    } else {
        FastRelayConfig::default()
    }
}

fn linux_policy_for_profile(profile: ProfileMode, fast: Option<&FastConfig>) -> FastLinuxConfig {
    if profile == ProfileMode::Fast {
        fast.map(|f| f.linux).unwrap_or_default()
    } else {
        FastLinuxConfig::default()
    }
}

impl DefaultDispatcher {
    /// Create a new dispatcher with the given router and outbounds map.
    ///
    /// # Arguments
    /// * `router` — the routing engine
    /// * `outbounds` — map from outbound tag to outbound handler
    pub fn new(
        router: Arc<dyn Router>,
        outbounds: std::collections::HashMap<String, Arc<dyn OutboundHandler>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            router,
            outbounds,
            dns: None,
            sniffing: Arc::new(ArcSwap::from_pointee(HashMap::new())),
            profile: ProfileMode::default(),
            splice_policy: splice_policy_for_profile(ProfileMode::default(), None),
            relay_policy: relay_policy_for_profile(ProfileMode::default(), None),
            linux_policy: linux_policy_for_profile(ProfileMode::default(), None),
            vision_policy: VisionConfig::default(),
            first_packet_boost: FirstPacketBoostConfig::default(),
            connection_plans: Arc::new(HashMap::new()),
        })
    }

    /// Create a dispatcher with per-inbound sniffing settings (Xray `sniffing`).
    pub fn new_with_sniffing(
        router: Arc<dyn Router>,
        outbounds: std::collections::HashMap<String, Arc<dyn OutboundHandler>>,
        sniffing: Arc<ArcSwap<HashMap<String, Arc<SniffingConfig>>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            router,
            outbounds,
            dns: None,
            sniffing,
            profile: ProfileMode::default(),
            splice_policy: splice_policy_for_profile(ProfileMode::default(), None),
            relay_policy: relay_policy_for_profile(ProfileMode::default(), None),
            linux_policy: linux_policy_for_profile(ProfileMode::default(), None),
            vision_policy: VisionConfig::default(),
            first_packet_boost: FirstPacketBoostConfig::default(),
            connection_plans: Arc::new(HashMap::new()),
        })
    }

    /// Create a dispatcher with DNS/FakeIP support.
    ///
    /// If a destination IP is in the configured FakeIP pool, the dispatcher
    /// restores the original domain before routing and outbound connection.
    pub fn new_with_dns(
        router: Arc<dyn Router>,
        outbounds: std::collections::HashMap<String, Arc<dyn OutboundHandler>>,
        dns: Arc<DnsModule>,
    ) -> Arc<Self> {
        Arc::new(Self {
            router,
            outbounds,
            dns: Some(dns),
            sniffing: Arc::new(ArcSwap::from_pointee(HashMap::new())),
            profile: ProfileMode::default(),
            splice_policy: splice_policy_for_profile(ProfileMode::default(), None),
            relay_policy: relay_policy_for_profile(ProfileMode::default(), None),
            linux_policy: linux_policy_for_profile(ProfileMode::default(), None),
            vision_policy: VisionConfig::default(),
            first_packet_boost: FirstPacketBoostConfig::default(),
            connection_plans: Arc::new(HashMap::new()),
        })
    }

    /// Dispatcher with DNS and sniffing.
    pub fn new_with_dns_and_sniffing(
        router: Arc<dyn Router>,
        outbounds: std::collections::HashMap<String, Arc<dyn OutboundHandler>>,
        dns: Arc<DnsModule>,
        sniffing: Arc<ArcSwap<HashMap<String, Arc<SniffingConfig>>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            router,
            outbounds,
            dns: Some(dns),
            sniffing,
            profile: ProfileMode::default(),
            splice_policy: splice_policy_for_profile(ProfileMode::default(), None),
            relay_policy: relay_policy_for_profile(ProfileMode::default(), None),
            linux_policy: linux_policy_for_profile(ProfileMode::default(), None),
            vision_policy: VisionConfig::default(),
            first_packet_boost: FirstPacketBoostConfig::default(),
            connection_plans: Arc::new(HashMap::new()),
        })
    }

    /// Set the operating profile, returning the same `Arc`.
    ///
    /// Call this after construction to apply a non-default profile from config.
    pub fn with_profile(self: Arc<Self>, profile: ProfileMode) -> Arc<Self> {
        self.with_profile_and_fast(profile, None)
    }

    /// Set profile and Fast Profile config together, returning the same `Arc`.
    pub fn with_profile_and_fast(
        self: Arc<Self>,
        profile: ProfileMode,
        fast: Option<&FastConfig>,
    ) -> Arc<Self> {
        self.with_profile_fast_and_vision(profile, fast, None)
    }

    /// Set profile, Fast Profile config, and Vision policy together.
    pub fn with_profile_fast_and_vision(
        self: Arc<Self>,
        profile: ProfileMode,
        fast: Option<&FastConfig>,
        vision: Option<&VisionConfig>,
    ) -> Arc<Self> {
        let splice_policy = splice_policy_for_profile(profile, fast);
        let relay_policy = relay_policy_for_profile(profile, fast);
        let linux_policy = linux_policy_for_profile(profile, fast);
        let vision_policy = vision.copied().unwrap_or_default();
        if self.profile == profile
            && self.splice_policy == splice_policy
            && self.relay_policy == relay_policy
            && self.linux_policy == linux_policy
            && self.vision_policy == vision_policy
        {
            return self;
        }
        // We own the only Arc reference here (just constructed), so unwrap is safe.
        // If multiple references exist, clone the inner value.
        match Arc::try_unwrap(self) {
            Ok(mut inner) => {
                inner.profile = profile;
                inner.splice_policy = splice_policy;
                inner.relay_policy = relay_policy;
                inner.linux_policy = linux_policy;
                inner.vision_policy = vision_policy;
                Arc::new(inner)
            }
            Err(arc) => Arc::new(Self {
                router: Arc::clone(&arc.router),
                outbounds: arc.outbounds.clone(),
                dns: arc.dns.clone(),
                sniffing: Arc::clone(&arc.sniffing),
                profile,
                splice_policy,
                relay_policy,
                linux_policy,
                vision_policy,
                first_packet_boost: arc.first_packet_boost,
                connection_plans: Arc::clone(&arc.connection_plans),
            }),
        }
    }

    /// Set first-packet acceleration policy.
    pub fn with_first_packet_boost(
        self: Arc<Self>,
        first_packet_boost: FirstPacketBoostConfig,
    ) -> Arc<Self> {
        if self.first_packet_boost == first_packet_boost {
            return self;
        }
        match Arc::try_unwrap(self) {
            Ok(mut inner) => {
                inner.first_packet_boost = first_packet_boost;
                Arc::new(inner)
            }
            Err(arc) => Arc::new(Self {
                router: Arc::clone(&arc.router),
                outbounds: arc.outbounds.clone(),
                dns: arc.dns.clone(),
                sniffing: Arc::clone(&arc.sniffing),
                profile: arc.profile,
                splice_policy: arc.splice_policy,
                relay_policy: arc.relay_policy,
                linux_policy: arc.linux_policy,
                vision_policy: arc.vision_policy,
                first_packet_boost,
                connection_plans: Arc::clone(&arc.connection_plans),
            }),
        }
    }

    /// Set compiled connection-plan labels indexed by inbound tag.
    pub fn with_connection_plans(
        self: Arc<Self>,
        plans: Arc<HashMap<String, Arc<str>>>,
    ) -> Arc<Self> {
        match Arc::try_unwrap(self) {
            Ok(mut inner) => {
                inner.connection_plans = plans;
                Arc::new(inner)
            }
            Err(arc) => Arc::new(Self {
                router: Arc::clone(&arc.router),
                outbounds: arc.outbounds.clone(),
                dns: arc.dns.clone(),
                sniffing: Arc::clone(&arc.sniffing),
                profile: arc.profile,
                splice_policy: arc.splice_policy,
                relay_policy: arc.relay_policy,
                linux_policy: arc.linux_policy,
                vision_policy: arc.vision_policy,
                first_packet_boost: arc.first_packet_boost,
                connection_plans: plans,
            }),
        }
    }
}

#[async_trait]
impl Dispatcher for DefaultDispatcher {
    async fn dispatch(
        &self,
        ctx: Context,
        dest: Address,
        inbound_stream: BoxedStream,
    ) -> Result<(), ProxyError> {
        self.dispatch_with_early_payload(ctx, dest, inbound_stream, None)
            .await
    }

    async fn dispatch_with_early_payload(
        &self,
        mut ctx: Context,
        mut dest: Address,
        mut inbound_stream: BoxedStream,
        early_payload: Option<Vec<u8>>,
    ) -> Result<(), ProxyError> {
        ctx.set_target(dest.clone(), blackwire_common::Network::Tcp);
        let sniff_cfg = self.sniffing.load().get(&*ctx.inbound_tag).cloned();
        if let Some(cfg) = sniff_cfg {
            if cfg.enabled {
                let original_dest = dest.clone();
                let mut sniff = match early_payload.as_deref() {
                    Some(payload) if !payload.is_empty() && !cfg.metadata_only => {
                        crate::sniff::analyze_peek(payload, &cfg)
                    }
                    _ => {
                        let (stream, sniff) =
                            crate::sniff::sniff_stream(inbound_stream, &cfg).await?;
                        inbound_stream = stream;
                        sniff
                    }
                };
                // FakeDNS sniffing: metadata-only (no byte peek) — check if dest is a fake IP.
                if sniff.domain.is_none() && cfg.dest_override.iter().any(|p| p == "fakedns") {
                    if let Some(dns) = &self.dns {
                        sniff = crate::sniff::sniff_fakedns(&dest, dns);
                    }
                }
                dest = crate::sniff::apply_dest_override(dest, &sniff, &cfg);
                debug!(
                    inbound = %ctx.inbound_tag,
                    source = ?ctx.source,
                    original_dest = %original_dest,
                    effective_dest = %dest,
                    sniffed_protocol = ?sniff.protocol,
                    sniffed_domain = ?sniff.domain,
                    rewritten = original_dest != dest,
                    "inbound destination sniffed"
                );
                ctx = ctx.with_sniff(sniff.protocol, sniff.domain);
            }
        }

        dest = self.restore_fakeip_destination(&dest).into_owned();
        ctx.set_target(dest.clone(), blackwire_common::Network::Tcp);

        let start = Instant::now();
        let early_payload_len = early_payload.as_ref().map_or(0, Vec::len);
        if early_payload_len > 0 {
            record_early_payload(&ctx.inbound_tag, early_payload_len as u64);
            if self.first_packet_boost.enabled && self.first_packet_boost.send_early_payload {
                record_first_packet_boost("early_payload");
            }
        }
        let outbound = match self
            .connect_outbound_result(&ctx, &dest, early_payload.as_deref())
            .await
        {
            Ok(outbound) => outbound,
            Err(e) => {
                let _ = inbound_stream.shutdown().await;
                let elapsed = start.elapsed();
                metrics::counter!(
                    "proxy_relay_first_byte_failures_total",
                    "inbound" => ctx.inbound_tag.clone()
                )
                .increment(1);
                record_relay_error(&ctx.inbound_tag);
                record_connection_closed(&ctx.inbound_tag, 0, 0, elapsed);
                return Err(e);
            }
        };
        if outbound.connect.wrote_early_payload {
            record_handshake_kick(&ctx.inbound_tag, "upstream", "written");
        } else if let Some(payload) = early_payload {
            if !payload.is_empty() {
                inbound_stream = Box::new(PrependedStream::new(inbound_stream, payload));
            }
        }
        let prewritten_early_up = if outbound.connect.wrote_early_payload {
            early_payload_len as u64
        } else {
            0
        };
        let outbound_stream = match outbound.connect.returned_early_response {
            Some(response) if !response.is_empty() => {
                Box::new(PrependedStream::new(outbound.connect.stream, response)) as BoxedStream
            }
            _ => outbound.connect.stream,
        };
        let upload_user = ctx.user.as_ref().map(Arc::clone);
        let (inbound_stream, outbound_stream, prewritten_up) = self
            .guard_pooled_first_write(&ctx, &dest, inbound_stream, outbound_stream)
            .await?;
        let inbound_stream = shape_stream_writes_for_user(
            inbound_stream,
            ctx.user.as_ref(),
            crate::UserBandwidthDirection::Download,
        );
        let outbound_stream = shape_stream_writes_for_user(
            outbound_stream,
            ctx.user.as_ref(),
            crate::UserBandwidthDirection::Upload,
        );

        relay_log!(self.profile, dest = %dest, inbound = %ctx.inbound_tag, "relay started");
        let protocol = ctx
            .sniffed_protocol
            .as_deref()
            .map(Protocol::from)
            .unwrap_or(Protocol::Tcp);
        let conn = global_manager().track(
            Arc::clone(&ctx.inbound_tag),
            Arc::clone(&outbound.outbound_tag),
            ctx.user.as_ref().map(Arc::clone),
            protocol,
            Transport::Tcp,
            RelayPath::Adaptive,
        );
        let connection_id = conn.id();
        debug!(
            connection_id,
            inbound = %ctx.inbound_tag,
            outbound = %outbound.outbound_tag,
            dest = %dest,
            protocol = ?protocol,
            "relay connection tracked"
        );
        let cancel = conn.cancellation_token();

        // Relay bytes bidirectionally until either side closes.
        //
        // The relay helper may use Linux splice(2) for raw TCP-to-TCP streams and
        // falls back to the configured userspace relay engine for other stream types.
        //
        // Both paths relay both directions:
        //   inbound → outbound (client sending data to the server)
        //   outbound → inbound (server sending data back to the client)
        //
        // It returns the total bytes sent in each direction when finished.
        let buffered_traffic = Arc::new(BufferedTrafficRecorder::new(
            Arc::clone(&ctx.inbound_tag),
            ctx.user.as_ref().map(Arc::clone),
        ));
        let traffic_buffer = Arc::clone(&buffered_traffic);
        let traffic_recorder = RelayTrafficRecorder::new(move |up, down| {
            traffic_buffer.record(up, down);
        });
        let prewritten_up = prewritten_up + prewritten_early_up;
        if prewritten_up > 0 {
            wait_for_user_write_budget(
                upload_user.as_deref(),
                crate::UserBandwidthDirection::Upload,
                prewritten_up as usize,
            )
            .await;
        }

        let relay = crate::relay::relay_bidirectional_with_policies_and_recorder(
            inbound_stream,
            outbound_stream,
            self.splice_policy,
            self.relay_policy,
            self.linux_policy,
            self.vision_policy,
            Some(traffic_recorder),
        );
        tokio::pin!(relay);
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ProxyError::Transport("connection closed by manager".into())),
            result = &mut relay => result
                .map(|(up, down)| (up + prewritten_up, down))
                .map_err(ProxyError::Io),
        };

        let elapsed = start.elapsed();
        let close_reason = if cancel.is_cancelled() {
            CloseReason::ClosedById
        } else if result.is_ok() {
            CloseReason::Completed
        } else {
            CloseReason::Error
        };

        match &result {
            Ok((up, down)) => {
                relay_log!(
                    self.profile,
                    connection_id,
                    dest = %dest,
                    inbound = %ctx.inbound_tag,
                    uplink_bytes = up,
                    downlink_bytes = down,
                    duration_ms = elapsed.as_millis(),
                    "relay finished"
                );
            }
            Err(e) => {
                metrics::counter!(
                    "proxy_relay_first_byte_failures_total",
                    "inbound" => ctx.inbound_tag.clone()
                )
                .increment(1);
                debug!(
                    connection_id,
                    dest = %dest,
                    inbound = %ctx.inbound_tag,
                    outbound = %outbound.outbound_tag,
                    duration_ms = elapsed.as_millis(),
                    error = %e,
                    "relay error"
                );
                record_relay_error(&ctx.inbound_tag);
            }
        }

        let (rx_bytes, tx_bytes) = result.unwrap_or((0, 0));
        conn.finish(rx_bytes, tx_bytes, close_reason);
        record_connection_closed(&ctx.inbound_tag, rx_bytes, tx_bytes, elapsed);
        if buffered_traffic.saw_live_traffic() {
            buffered_traffic.flush();
            if prewritten_up > 0 {
                runtime_stats::record_relay_traffic(
                    &ctx.inbound_tag,
                    ctx.user.as_deref(),
                    prewritten_up,
                    0,
                );
            }
        } else {
            runtime_stats::record_relay_traffic(
                &ctx.inbound_tag,
                ctx.user.as_deref(),
                rx_bytes,
                tx_bytes,
            );
        }

        Ok(())
    }

    async fn connect_outbound(
        &self,
        ctx: &Context,
        dest: &Address,
    ) -> Result<BoxedStream, ProxyError> {
        DefaultDispatcher::connect_outbound(self, ctx, dest).await
    }

    async fn prepare_udp_route(
        &self,
        ctx: Context,
        dest: Address,
    ) -> Result<Option<UdpOutboundRoute>, ProxyError> {
        self.route_udp(ctx, dest).await.map(Some)
    }

    async fn prepare_udp_route_with_payload(
        &self,
        ctx: Context,
        dest: Address,
        payload: &[u8],
    ) -> Result<Option<UdpOutboundRoute>, ProxyError> {
        self.route_udp_with_payload(ctx, dest, payload)
            .await
            .map(Some)
    }

    async fn dispatch_udp_datagram(
        &self,
        ctx: Context,
        dest: Address,
        payload: bytes::Bytes,
    ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
        DefaultDispatcher::dispatch_udp_datagram(self, ctx, dest, payload).await
    }
}

impl DefaultDispatcher {
    async fn guard_pooled_first_write(
        &self,
        ctx: &Context,
        dest: &Address,
        mut inbound_stream: BoxedStream,
        outbound_stream: BoxedStream,
    ) -> Result<(BoxedStream, BoxedStream, u64), ProxyError> {
        let inbound_tag: &str = &ctx.inbound_tag;
        if self.profile != ProfileMode::Fast
            || !(*outbound_stream).as_any().is::<PooledStream<TcpStream>>()
        {
            return Ok((inbound_stream, outbound_stream, 0));
        }

        let any = outbound_stream.into_any();
        let pooled = any
            .downcast::<PooledStream<TcpStream>>()
            .expect("stream type checked as PooledStream<TcpStream> before downcast");
        let (mut outbound, pool_tag, peer_addr) = pooled.into_metadata_parts();
        let pool_label = pool_tag.as_deref().unwrap_or("unknown");

        // Keep this small to avoid a per-connection heap allocation here.
        let mut first = [0u8; POOLED_FIRST_WRITE_GUARD_BUF_SIZE];
        let n = match tokio::time::timeout(
            POOLED_FIRST_WRITE_GUARD_TIMEOUT,
            inbound_stream.read(&mut first),
        )
        .await
        {
            Ok(read) => read.map_err(ProxyError::Io)?,
            Err(_) => {
                metrics::counter!(
                    "freedom_pool_first_use_guard_skipped_total",
                    "inbound" => inbound_tag.to_owned(),
                    "outbound" => pool_label.to_owned(),
                    "reason" => "client_first_timeout"
                )
                .increment(1);
                return Ok((inbound_stream, Box::new(outbound), 0));
            }
        };
        if n == 0 {
            return Ok((inbound_stream, Box::new(outbound), 0));
        }

        if outbound.write_all(&first[..n]).await.is_err() {
            metrics::counter!(
                "freedom_pool_first_use_retries_total",
                "inbound" => inbound_tag.to_owned(),
                "outbound" => pool_label.to_owned()
            )
            .increment(1);

            let fresh_result: Result<BoxedStream, ProxyError> = if let Some(addr) = peer_addr {
                match tcp_connect(addr).await {
                    Ok(stream) => Ok(Box::new(stream)),
                    Err(e) => Err(e),
                }
            } else {
                self.connect_outbound(ctx, dest).await
            };

            let mut fresh = match fresh_result {
                Ok(stream) => stream,
                Err(e) => {
                    metrics::counter!(
                        "freedom_pool_fresh_retry_failures_total",
                        "inbound" => inbound_tag.to_owned(),
                        "outbound" => pool_label.to_owned()
                    )
                    .increment(1);
                    return Err(e);
                }
            };

            match fresh.write_all(&first[..n]).await {
                Ok(()) => {
                    metrics::counter!(
                        "freedom_pool_fresh_retry_success_total",
                        "inbound" => inbound_tag.to_owned(),
                        "outbound" => pool_label.to_owned()
                    )
                    .increment(1);
                    return Ok((inbound_stream, fresh, n as u64));
                }
                Err(e) => {
                    metrics::counter!(
                        "freedom_pool_fresh_retry_failures_total",
                        "inbound" => inbound_tag.to_owned(),
                        "outbound" => pool_label.to_owned()
                    )
                    .increment(1);
                    return Err(ProxyError::Io(e));
                }
            };
        }

        metrics::counter!(
            "freedom_pool_hits_total",
            "outbound" => pool_label.to_owned()
        )
        .increment(1);

        Ok((inbound_stream, Box::new(outbound), n as u64))
    }

    /// Route and dial the destination without starting a relay loop.
    pub async fn connect_outbound(
        &self,
        ctx: &Context,
        dest: &Address,
    ) -> Result<BoxedStream, ProxyError> {
        Ok(self
            .connect_outbound_result(ctx, dest, None)
            .await?
            .connect
            .stream)
    }

    async fn route_udp_with_payload(
        &self,
        mut ctx: Context,
        mut dest: Address,
        payload: &[u8],
    ) -> Result<UdpOutboundRoute, ProxyError> {
        ctx.set_target(dest.clone(), blackwire_common::Network::Udp);
        let settings = self.sniffing.load().get(&*ctx.inbound_tag).cloned();
        if let Some(settings) = settings {
            let mut sniff = crate::sniff::analyze_datagram(payload, &settings);
            if sniff.protocol.is_none()
                && settings.enabled
                && !settings.metadata_only
                && settings
                    .dest_override
                    .iter()
                    .any(|protocol| protocol == "quic")
                && ctx.sniffed_protocol.as_deref() == Some("quic")
            {
                sniff = crate::sniff::SniffResult {
                    protocol: ctx.sniffed_protocol.as_deref().map(str::to_string),
                    domain: ctx.sniffed_domain.as_deref().map(str::to_string),
                };
            }
            dest = crate::sniff::apply_dest_override(dest, &sniff, &settings);
            ctx = ctx.with_sniff(sniff.protocol, sniff.domain);
        } else if ctx.sniffed_protocol.as_deref() == Some("quic") {
            ctx = ctx.with_sniff(None, None);
        }
        self.route_udp(ctx, dest).await
    }

    async fn route_udp(&self, ctx: Context, dest: Address) -> Result<UdpOutboundRoute, ProxyError> {
        let mut ctx = ctx;
        ctx.set_target(dest.clone(), blackwire_common::Network::Udp);
        let dest = self.restore_fakeip_destination(&dest).into_owned();
        ctx.set_target(dest.clone(), blackwire_common::Network::Udp);

        let t_route = Instant::now();
        let route = self
            .pick_route_xray(&ctx, &dest, blackwire_common::Network::Udp)
            .await?;
        record_route(&ctx.inbound_tag, t_route.elapsed());

        relay_log!(self.profile, outbound = %route.outbound_tag, "UDP route selected");
        let outbound = self
            .outbounds
            .get(route.outbound_tag.as_ref())
            .ok_or_else(|| {
                ProxyError::Protocol(format!("outbound '{}' not found", route.outbound_tag))
            })?
            .clone();

        Ok(UdpOutboundRoute {
            context: ctx,
            destination: dest,
            outbound_tag: route.outbound_tag,
            handler: outbound,
        })
    }

    /// Route one UDP packet through the configured outbound graph.
    pub async fn dispatch_udp_datagram(
        &self,
        ctx: Context,
        dest: Address,
        payload: bytes::Bytes,
    ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
        self.route_udp_with_payload(ctx, dest, &payload)
            .await?
            .roundtrip(payload)
            .await
    }

    async fn connect_outbound_result(
        &self,
        ctx: &Context,
        dest: &Address,
        early_payload: Option<&[u8]>,
    ) -> Result<RoutedOutboundConnectResult, ProxyError> {
        let mut connection = ctx.clone();
        connection.set_target(dest.clone(), blackwire_common::Network::Tcp);
        let dest = self.restore_fakeip_destination(dest);
        connection.set_target(dest.as_ref().clone(), blackwire_common::Network::Tcp);
        let ctx = &connection;

        let protocol_label = ctx.sniffed_protocol.as_deref().unwrap_or("tcp");
        record_connection_accepted(&ctx.inbound_tag, protocol_label);

        let t_route = Instant::now();
        let route = self
            .pick_route_xray(ctx, &dest, blackwire_common::Network::Tcp)
            .await?;
        record_route(&ctx.inbound_tag, t_route.elapsed());

        relay_log!(self.profile, outbound = %route.outbound_tag, "route selected");
        let plan_label = self
            .connection_plans
            .get(&*ctx.inbound_tag)
            .map(|label| label.as_ref())
            .unwrap_or("dynamic");
        record_connection_plan_selected(plan_label);
        let route_tag = Arc::clone(&route.outbound_tag);

        let outbound = self
            .outbounds
            .get(route.outbound_tag.as_ref())
            .ok_or_else(|| {
                ProxyError::Protocol(format!("outbound '{}' not found", route.outbound_tag))
            })?;

        let t_connect = Instant::now();
        let result = tokio::time::timeout(
            OUTBOUND_CONNECT_TIMEOUT,
            outbound.connect_with_early_payload(ctx, &dest, early_payload),
        )
        .await
        .map_err(|_| ProxyError::Timeout)
        .and_then(|result| result)
        .map_err(|e| {
            warn!(
                outbound = %route.outbound_tag,
                dest = %dest,
                error = %e,
                "outbound connect failed"
            );
            e
        });
        if let Ok(result) = &result {
            if result.wrote_early_payload {
                record_early_payload_written(&ctx.inbound_tag, &route.outbound_tag);
                record_first_byte_latency(protocol_label, &route.outbound_tag, t_connect.elapsed());
            }
        }
        record_outbound_connect(&ctx.inbound_tag, &route.outbound_tag, t_connect.elapsed());
        result.map(|connect| RoutedOutboundConnectResult {
            connect,
            outbound_tag: route_tag,
        })
    }

    /// Xray routing: https://xtls.github.io/en/config/routing.html#domainstrategy
    async fn pick_route_xray(
        &self,
        connection: &Context,
        dest: &Address,
        network: blackwire_common::Network,
    ) -> Result<crate::router::Route, ProxyError> {
        let inbound_tag = &connection.inbound_tag;
        let strategy = normalize_routing_domain_strategy(self.router.domain_strategy().as_deref());

        if strategy == RoutingDomainStrategy::IpOnDemand
            && matches!(dest, Address::Domain(..))
            && self.router.has_ip_rules()
        {
            if let Some(ips) = self.resolve_domain_ips(dest, inbound_tag).await {
                for ip_dest in &ips {
                    let ctx = crate::router::RoutingContext::from_connection(
                        connection, ip_dest, network,
                    );
                    let (route, matched) = self.router.pick_route_match(&ctx);
                    if matched {
                        return Ok(route);
                    }
                }
            }
        }

        // For IpIfNonMatch on a domain destination, start DNS resolution in the
        // background immediately — before we know whether a domain rule will match.
        // The domain rule check is synchronous and fast; by overlapping it with
        // DNS we avoid serialising the two when the domain rule misses and IP rules
        // need to be consulted. A tokio task is spawned only when DNS is configured
        // AND the router has IP-based rules (otherwise DNS would be pointless).
        let dns_prefetch_allowed = !self.first_packet_boost.enabled || self.first_packet_boost.dns;
        let prefetch = if dns_prefetch_allowed
            && strategy == RoutingDomainStrategy::IpIfNonMatch
            && matches!(dest, Address::Domain(..))
            && self.router.has_ip_rules()
        {
            if self.first_packet_boost.enabled {
                record_first_packet_boost("dns_prefetch");
            }
            self.prefetch_dns(dest)
        } else {
            None
        };

        let ctx = crate::router::RoutingContext::from_connection(connection, dest, network);
        let (route, matched) = self.router.pick_route_match(&ctx);
        if matched || strategy == RoutingDomainStrategy::AsIs {
            if let Some(h) = prefetch {
                h.abort();
            }
            return Ok(route);
        }

        if strategy == RoutingDomainStrategy::IpIfNonMatch {
            if let Address::Domain(_, _) = dest {
                // Await the pre-fetched DNS result (may already be ready).
                let ips = if let Some(h) = prefetch {
                    h.await.ok().flatten()
                } else {
                    self.resolve_domain_ips(dest, inbound_tag).await
                };
                if let Some(ips) = ips {
                    for ip_dest in &ips {
                        let ctx = crate::router::RoutingContext::from_connection(
                            connection, ip_dest, network,
                        );
                        let (route, matched) = self.router.pick_route_match(&ctx);
                        if matched {
                            return Ok(route);
                        }
                    }
                }
            }
        }

        Ok(route)
    }

    /// Spawn a background task that resolves `dest` to IP addresses.
    ///
    /// Returns `None` when no DNS module is configured. The handle can be
    /// awaited for the result or aborted if the resolution is no longer needed.
    fn prefetch_dns(
        &self,
        dest: &Address,
    ) -> Option<tokio::task::JoinHandle<Option<SmallVec<[Address; 4]>>>> {
        let Address::Domain(name, port) = dest else {
            return None;
        };
        let dns = self.dns.clone()?;
        let name = name.clone();
        let port = *port;
        Some(tokio::spawn(async move {
            use crate::dns::{DestinationResolver, LookupPurpose};
            match DestinationResolver::new(Some(&dns))
                .resolve_domain(&name, LookupPurpose::Prefetch)
                .await
            {
                Ok(ips) if !ips.is_empty() => {
                    record_dns_prefetch("hit");
                    Some(
                        ips.into_iter()
                            .map(|ip| routing_ip_address(ip, port))
                            .collect(),
                    )
                }
                Err(ProxyError::Timeout) => {
                    record_dns_prefetch("timeout");
                    None
                }
                _ => {
                    record_dns_prefetch("miss");
                    None
                }
            }
        }))
    }

    async fn resolve_domain_ips(
        &self,
        dest: &Address,
        inbound_tag: &str,
    ) -> Option<SmallVec<[Address; 4]>> {
        use crate::dns::{DestinationResolver, LookupPurpose};
        let Address::Domain(name, port) = dest else {
            return None;
        };
        let t_dns = Instant::now();
        let resolved = DestinationResolver::new(self.dns.as_deref())
            .resolve_domain(name, LookupPurpose::Routing)
            .await;
        record_dns(inbound_tag, t_dns.elapsed());
        match resolved {
            Ok(ips) if !ips.is_empty() => Some(
                ips.into_iter()
                    .map(|ip| routing_ip_address(ip, *port))
                    .collect(),
            ),
            _ => None,
        }
    }

    fn restore_fakeip_destination<'a>(&self, dest: &'a Address) -> Cow<'a, Address> {
        let Some(dns) = &self.dns else {
            return Cow::Borrowed(dest);
        };

        match dest {
            Address::Ipv4(ip, port) if dns.is_fake_ip(std::net::IpAddr::V4(*ip)) => {
                let resolved = dns
                    .reverse_fake(*ip)
                    .map(|domain| Address::Domain(domain, *port))
                    .unwrap_or(Address::Ipv4(*ip, *port));
                Cow::Owned(resolved)
            }
            _ => Cow::Borrowed(dest),
        }
    }
}

fn routing_ip_address(ip: std::net::IpAddr, port: u16) -> Address {
    match ip {
        std::net::IpAddr::V4(ip) => Address::Ipv4(ip, port),
        std::net::IpAddr::V6(ip) => Address::Ipv6(ip, port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsModuleConfig;
    use crate::router::{Route, RoutingContext};
    use blackwire_config::schema::{
        FastLinuxConfig, FastPoolPolicy, FastRelayConfig, FastRelayEngine, FastRelayFlushPolicy,
        FastSplicePolicy, SniffingConfig, VisionConfig, VisionDirectCopyPolicy,
    };

    struct StaticRouter;

    impl Router for StaticRouter {
        fn pick_route_match(&self, _ctx: &RoutingContext<'_>) -> (Route, bool) {
            (
                Route {
                    outbound_tag: Arc::from("unused"),
                },
                false,
            )
        }
    }

    fn unique_counter_name(prefix: &str) -> Arc<str> {
        Arc::from(format!(
            "{prefix}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn buffered_traffic_recorder_flushes_only_at_threshold_or_close() {
        let inbound = unique_counter_name("buffered-in");
        let user = unique_counter_name("buffered-user");
        let recorder = BufferedTrafficRecorder::new(Arc::clone(&inbound), Some(Arc::clone(&user)));

        recorder.record(1024, 2048);
        assert!(recorder.saw_live_traffic());
        assert!(
            runtime_stats::get(&format!("inbound>>>{}>>>traffic>>>uplink", inbound), false)
                .is_none()
        );

        recorder.flush();
        assert_eq!(
            runtime_stats::get(&format!("inbound>>>{}>>>traffic>>>uplink", inbound), false),
            Some(1024)
        );
        assert_eq!(
            runtime_stats::get(&format!("user>>>{}>>>traffic>>>downlink", user), false),
            Some(2048)
        );
    }

    #[test]
    fn buffered_traffic_recorder_auto_flushes_at_threshold() {
        let inbound = unique_counter_name("buffered-threshold-in");
        let recorder = BufferedTrafficRecorder::new(Arc::clone(&inbound), None);

        recorder.record(LIVE_TRAFFIC_FLUSH_BYTES, 0);

        assert_eq!(
            runtime_stats::get(&format!("inbound>>>{}>>>traffic>>>uplink", inbound), false),
            Some(LIVE_TRAFFIC_FLUSH_BYTES as i64)
        );
    }

    #[tokio::test]
    async fn dispatch_udp_datagram_routes_to_udp_outbound() {
        use std::sync::Mutex as StdMutex;

        struct UdpRouter;

        impl Router for UdpRouter {
            fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
                assert_eq!(ctx.network, blackwire_common::Network::Udp);
                (
                    Route {
                        outbound_tag: Arc::from("udp-out"),
                    },
                    true,
                )
            }
        }

        struct CaptureUdpOutbound {
            captured: Arc<StdMutex<Option<(Address, bytes::Bytes)>>>,
        }

        #[async_trait]
        impl OutboundHandler for CaptureUdpOutbound {
            fn tag(&self) -> &str {
                "udp-out"
            }

            async fn connect(
                &self,
                _ctx: &Context,
                _dest: &Address,
            ) -> Result<BoxedStream, ProxyError> {
                Err(ProxyError::Protocol("TCP not used".into()))
            }

            async fn udp_roundtrip(
                &self,
                ctx: &Context,
                dest: &Address,
                payload: bytes::Bytes,
            ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
                assert_eq!(ctx.network, Some(blackwire_common::Network::Udp));
                assert_eq!(ctx.destination.as_ref(), Some(dest));
                assert_eq!(ctx.original_destination.as_ref(), Some(dest));
                *self.captured.lock().unwrap() = Some((dest.clone(), payload));
                Ok(Some(UdpOutboundResponse {
                    source: dest.clone(),
                    data: bytes::Bytes::from_static(b"pong"),
                }))
            }
        }

        let captured = Arc::new(StdMutex::new(None));
        let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        outbounds.insert(
            "udp-out".to_string(),
            Arc::new(CaptureUdpOutbound {
                captured: Arc::clone(&captured),
            }),
        );
        let dispatcher = DefaultDispatcher::new(Arc::new(UdpRouter), outbounds);

        let ctx = Context::new("hysteria2-in", "127.0.0.1:1080".parse().unwrap());
        let dest = Address::Ipv4("127.0.0.1".parse().unwrap(), 53);
        let response = dispatcher
            .dispatch_udp_datagram(ctx, dest.clone(), bytes::Bytes::from_static(b"ping"))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(response.data.as_ref(), b"pong");
        let captured = captured.lock().unwrap().clone().unwrap();
        assert_eq!(captured.0, dest);
        assert_eq!(captured.1.as_ref(), b"ping");
    }

    #[tokio::test]
    async fn dispatch_sniffs_early_payload_before_dest_override() {
        use std::sync::Mutex as StdMutex;

        struct CaptureDestOutbound {
            captured: Arc<StdMutex<Option<Address>>>,
        }

        #[async_trait]
        impl OutboundHandler for CaptureDestOutbound {
            fn tag(&self) -> &str {
                "unused"
            }

            async fn connect(
                &self,
                ctx: &Context,
                dest: &Address,
            ) -> Result<BoxedStream, ProxyError> {
                assert_eq!(ctx.network, Some(blackwire_common::Network::Tcp));
                assert_eq!(ctx.destination.as_ref(), Some(dest));
                assert_eq!(
                    ctx.original_destination,
                    Some(Address::Ipv4("8.8.8.8".parse().unwrap(), 80))
                );
                assert_eq!(ctx.sniffed_domain.as_deref(), Some("example.com"));
                *self.captured.lock().unwrap() = Some(dest.clone());
                Err(ProxyError::Transport("stop after capture".into()))
            }

            async fn connect_with_early_payload(
                &self,
                ctx: &Context,
                dest: &Address,
                _early_payload: Option<&[u8]>,
            ) -> Result<crate::features::OutboundConnectResult, ProxyError> {
                assert_eq!(ctx.network, Some(blackwire_common::Network::Tcp));
                assert_eq!(ctx.destination.as_ref(), Some(dest));
                assert_eq!(
                    ctx.original_destination,
                    Some(Address::Ipv4("8.8.8.8".parse().unwrap(), 80))
                );
                assert_eq!(ctx.sniffed_domain.as_deref(), Some("example.com"));
                *self.captured.lock().unwrap() = Some(dest.clone());
                Err(ProxyError::Transport("stop after capture".into()))
            }
        }

        let captured = Arc::new(StdMutex::new(None));
        let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        outbounds.insert(
            "unused".to_string(),
            Arc::new(CaptureDestOutbound {
                captured: Arc::clone(&captured),
            }),
        );

        let mut sniffing = HashMap::new();
        sniffing.insert(
            "test-in".to_string(),
            Arc::new(SniffingConfig {
                enabled: true,
                dest_override: vec!["http".into()],
                ..Default::default()
            }),
        );
        let dispatcher = DefaultDispatcher::new_with_sniffing(
            Arc::new(StaticRouter),
            outbounds,
            Arc::new(ArcSwap::from_pointee(sniffing)),
        );

        let (_inbound_peer, inbound_for_relay) = tokio::io::duplex(1024);
        let ctx = Context::new("test-in", "127.0.0.1:1080".parse().unwrap());
        let dest = Address::Ipv4("8.8.8.8".parse().unwrap(), 80);
        let early = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();

        let result = dispatcher
            .dispatch_with_early_payload(ctx, dest, Box::new(inbound_for_relay), Some(early))
            .await;

        assert!(result.is_err());
        assert_eq!(
            captured.lock().unwrap().as_ref(),
            Some(&Address::Domain("example.com".into(), 80))
        );
    }

    /// Regression: when an outbound does NOT write the early payload itself
    /// (`wrote_early_payload == false`), the dispatcher must prepend it to the
    /// inbound stream so the first bytes are relayed to the outbound rather than
    /// dropped. This guards the borrow-not-clone refactor of the early-payload
    /// path: `connect_outbound_result` borrows the payload, leaving the owned
    /// copy intact for this fallback.
    #[tokio::test]
    async fn dispatch_prepends_early_payload_when_outbound_skips_it() {
        use std::sync::Mutex as StdMutex;
        use tokio::io::{AsyncReadExt, DuplexStream};

        // Mock outbound that connects but deliberately ignores the early payload,
        // reporting `wrote_early_payload = false` to force the dispatcher fallback.
        struct SkipEarlyOutbound {
            // The outbound side of a duplex; handed to the relay on connect.
            relay_end: StdMutex<Option<DuplexStream>>,
        }

        #[async_trait]
        impl OutboundHandler for SkipEarlyOutbound {
            fn tag(&self) -> &str {
                "unused"
            }
            async fn connect(
                &self,
                _ctx: &Context,
                _dest: &Address,
            ) -> Result<BoxedStream, ProxyError> {
                let end = self
                    .relay_end
                    .lock()
                    .unwrap()
                    .take()
                    .expect("connect called once");
                Ok(Box::new(end))
            }
            async fn connect_with_early_payload(
                &self,
                _ctx: &Context,
                _dest: &Address,
                _early_payload: Option<&[u8]>,
            ) -> Result<crate::features::OutboundConnectResult, ProxyError> {
                let end = self
                    .relay_end
                    .lock()
                    .unwrap()
                    .take()
                    .expect("connect called once");
                Ok(crate::features::OutboundConnectResult {
                    stream: Box::new(end),
                    wrote_early_payload: false,
                    returned_early_response: None,
                })
            }
        }

        // duplex bridging the mock outbound (relay_end) and the test (peer).
        let (relay_end, mut outbound_peer) = tokio::io::duplex(1024);
        let mut outbounds: std::collections::HashMap<String, Arc<dyn OutboundHandler>> =
            std::collections::HashMap::new();
        outbounds.insert(
            "unused".to_string(),
            Arc::new(SkipEarlyOutbound {
                relay_end: StdMutex::new(Some(relay_end)),
            }),
        );
        let dispatcher = DefaultDispatcher::new(Arc::new(StaticRouter), outbounds);

        // Inbound duplex: drop our end so the inbound side reports EOF after the
        // prepended early payload is consumed.
        let (inbound_peer, inbound_for_relay) = tokio::io::duplex(1024);
        drop(inbound_peer);

        let early = b"FIRST-PACKET-BYTES".to_vec();
        let expected = early.clone();
        let ctx = Context::new("test-in", "127.0.0.1:1080".parse().unwrap());
        let dest = Address::Ipv4("127.0.0.1".parse().unwrap(), 80);

        tokio::spawn(async move {
            let _ = dispatcher
                .dispatch_with_early_payload(ctx, dest, Box::new(inbound_for_relay), Some(early))
                .await;
        });

        // The early payload must arrive on the outbound side via the fallback.
        let mut got = vec![0u8; expected.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            outbound_peer.read_exact(&mut got),
        )
        .await
        .expect("timed out waiting for early payload")
        .expect("read early payload");
        assert_eq!(got, expected);
    }

    #[test]
    fn compat_profile_uses_adaptive_splice_by_default() {
        assert_eq!(
            splice_policy_for_profile(ProfileMode::Compat, None),
            FastSplicePolicy::Adaptive
        );
    }

    #[test]
    fn fast_profile_honors_configured_splice_policy() {
        let fast = FastConfig {
            splice: FastSplicePolicy::Always,
            pool: FastPoolPolicy::Disabled,
            relay: FastRelayConfig::default(),
            linux: FastLinuxConfig::default(),
            strict_production: false,
        };
        assert_eq!(
            splice_policy_for_profile(ProfileMode::Fast, Some(&fast)),
            FastSplicePolicy::Always
        );
    }

    #[test]
    fn fast_profile_honors_configured_relay_policy() {
        let fast = FastConfig {
            splice: FastSplicePolicy::Disabled,
            pool: FastPoolPolicy::Disabled,
            relay: FastRelayConfig {
                engine: FastRelayEngine::V2,
                flush: FastRelayFlushPolicy::Deferred,
                initial_buffer: 4096,
                max_buffer: 65536,
            },
            linux: FastLinuxConfig::default(),
            strict_production: false,
        };
        assert_eq!(
            relay_policy_for_profile(ProfileMode::Fast, Some(&fast)),
            fast.relay
        );
    }

    #[test]
    fn fast_profile_defaults_to_relay_v2_adaptive() {
        let relay = relay_policy_for_profile(ProfileMode::Fast, None);
        assert_eq!(relay.engine, FastRelayEngine::V2);
        assert_eq!(relay.flush, FastRelayFlushPolicy::Adaptive);
    }

    #[test]
    fn dispatcher_honors_configured_vision_policy() {
        let dispatcher =
            DefaultDispatcher::new(Arc::new(StaticRouter), std::collections::HashMap::new())
                .with_profile_fast_and_vision(
                    ProfileMode::Fast,
                    None,
                    Some(&VisionConfig {
                        direct_copy: VisionDirectCopyPolicy::Disabled,
                        max_packets_to_filter: 4,
                        allow_splice_after_direct: false,
                    }),
                );

        assert_eq!(
            dispatcher.vision_policy,
            VisionConfig {
                direct_copy: VisionDirectCopyPolicy::Disabled,
                max_packets_to_filter: 4,
                allow_splice_after_direct: false,
            }
        );
    }

    #[tokio::test]
    async fn dispatcher_restores_fakeip_destination_before_routing() {
        let dns = Arc::new(
            DnsModule::new(DnsModuleConfig {
                fake_ip_enabled: true,
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let fake = dns.resolve_fake("example.com").unwrap();
        struct FakeIpOutbound {
            original: Address,
        }
        impl FakeIpOutbound {
            fn verify(&self, ctx: &Context, dest: &Address, network: blackwire_common::Network) {
                assert_eq!(ctx.original_destination.as_ref(), Some(&self.original));
                assert_eq!(ctx.destination.as_ref(), Some(dest));
                assert_eq!(*dest, Address::Domain("example.com".into(), 443));
                assert_eq!(ctx.network, Some(network));
            }
        }
        #[async_trait]
        impl OutboundHandler for FakeIpOutbound {
            fn tag(&self) -> &str {
                "unused"
            }
            async fn connect(
                &self,
                ctx: &Context,
                dest: &Address,
            ) -> Result<BoxedStream, ProxyError> {
                self.verify(ctx, dest, blackwire_common::Network::Tcp);
                Err(ProxyError::Transport("capture complete".into()))
            }
            async fn udp_roundtrip(
                &self,
                ctx: &Context,
                dest: &Address,
                _payload: bytes::Bytes,
            ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
                self.verify(ctx, dest, blackwire_common::Network::Udp);
                Ok(None)
            }
        }
        struct FakeIpRouter;
        impl Router for FakeIpRouter {
            fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
                assert_eq!(*ctx.dest, Address::Domain("example.com".into(), 443));
                (
                    Route {
                        outbound_tag: Arc::from("unused"),
                    },
                    true,
                )
            }
        }
        let outbounds = HashMap::from([(
            "unused".into(),
            Arc::new(FakeIpOutbound {
                original: Address::Ipv4(fake, 443),
            }) as Arc<dyn OutboundHandler>,
        )]);
        let dispatcher = DefaultDispatcher::new_with_dns(Arc::new(FakeIpRouter), outbounds, dns);

        let fake_addr = Address::Ipv4(fake, 443);
        let restored = dispatcher.restore_fakeip_destination(&fake_addr);
        assert_eq!(
            restored.into_owned(),
            Address::Domain("example.com".into(), 443)
        );
        let ctx = Context::new("tun-in", "127.0.0.1:1234".parse().unwrap());
        assert!(dispatcher.connect_outbound(&ctx, &fake_addr).await.is_err());
        // The borrowed connect API enriches only its outbound copy.
        assert!(ctx.destination.is_none());
        dispatcher
            .dispatch_udp_datagram(ctx, fake_addr, bytes::Bytes::new())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dispatcher_keeps_unknown_fakeip_as_ip_destination() {
        let dns = Arc::new(
            DnsModule::new(DnsModuleConfig {
                fake_ip_enabled: true,
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let dispatcher = DefaultDispatcher::new_with_dns(
            Arc::new(StaticRouter),
            std::collections::HashMap::new(),
            dns,
        );

        let ip = "198.18.0.100".parse().unwrap();
        let addr = Address::Ipv4(ip, 443);
        let restored = dispatcher.restore_fakeip_destination(&addr);
        assert_eq!(*restored, Address::Ipv4(ip, 443));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pooled_first_write_retries_stale_socket_with_early_payload() {
        use std::os::fd::AsRawFd;

        use blackwire_common::{PooledStream, PrependedStream};
        use tokio::io::AsyncReadExt;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pooled_client = TcpStream::connect(addr).await.unwrap();
        let (stale_server, _) = listener.accept().await.unwrap();
        let stale_server = stale_server.into_std().unwrap();
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        let rc = unsafe {
            libc::setsockopt(
                stale_server.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&linger as *const libc::linger).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt(SO_LINGER) failed");
        drop(stale_server);
        drop(listener);

        let fresh_listener = TcpListener::bind(addr).await.unwrap();
        let expected = b"early payload through stale retry".to_vec();
        let expected_for_task = expected.clone();
        let read_task = tokio::spawn(async move {
            let (mut fresh, _) = fresh_listener.accept().await.unwrap();
            let mut got = vec![0u8; expected_for_task.len()];
            fresh.read_exact(&mut got).await.unwrap();
            got
        });

        let dispatcher =
            DefaultDispatcher::new(Arc::new(StaticRouter), std::collections::HashMap::new())
                .with_profile(ProfileMode::Fast);
        let (_client_side, server_side) = tokio::io::duplex(64);
        let inbound: BoxedStream = Box::new(PrependedStream::new(
            Box::new(server_side),
            expected.clone(),
        ));
        let outbound: BoxedStream = Box::new(PooledStream::with_pool_metadata(
            pooled_client,
            "freedom".to_string(),
            addr,
        ));
        let ctx = Context::new("socks-in", addr);

        let (_inbound, _fresh, prewritten) = dispatcher
            .guard_pooled_first_write(
                &ctx,
                &Address::Ipv4("127.0.0.1".parse().unwrap(), addr.port()),
                inbound,
                outbound,
            )
            .await
            .unwrap();

        assert_eq!(prewritten, expected.len() as u64);
        assert_eq!(read_task.await.unwrap(), expected);
    }
}
