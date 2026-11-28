//! blackwire-app — application layer: routing, dispatching, DNS, and health checking.
//!
//! This crate is the "brain" of the proxy. It connects inbounds (where traffic
//! comes in) to outbounds (where traffic goes out) by:
//!
//!   1. **Routing**: deciding which outbound to use for a given connection,
//!      based on domain names, IP addresses, port numbers, and other attributes.
//!   2. **Dispatching**: actually relaying the bytes between the inbound
//!      connection and the outbound connection (bidirectional copy).
//!   3. **DNS**: resolving domain names, with optional FakeIP for TUN mode.
//!   4. **Health checking**: periodically testing outbounds and marking them
//!      dead when they fail, enabling automatic failover.

pub mod balancer;
pub mod context;
pub mod dispatcher;
pub mod dns;
pub mod features;
pub mod geo;
pub mod health;
pub mod metrics;
mod relay;
pub mod router;
pub mod runtime_stats;
pub mod sniff;
#[doc(hidden)]
pub mod udp_relay;
pub mod user_bandwidth;
pub mod user_limits;

pub use balancer::Balancer;
pub use context::{Context, PlatformIdentity};
pub use dispatcher::Dispatcher;
pub use features::{ConnectionHandler, InboundHandler, OutboundHandler};
pub use health::{HealthChecker, HealthStates, OutboundState};
pub use relay::{ADAPTIVE_SPLICE_LONG_STREAM_AFTER, ADAPTIVE_SPLICE_MIN_BYTES};
pub use router::{
    normalize_routing_domain_strategy, Route, Router, RoutingContext, RoutingDomainStrategy,
};
pub use user_bandwidth::{
    set_user_bandwidth_policies, set_user_bandwidth_policy, shape_stream_writes_for_user,
    wait_for_user_write_budget, UserBandwidthDirection, UserBandwidthLimit,
};
pub use user_limits::{UserConnectionLimiter, UserConnectionPermit};

#[cfg(test)]
mod udp_sniff_tests;
