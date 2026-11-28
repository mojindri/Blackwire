//! blackwire-core — instance lifecycle and feature registry.
//!
//! This crate owns the running proxy instance. It is the glue that connects:
//!   - The config (from blackwire-config)
//!   - The inbound handlers (from blackwire-protocol)
//!   - The outbound handlers (from blackwire-protocol)
//!   - The dispatcher (from blackwire-app)
//!   - The router (from blackwire-app)
//!
//! # Lifecycle
//!
//! 1. Load config → build `Instance`
//! 2. Call `instance.start()` → spawns Tokio tasks for each inbound listener
//! 3. The instance runs until `instance.stop()` is called or a fatal error occurs
//! 4. On config reload → `ReloadState::apply()` swaps router + reloadable inbound auth state

pub mod data_plane;
mod http;
mod hysteria2;
pub mod instance;
mod net;
mod outbound_transport;
mod reality;
mod reload;
mod ss2022;
mod trojan;
mod tuic;
mod vmess;
mod ws_tls;

pub use data_plane::{
    compile_data_plane, ConnectionPlan, DataPlane, DataPlaneStore, InboundKind, LimitPlan,
    ListenerPlan, OutboundKind, OutboundPlan, RelayPlan, RoutePlan, SniffPlan, TransportKind,
    UserTable,
};
pub use instance::Instance;
/// Hot-reload handles for atomic state swaps and prepared instance handover.
pub use reload::{inbound_listener_changes, requires_instance_handover, ReloadState};

#[cfg(test)]
mod vless_udp_tests;

#[cfg(test)]
mod quic_udp_pool_tests;

#[cfg(test)]
mod udp_external_tests;
