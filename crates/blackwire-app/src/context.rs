//! Connection context — metadata carried alongside every proxy connection.
//!
//! When a client connects, we collect information about it (source address,
//! which inbound it arrived on, which user authenticated, etc.) and bundle
//! that into a `Context`. The context travels with the connection through
//! the routing and dispatching pipeline, and is used for:
//!
//!   - Logging (so each log line knows which user/inbound it came from)
//!   - Routing (rules can match on inbound tag, user name, etc.)
//!   - Statistics (per-user byte counts, per-inbound connection counts)

use blackwire_common::{Address, Network};

use std::net::SocketAddr;
use std::sync::Arc;

/// Optional identity supplied by a platform inbound. Collection and identity-based
/// routing are separate concerns; absent values mean unknown, not a wildcard identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformIdentity {
    /// Operating-system process identifier, when available.
    pub process_id: Option<u32>,
    /// Originating process name, when available.
    pub process_name: Option<Arc<str>>,
    /// Operating-system user identifier, when available.
    pub user_id: Option<u32>,
    /// Originating application package, when available.
    pub package_name: Option<Arc<str>>,
    /// Interface associated with the connection, when known.
    pub interface_name: Option<Arc<str>>,
}

/// Metadata about a single proxy connection.
///
/// This is created when a new connection is accepted and passed through
/// the routing and dispatching pipeline.
#[derive(Debug, Clone, Default)]
pub struct Context {
    /// The IP address and port the client connected from.
    /// Used in logs and for IP-based routing rules.
    pub source: Option<SocketAddr>,

    /// Destination supplied by the inbound, before sniffing or FakeIP restoration.
    pub original_destination: Option<Address>,

    /// Effective destination after explicit dispatch rewrites. DNS routing probes
    /// do not change this value.
    pub destination: Option<Address>,

    /// Inner proxied network (a TCP stream over QUIC is still TCP).
    pub network: Option<Network>,

    /// Identity supplied by the platform, when available.
    pub platform: PlatformIdentity,

    /// The tag of the inbound that accepted this connection.
    /// Used in routing rules like "only apply rule X to connections from the SOCKS inbound".
    ///
    /// Stored as `Arc<str>` so it can be cloned onto every connection (and into
    /// the connection manager) with a refcount bump rather than a heap
    /// allocation — the inbound handler owns the canonical `Arc<str>` and hands
    /// out clones.
    pub inbound_tag: Arc<str>,

    /// The authenticated user's email/name, if any.
    /// Set after the protocol handler verifies the client's credentials.
    pub user: Option<Arc<str>>,

    /// The detected inner protocol (e.g. "http", "tls"), if sniffing is enabled.
    pub sniffed_protocol: Option<String>,

    /// Sniffed domain (HTTP Host or TLS SNI), if sniffing is enabled.
    pub sniffed_domain: Option<String>,

    /// Client requested VLESS flow `xtls-rprx-vision`.
    pub vision_flow: bool,
}

impl Context {
    /// Create a new context for a connection arriving on `inbound_tag` from `source`.
    ///
    /// Accepts anything convertible into `Arc<str>` (a `&str`, `String`, or an
    /// existing `Arc<str>`). Passing an `Arc<str>` clone avoids allocating.
    pub fn new(inbound_tag: impl Into<Arc<str>>, source: SocketAddr) -> Self {
        Self {
            source: Some(source),
            inbound_tag: inbound_tag.into(),
            ..Self::default()
        }
    }

    /// Record the effective target, preserving the inbound's first destination.
    pub fn set_target(&mut self, destination: Address, network: Network) {
        self.original_destination
            .get_or_insert_with(|| destination.clone());
        self.destination = Some(destination);
        self.network = Some(network);
    }

    /// Mark XTLS Vision flow for relay optimizations.
    pub fn with_vision(mut self, enabled: bool) -> Self {
        self.vision_flow = enabled;
        self
    }

    /// Set the authenticated user on this context.
    pub fn with_user(mut self, user: impl Into<Arc<str>>) -> Self {
        self.user = Some(user.into());
        self
    }

    /// Attach sniffing results from [`crate::sniff::SniffResult`].
    pub fn with_sniff(mut self, protocol: Option<String>, domain: Option<String>) -> Self {
        self.sniffed_protocol = protocol;
        self.sniffed_domain = domain;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::RoutingContext;

    #[test]
    fn routing_probe_preserves_original_target_and_identity() {
        let original = Address::Ipv4("198.18.0.1".parse().unwrap(), 443);
        let effective = Address::Domain("example.com".into(), 443);
        let resolved = Address::Ipv4("192.0.2.1".parse().unwrap(), 443);
        let mut connection = Context::new("tun-in", "127.0.0.1:1234".parse().unwrap())
            .with_user("alice")
            .with_sniff(Some("tls".into()), Some("example.com".into()));
        connection.platform.process_id = Some(42);
        connection.platform.interface_name = Some(Arc::from("utun0"));
        connection.set_target(original.clone(), Network::Tcp);
        connection.set_target(effective.clone(), Network::Tcp);
        let probe = RoutingContext::from_connection(&connection, &resolved, Network::Tcp);
        assert_eq!(probe.dest, &resolved);
        assert_eq!(probe.network, Network::Tcp);
        assert_eq!(probe.inbound_tag, "tun-in");
        assert_eq!(probe.user, Some("alice"));
        assert_eq!(probe.sniffed_protocol, Some("tls"));
        assert_eq!(probe.sniffed_domain, Some("example.com"));
        assert_eq!(connection.destination, Some(effective));
        assert_eq!(connection.original_destination, Some(original));
        assert_eq!(connection.platform.process_id, Some(42));
        assert_eq!(connection.platform.interface_name.as_deref(), Some("utun0"));
    }
}
