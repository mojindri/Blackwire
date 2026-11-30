use serde::{Deserialize, Serialize};

/// Log level and output settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LogConfig {
    /// How verbose logs should be: "debug", "info", "warn", or "error".
    pub level: String,

    /// Whether to output logs as JSON.
    pub json: bool,

    /// Optional file path to write logs to. Empty means stderr.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            json: false,
            file: String::new(),
        }
    }
}

/// DNS resolver configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsConfig {
    /// Upstream DNS servers, such as `udp://8.8.8.8:53` or DoH URLs.
    #[serde(default)]
    pub servers: Vec<String>,

    /// System DNS fallback choices; omitted values preserve legacy behavior.
    #[serde(default, skip_serializing_if = "DnsFallbackPolicy::is_default")]
    pub fallback: DnsFallbackPolicy,

    /// Upstream scheduling and client-subnet policy for real DNS queries.
    #[serde(default, skip_serializing_if = "DnsQueryPolicy::is_default")]
    pub query: DnsQueryPolicy,

    /// FakeIP settings for TUN mode interception.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip: Option<FakeIpConfig>,
}

/// FakeIP settings: assign fake IPs to domain names for TUN mode interception.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FakeIpConfig {
    /// Whether FakeIP mode is enabled.
    pub enabled: bool,

    /// IP range to allocate fake IPs from.
    #[serde(default = "default_fake_ip_range")]
    pub pool: String,
}

fn default_fake_ip_range() -> String {
    "198.18.0.0/15".to_string()
}

/// Controls fallback from configured DNS to the system resolver.
/// This does not govern upstream hostname bootstrap or outbound IP selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsFallbackPolicy {
    /// Use system DNS when every configured upstream fails parsing/bootstrap.
    pub invalid_upstreams: bool,
    /// Retry routing lookups through system DNS after a resolver error.
    pub routing_errors: bool,
    /// Retry routing resolution through system DNS after a timeout.
    pub routing_timeouts: bool,
    /// Prefetch historically stops when configured resolution times out.
    pub prefetch_timeouts: bool,
}

impl Default for DnsFallbackPolicy {
    fn default() -> Self {
        Self {
            invalid_upstreams: true,
            routing_errors: true,
            routing_timeouts: true,
            prefetch_timeouts: false,
        }
    }
}

impl DnsFallbackPolicy {
    /// Return whether this policy matches the default configuration.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Fail configured DNS operations without retrying via system DNS.
    pub const STRICT: Self = Self {
        invalid_upstreams: false,
        routing_errors: false,
        routing_timeouts: false,
        prefetch_timeouts: false,
    };
}

/// Policy fixed for the lifetime of one resolver/cache instance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsQueryPolicy {
    /// Policy for selecting configured DNS upstreams.
    pub upstream_selection: DnsUpstreamSelection,
    /// ECS is deliberately disabled; unsupported modes fail deserialization.
    pub client_subnet: DnsClientSubnet,
}

impl DnsQueryPolicy {
    /// Return whether this policy matches the default configuration.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Scheduling policy for configured DNS upstream servers.
pub enum DnsUpstreamSelection {
    /// Preserve Hickory/OS scheduling (query statistics for custom upstreams).
    #[default]
    Adaptive,
    /// Configured order, one eligible upstream at a time for each DNS query.
    Ordered,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// EDNS Client Subnet disclosure policy.
pub enum DnsClientSubnet {
    /// Do not attach EDNS Client Subnet or infer it from connection metadata.
    #[default]
    Disabled,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn query_policy_defaults_roundtrip_and_reject_unsupported_subnets_and_selection() {
        let legacy: DnsConfig = serde_json::from_value(json!({"servers": []})).unwrap();
        assert_eq!(legacy.query, DnsQueryPolicy::default());
        assert_eq!(
            serde_json::to_value(legacy).unwrap(),
            json!({"servers": []})
        );
        let value = json!({"servers": [], "query": {"upstreamSelection": "ordered", "clientSubnet": "disabled"}});
        let config: DnsConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            config.query.upstream_selection,
            DnsUpstreamSelection::Ordered
        );
        assert_eq!(serde_json::to_value(config).unwrap(), value);
        for query in [
            json!({"clientSubnet": "192.0.2.0/24"}),
            json!({"clientSubnet": "auto"}),
            json!({"upstreamSelection": "raceAll"}),
            json!({"upstreamSeletion": "ordered"}),
        ] {
            assert!(serde_json::from_value::<DnsConfig>(json!({"query": query})).is_err());
        }
    }

    #[test]
    fn legacy_dns_json_preserves_defaults_and_serialized_shape() {
        let legacy = json!({"servers": ["1.1.1.1"]});
        let config: DnsConfig = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(config.fallback, DnsFallbackPolicy::default());
        assert_eq!(serde_json::to_value(config).unwrap(), legacy);
    }

    #[test]
    fn fallback_json_roundtrips_strict_and_partial_policies() {
        let partial: DnsConfig =
            serde_json::from_value(json!({"fallback": {"routingErrors": false}})).unwrap();
        assert_eq!(
            partial.fallback,
            DnsFallbackPolicy {
                routing_errors: false,
                ..Default::default()
            }
        );
        let strict = DnsConfig {
            fallback: DnsFallbackPolicy::STRICT,
            ..Default::default()
        };
        let value = serde_json::to_value(&strict).unwrap();
        assert_eq!(
            value["fallback"],
            json!({"invalidUpstreams": false, "routingErrors": false, "routingTimeouts": false, "prefetchTimeouts": false})
        );
        assert_eq!(
            serde_json::from_value::<DnsConfig>(value).unwrap().fallback,
            DnsFallbackPolicy::STRICT
        );
        assert!(
            serde_json::from_value::<DnsConfig>(json!({"fallback": {"routingErors": false}}))
                .is_err()
        );
    }
}
