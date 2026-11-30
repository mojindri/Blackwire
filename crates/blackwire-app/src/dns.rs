//! DNS resolver with FakeIP support.
//!
//! `DnsModule` provides two resolution modes:
//!
//! 1. **Real resolution**: uses `hickory-resolver` to resolve domain names to
//!    actual IP addresses, with a TTL-based cache.
//!
//! 2. **FakeIP**: assigns stable fake IP addresses from a reserved pool
//!    (`198.18.0.0/15`) to domain names. The same domain always gets the same
//!    IP. Reverse lookup (fake IP → domain) is also supported. This is used
//!    in TUN/transparent proxy mode so the routing layer can identify the
//!    original domain from the connection's destination IP.
//!
//! # Usage
//!
//! ```no_run
//! use std::net::IpAddr;
//!
//! use blackwire_app::dns::{DnsModule, DnsModuleConfig};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let module = DnsModule::new(DnsModuleConfig {
//!         fake_ip_enabled: true,
//!         ..Default::default()
//!     })
//!     .await?;
//!
//!     // Real resolution:
//!     let ips = module.resolve("example.com").await?;
//!     assert!(!ips.is_empty());
//!
//!     // FakeIP:
//!     let fake = module.resolve_fake("example.com").expect("fake IP enabled");
//!     let domain = module.reverse_fake(fake);
//!     assert_eq!(domain.as_deref(), Some("example.com"));
//!     assert!(module.is_fake_ip(IpAddr::V4(fake)));
//!     Ok(())
//! }
//! ```

pub mod cache;
pub mod destination;
pub mod fakeip;
pub mod interception;
pub mod listener;
pub mod policy;
pub mod resolver;
mod runtime;
pub mod transport;
mod upstream;

use std::net::{IpAddr, Ipv4Addr};

use blackwire_common::ProxyError;

pub use blackwire_config::schema::{DnsClientSubnet, DnsQueryPolicy, DnsUpstreamSelection};
pub use cache::DnsCache;
pub use destination::{AddressSelection, DestinationResolver, LookupPurpose};
pub use fakeip::FakeIpPool;
pub use interception::{InterceptAnswer, InterceptQueryType};
pub use policy::DnsFallbackPolicy;
pub use resolver::DnsResolver;

/// Configuration for the `DnsModule`.
#[derive(Debug, Clone)]
pub struct DnsModuleConfig {
    /// Upstream DNS server addresses (e.g. `"8.8.8.8"`, `"https://dns.google/dns-query"`).
    pub servers: Vec<String>,

    /// Whether FakeIP mode is enabled.
    pub fake_ip_enabled: bool,

    /// CIDR range to allocate fake IPs from. Default: `"198.18.0.0/15"`.
    pub fake_ip_range: String,

    /// Exact names and suffixes that bypass FakeIP (case-insensitive).
    pub fake_ip_filter: Vec<String>,
}

impl Default for DnsModuleConfig {
    fn default() -> Self {
        Self {
            servers: vec!["8.8.8.8".into(), "1.1.1.1".into()],
            fake_ip_enabled: false,
            fake_ip_range: "198.18.0.0/15".into(),
            fake_ip_filter: vec!["localhost".into()],
        }
    }
}

/// The DNS module: real resolver + FakeIP pool + TTL cache.
pub struct DnsModule {
    resolver: DnsResolver,
    fakeip: Option<FakeIpPool>,
    filter: Vec<String>,
    fallback: DnsFallbackPolicy,
}

impl DnsModule {
    /// Create a new `DnsModule` from the given config.
    ///
    /// `servers` is used to configure the upstream resolver. If empty, the
    /// system resolver is used.
    pub async fn new(config: DnsModuleConfig) -> Result<Self, ProxyError> {
        Self::new_with_fallback(config, DnsFallbackPolicy::default()).await
    }

    /// Construct with explicit fallback choices and default query policy.
    pub async fn new_with_fallback(
        config: DnsModuleConfig,
        fallback: DnsFallbackPolicy,
    ) -> Result<Self, ProxyError> {
        Self::new_with_policy(config, fallback, DnsQueryPolicy::default()).await
    }

    /// Create a resolver with explicit fallback and upstream selection policies.
    pub async fn new_with_policy(
        config: DnsModuleConfig,
        fallback: DnsFallbackPolicy,
        query: DnsQueryPolicy,
    ) -> Result<Self, ProxyError> {
        let resolver = DnsResolver::new_with_policy(&config.servers, fallback, query).await?;
        let fakeip = if config.fake_ip_enabled {
            Some(
                FakeIpPool::new(&config.fake_ip_range)
                    .map_err(|e| ProxyError::Protocol(format!("FakeIP pool init failed: {e}")))?,
            )
        } else {
            None
        };
        Ok(Self {
            resolver,
            fakeip,
            filter: config
                .fake_ip_filter
                .into_iter()
                .map(|name| cache::cache_key(name.trim()))
                .filter(|name| !name.is_empty())
                .collect(),
            fallback,
        })
    }

    /// Return the configured system-DNS fallback policy.
    pub fn fallback_policy(&self) -> DnsFallbackPolicy {
        self.fallback
    }

    /// Resolve a domain name to a list of real IP addresses.
    ///
    /// Results are cached with TTL. Returns an error if resolution fails.
    pub async fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>, ProxyError> {
        self.resolver.resolve(domain).await
    }

    /// Assign or retrieve the FakeIP for a domain.
    ///
    /// Returns `None` when disabled, bypassed, empty, or a literal IP. Filter
    /// enforcement belongs here, so callers cannot bypass it by omitting a check.
    /// Names use the same case/trailing-dot normalization as the real cache.
    pub fn resolve_fake(&self, domain: &str) -> Option<Ipv4Addr> {
        let name = cache::cache_key(domain);
        if !self.should_fake(&name) {
            return None;
        }
        self.fakeip.as_ref().map(|pool| pool.allocate(&name))
    }

    /// Look up the domain name that was assigned a given fake IP.
    ///
    /// Returns `None` if the IP is not a known fake IP or FakeIP is disabled.
    pub fn reverse_fake(&self, ip: Ipv4Addr) -> Option<String> {
        self.fakeip.as_ref()?.reverse(ip)
    }

    /// Returns `true` if the IP falls within the configured FakeIP pool range.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.fakeip.as_ref().is_some_and(|pool| pool.is_fake(v4)),
            IpAddr::V6(_) => false,
        }
    }

    /// Returns `true` if the domain is in the FakeIP bypass filter.
    ///
    /// Filtered domains should be resolved normally rather than with FakeIP.
    pub fn is_filtered(&self, domain: &str) -> bool {
        let name = cache::cache_key(domain);
        self.matches_filter(&name)
    }

    fn should_fake(&self, name: &str) -> bool {
        self.fakeip.is_some()
            && !name.is_empty()
            && name.parse::<IpAddr>().is_err()
            && !self.matches_filter(name)
    }

    fn matches_filter(&self, domain: &str) -> bool {
        self.filter.iter().any(|f| {
            // Ignore empty entries even in internally constructed test modules.
            if f.is_empty() {
                return false;
            }
            if domain.eq_ignore_ascii_case(f) {
                return true;
            }
            // Equivalent to `domain.ends_with(".{f}")` but without allocating a
            // formatted suffix string per filter entry on every query.
            domain.len() > f.len()
                && domain.as_bytes()[domain.len() - f.len() - 1] == b'.'
                && domain[domain.len() - f.len()..].eq_ignore_ascii_case(f)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn module_threads_explicit_fallback_policy_into_construction() {
        let config = DnsModuleConfig {
            servers: vec!["udp://127.0.0.1:invalid".into()],
            ..Default::default()
        };
        assert!(
            DnsModule::new_with_fallback(config, DnsFallbackPolicy::STRICT)
                .await
                .is_err()
        );
        let module =
            DnsModule::new_with_fallback(DnsModuleConfig::default(), DnsFallbackPolicy::STRICT)
                .await
                .unwrap();
        assert_eq!(module.fallback_policy(), DnsFallbackPolicy::STRICT);
    }

    /// FakeIP is allocated and the same domain always gets the same IP.
    #[tokio::test]
    async fn fakeip_stable_allocation() {
        let cfg = DnsModuleConfig {
            fake_ip_enabled: true,
            ..Default::default()
        };
        let module = DnsModule::new(cfg).await.unwrap();

        let ip1 = module.resolve_fake("example.com").unwrap();
        let ip2 = module.resolve_fake("example.com").unwrap();
        assert_eq!(ip1, ip2);

        let ip3 = module.resolve_fake("other.com").unwrap();
        assert_ne!(ip1, ip3);
    }

    /// Reverse lookup returns the correct domain.
    #[tokio::test]
    async fn fakeip_reverse_lookup() {
        let cfg = DnsModuleConfig {
            fake_ip_enabled: true,
            ..Default::default()
        };
        let module = DnsModule::new(cfg).await.unwrap();

        let ip = module.resolve_fake("mysite.net").unwrap();
        let domain = module.reverse_fake(ip).unwrap();
        assert_eq!(domain, "mysite.net");
    }

    /// `is_fake_ip` correctly identifies IPs in the pool range.
    #[tokio::test]
    async fn fakeip_is_fake_ip() {
        let cfg = DnsModuleConfig {
            fake_ip_enabled: true,
            ..Default::default()
        };
        let module = DnsModule::new(cfg).await.unwrap();

        let ip = module.resolve_fake("test.example.com").unwrap();
        assert!(module.is_fake_ip(IpAddr::V4(ip)));

        // 1.1.1.1 is outside the 198.18.0.0/15 range
        assert!(!module.is_fake_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    /// Filtered domains are identified correctly.
    #[tokio::test]
    async fn fakeip_filter() {
        let cfg = DnsModuleConfig {
            fake_ip_enabled: true,
            fake_ip_filter: vec!["LOCALHOST.".into(), " local. ".into(), "".into()],
            ..Default::default()
        };
        let module = DnsModule::new(cfg).await.unwrap();

        assert!(module.is_filtered("localhost"));
        assert!(module.is_filtered("myhost.local"));
        assert!(module.is_filtered("MYHOST.LOCAL."));
        assert!(!module.is_filtered("example.com"));
        assert!(!module.is_filtered("notlocal"));
        assert!(!module.is_filtered("local.example.com"));
        assert_eq!(module.resolve_fake("LOCALHOST."), None);
        assert_eq!(module.resolve_fake("myhost.LOCAL."), None);
        assert_eq!(module.resolve_fake(""), None);
        assert_eq!(module.resolve_fake("192.0.2.1"), None);
        assert_eq!(module.resolve_fake("2001:db8::1"), None);
        let fake = module.resolve_fake("EXAMPLE.COM.").unwrap();
        assert_eq!(module.resolve_fake("example.com"), Some(fake));
        assert_eq!(module.reverse_fake(fake), Some("example.com".into()));
    }

    /// DnsModule builds without panicking even with empty server list (uses system).
    #[tokio::test]
    async fn dns_module_builds_with_empty_servers() {
        let cfg = DnsModuleConfig {
            servers: vec![],
            ..Default::default()
        };
        let result = DnsModule::new(cfg).await;
        assert!(result.is_ok());
    }
}

#[cfg(test)]
#[path = "dns/records_tests.rs"]
mod records_tests;
