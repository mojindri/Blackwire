//! Resolver cache policy over a real-address lookup transport.
//!
//! The default transport is Hickory; upstream construction and socket creation
//! live in separate modules. FakeIP policy remains in `DnsModule`.

use super::transport::{DnsTransport, HickoryTransport};
use super::{cache::DnsCache, policy::DnsFallbackPolicy, DnsQueryPolicy};
use blackwire_common::ProxyError;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::debug;

const POSITIVE_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(300);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);

/// A DNS resolver that can perform real name lookups.
pub struct DnsResolver {
    transport: Arc<dyn DnsTransport>,
    cache: DnsCache,
}

impl DnsResolver {
    /// Create a new resolver.
    ///
    /// If `servers` is empty, the OS system resolver is used.
    /// If servers are provided, they are used as upstreams.
    /// If all provided servers fail to parse, we fall back to the system
    /// resolver with a warning — matching xray's `NewLocalDNSClient()` fallback.
    ///
    /// Plain IP addresses plus `udp://`, `tcp://`, `tls://`, and `https://`
    /// upstreams are supported.
    pub async fn new(servers: &[String]) -> Result<Self, ProxyError> {
        Self::new_with_fallback(servers, DnsFallbackPolicy::default()).await
    }

    /// Create a resolver with an explicit system-DNS fallback policy.
    pub async fn new_with_fallback(
        servers: &[String],
        fallback: DnsFallbackPolicy,
    ) -> Result<Self, ProxyError> {
        Self::new_with_policy(servers, fallback, DnsQueryPolicy::default()).await
    }

    /// Create a resolver with explicit fallback and upstream selection policies.
    pub async fn new_with_policy(
        servers: &[String],
        fallback: DnsFallbackPolicy,
        query: DnsQueryPolicy,
    ) -> Result<Self, ProxyError> {
        Ok(Self::with_transport(Arc::new(
            HickoryTransport::new_with_policy(servers, fallback, query).await?,
        )))
    }

    /// Attach a lookup transport with one bounded cache (512 domain results).
    /// Transport expiry is capped at 300s positive/5s negative; missing positive
    /// expiry uses 60s. Zero/expired deadlines are never cached.
    pub fn with_transport(transport: Arc<dyn DnsTransport>) -> Self {
        Self {
            transport,
            cache: DnsCache::new(512),
        }
    }

    /// Query a DNS record type through the configured transport and fallback policy.
    pub async fn query_records(
        &self,
        name: &str,
        kind: hickory_resolver::proto::rr::RecordType,
    ) -> Result<Option<hickory_resolver::proto::op::Message>, ProxyError> {
        use hickory_resolver::proto::{
            op::{Message, MessageType, OpCode},
            rr::{
                rdata::{A, AAAA},
                Name, RData, Record, RecordType,
            },
        };
        if let Some(response) = self.transport.query_records(name, kind).await? {
            return Ok(Some(response));
        }
        // Legacy address-only transports keep using the one real-address cache.
        if !matches!(kind, RecordType::A | RecordType::AAAA) {
            return Ok(None);
        }
        let ips = self.resolve(name).await?;
        let name = Name::from_utf8(name)
            .map_err(|error| ProxyError::DnsResolutionFailed(error.to_string()))?;
        let mut response = Message::new(0, MessageType::Response, OpCode::Query);
        for ip in ips {
            let data = match (kind, ip) {
                (RecordType::A, IpAddr::V4(ip)) => RData::A(A(ip)),
                (RecordType::AAAA, IpAddr::V6(ip)) => RData::AAAA(AAAA(ip)),
                _ => continue,
            };
            response.add_answer(Record::from_rdata(name.clone(), 0, data));
        }
        Ok(Some(response))
    }

    /// Resolve a domain name to a list of IP addresses.
    ///
    /// Returns all A and AAAA records from the first successful lookup.
    pub async fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>, ProxyError> {
        if let Some(cached) = self.cache.get_result(domain) {
            debug!(domain = %domain, "DNS cache hit");
            return cached
                .map_err(|reason| ProxyError::DnsResolutionFailed(format!("{domain}: {reason}")));
        }

        debug!(domain = %domain, "DNS cache miss");
        let (resolved, expires) = match self.transport.lookup_with_expiry(domain).await {
            Ok(answer) if !answer.ips.is_empty() => {
                let now = Instant::now();
                let expires = answer
                    .valid_until
                    .unwrap_or(now + POSITIVE_CACHE_TTL)
                    .min(now + MAX_POSITIVE_CACHE_TTL);
                (Ok(answer.ips), expires)
            }
            Ok(_) => (
                Err("no records returned".to_string()),
                Instant::now() + NEGATIVE_CACHE_TTL,
            ),
            Err(failure) => {
                let now = Instant::now();
                let expires = failure
                    .valid_until
                    .unwrap_or(now + NEGATIVE_CACHE_TTL)
                    .min(now + NEGATIVE_CACHE_TTL);
                let reason = match failure.error {
                    ProxyError::DnsResolutionFailed(message) => message,
                    other => other.to_string(),
                };
                (Err(reason), expires)
            }
        };
        self.cache.insert_result(domain, resolved.clone(), expires);
        resolved.map_err(|reason| ProxyError::DnsResolutionFailed(format!("{domain}: {reason}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingTransport {
        calls: AtomicUsize,
        response: Result<Vec<IpAddr>, &'static str>,
    }
    #[async_trait]
    impl DnsTransport for CountingTransport {
        async fn lookup(&self, _domain: &str) -> Result<Vec<IpAddr>, ProxyError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.response
                .clone()
                .map_err(|e| ProxyError::DnsResolutionFailed(e.into()))
        }
    }

    struct ExpiringTransport {
        calls: AtomicUsize,
        expiry: Instant,
        negative: bool,
    }
    #[async_trait]
    impl DnsTransport for ExpiringTransport {
        async fn lookup(&self, domain: &str) -> Result<Vec<IpAddr>, ProxyError> {
            self.lookup_with_expiry(domain)
                .await
                .map(|answer| answer.ips)
                .map_err(|failure| failure.error)
        }
        async fn lookup_with_expiry(
            &self,
            _domain: &str,
        ) -> Result<super::super::transport::DnsAnswer, super::super::transport::DnsLookupError>
        {
            use super::super::transport::{DnsAnswer, DnsLookupError};
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.negative {
                Err(DnsLookupError {
                    error: ProxyError::DnsResolutionFailed("missing records".into()),
                    valid_until: Some(self.expiry),
                })
            } else {
                Ok(DnsAnswer {
                    ips: vec!["192.0.2.42".parse().unwrap()],
                    valid_until: Some(self.expiry),
                })
            }
        }
    }

    #[tokio::test]
    async fn expired_transport_deadlines_are_not_extended_or_cached() {
        for negative in [false, true] {
            let transport = Arc::new(ExpiringTransport {
                calls: AtomicUsize::new(0),
                expiry: Instant::now(),
                negative,
            });
            let resolver = DnsResolver::with_transport(transport.clone());
            for _ in 0..2 {
                let result = resolver.resolve("expiry.example").await;
                assert_eq!(result.is_err(), negative);
            }
            assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
            assert_eq!(resolver.cache.len(), 0);
        }
    }

    #[tokio::test]
    async fn resolver_cache_is_bounded_and_hits_preserve_lru_order() {
        let transport = Arc::new(CountingTransport {
            calls: AtomicUsize::new(0),
            response: Ok(vec!["192.0.2.42".parse().unwrap()]),
        });
        let resolver = DnsResolver::with_transport(transport.clone());
        for i in 0..512 {
            resolver.resolve(&format!("{i}.example")).await.unwrap();
        }
        resolver.resolve("0.example").await.unwrap();
        resolver.resolve("512.example").await.unwrap();
        assert_eq!(resolver.cache.len(), 512);
        resolver.resolve("0.example").await.unwrap();
        assert_eq!(transport.calls.load(Ordering::Relaxed), 513);
        resolver.resolve("1.example").await.unwrap();
        assert_eq!(transport.calls.load(Ordering::Relaxed), 514);
    }

    #[tokio::test]
    async fn resolver_cache_policy_is_independent_of_lookup_transport() {
        let ips = vec!["192.0.2.42".parse().unwrap()];
        let transport = Arc::new(CountingTransport {
            calls: AtomicUsize::new(0),
            response: Ok(ips.clone()),
        });
        let resolver = DnsResolver::with_transport(transport.clone());
        for name in ["Example.COM.", "example.com", "EXAMPLE.com"] {
            assert_eq!(resolver.resolve(name).await.unwrap(), ips);
        }
        assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
        resolver.resolve("other.example").await.unwrap();
        assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn resolver_negatively_caches_failures_and_empty_transport_answers() {
        for response in [Err("upstream failed"), Ok(Vec::new())] {
            let transport = Arc::new(CountingTransport {
                calls: AtomicUsize::new(0),
                response,
            });
            let resolver = DnsResolver::with_transport(transport.clone());
            for name in ["Example.COM.", "example.com"] {
                let err = resolver.resolve(name).await.unwrap_err();
                let reason = match &transport.response {
                    Err(reason) => *reason,
                    Ok(_) => "no records returned",
                };
                assert!(
                    matches!(err, ProxyError::DnsResolutionFailed(message) if message == format!("{name}: {reason}"))
                );
            }
            assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
        }
    }
}
