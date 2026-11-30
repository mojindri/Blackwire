//! Address-query policy for the intercepted DNS listener.
//! No DNS wire framing or listener lifetime belongs in this module.

use std::net::{IpAddr, Ipv4Addr};

use blackwire_common::ProxyError;

use super::{cache::cache_key, DnsModule};

/// Address record families supported by the interception policy.
#[derive(Debug, Clone, Copy)]
pub enum InterceptQueryType {
    /// An IPv4 address record query.
    A,
    /// An IPv6 address record query.
    Aaaa,
}

/// Policy outcome; the listener remains responsible for DNS framing and TTLs.
#[derive(Debug, PartialEq, Eq)]
pub enum InterceptAnswer {
    /// A synthetic IPv4 address allocated for the queried domain.
    FakeIp(Ipv4Addr),
    /// An eligible FakeIP AAAA query has no IPv6 synthetic pool to answer from.
    NoData,
    /// Real addresses from a bypassed name or when FakeIP is disabled.
    Real(Vec<IpAddr>),
}

impl DnsModule {
    /// Generic record forwarding shares the configured DNS transport, never
    /// choosing a traffic outbound or allocating synthetic address mappings.
    pub async fn query_records(
        &self,
        name: &str,
        kind: hickory_resolver::proto::rr::RecordType,
    ) -> Result<Option<hickory_resolver::proto::op::Message>, ProxyError> {
        self.resolver.query_records(name, kind).await
    }

    /// Shared interception policy for every record type. The listener owns only
    /// framing and request validation; it never chooses another resolver/outbound.
    pub async fn query_intercepted_records(
        &self,
        domain: &str,
        kind: hickory_resolver::proto::rr::RecordType,
    ) -> Result<Option<hickory_resolver::proto::op::Message>, ProxyError> {
        use hickory_resolver::proto::{
            op::{Message, MessageType, OpCode, ResponseCode},
            rr::{
                rdata::{A, AAAA},
                Name, RData, Record, RecordType,
            },
        };
        let mut response = Message::new(0, MessageType::Response, OpCode::Query);
        if matches!(kind, RecordType::AXFR | RecordType::IXFR) {
            response.metadata.response_code = ResponseCode::Refused;
            return Ok(Some(response));
        }
        let name = cache_key(domain);
        let family = match kind {
            RecordType::A => Some(InterceptQueryType::A),
            RecordType::AAAA => Some(InterceptQueryType::Aaaa),
            _ => None,
        };
        if let Some(family) =
            family.filter(|_| self.should_fake(&name) || name.parse::<IpAddr>().is_ok())
        {
            let answer = self.resolve_intercepted(&name, family).await?;
            let ips = match answer {
                InterceptAnswer::FakeIp(ip) => vec![IpAddr::V4(ip)],
                InterceptAnswer::NoData => vec![],
                InterceptAnswer::Real(ips) => ips,
            };
            let name = Name::from_utf8(domain)
                .map_err(|error| ProxyError::DnsResolutionFailed(error.to_string()))?;
            for ip in ips {
                let data = match ip {
                    IpAddr::V4(ip) => RData::A(A(ip)),
                    IpAddr::V6(ip) => RData::AAAA(AAAA(ip)),
                };
                response.add_answer(Record::from_rdata(name.clone(), 0, data));
            }
            return Ok(Some(response));
        }
        self.query_records(&name, kind).await
    }

    /// Decide an intercepted address query without involving traffic routing.
    ///
    /// Eligible A queries allocate FakeIP without polling the real resolver.
    /// Eligible AAAA queries return NoData without allocation or real lookup.
    /// Bypassed/disabled queries resolve real addresses and retain only the
    /// requested family. Lookup failures propagate; they never become FakeIP.
    pub async fn resolve_intercepted(
        &self,
        domain: &str,
        query: InterceptQueryType,
    ) -> Result<InterceptAnswer, ProxyError> {
        let name = cache_key(domain);
        if name.is_empty() {
            return Err(ProxyError::DnsResolutionFailed(
                "empty intercepted DNS name".into(),
            ));
        }
        if self.should_fake(&name) {
            return Ok(match query {
                InterceptQueryType::A => InterceptAnswer::FakeIp(
                    self.resolve_fake(&name)
                        .expect("eligible FakeIP query has a pool"),
                ),
                InterceptQueryType::Aaaa => InterceptAnswer::NoData,
            });
        }
        let mut ips = if let Ok(ip) = name.parse::<IpAddr>() {
            vec![ip]
        } else {
            self.resolve(&name).await?
        };
        ips.retain(|ip| match query {
            InterceptQueryType::A => ip.is_ipv4(),
            InterceptQueryType::Aaaa => ip.is_ipv6(),
        });
        Ok(InterceptAnswer::Real(ips))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{transport::DnsTransport, DnsFallbackPolicy, DnsResolver, FakeIpPool};
    use async_trait::async_trait;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct Transport {
        calls: AtomicUsize,
        fail: bool,
        ips: Vec<IpAddr>,
    }

    #[async_trait]
    impl DnsTransport for Transport {
        async fn lookup(&self, _: &str) -> Result<Vec<IpAddr>, ProxyError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fail {
                Err(ProxyError::DnsResolutionFailed("configured failure".into()))
            } else {
                Ok(self.ips.clone())
            }
        }
    }

    fn fixture(fake: bool, fail: bool) -> (DnsModule, Arc<Transport>) {
        let transport = Arc::new(Transport {
            calls: AtomicUsize::new(0),
            fail,
            ips: vec![
                "192.0.2.42".parse().unwrap(),
                "2001:db8::42".parse().unwrap(),
            ],
        });
        (
            DnsModule {
                resolver: DnsResolver::with_transport(transport.clone()),
                fakeip: fake.then(|| FakeIpPool::new("198.18.0.0/30").unwrap()),
                filter: vec!["bypass.test".into(), "localhost".into()],
                fallback: DnsFallbackPolicy::default(),
            },
            transport,
        )
    }

    #[tokio::test]
    async fn fake_queries_never_poll_real_dns_and_aaaa_never_allocates() {
        let (module, transport) = fixture(true, true);
        assert_eq!(
            module
                .resolve_intercepted("EXAMPLE.TEST.", InterceptQueryType::Aaaa)
                .await
                .unwrap(),
            InterceptAnswer::NoData
        );
        assert_eq!(module.reverse_fake("198.18.0.1".parse().unwrap()), None);
        let first = module
            .resolve_intercepted("EXAMPLE.TEST.", InterceptQueryType::A)
            .await
            .unwrap();
        assert_eq!(
            first,
            InterceptAnswer::FakeIp("198.18.0.1".parse().unwrap())
        );
        assert_eq!(
            module
                .resolve_intercepted("example.test", InterceptQueryType::A)
                .await
                .unwrap(),
            first
        );
        assert_eq!(
            module.reverse_fake("198.18.0.1".parse().unwrap()),
            Some("example.test".into())
        );
        assert_eq!(transport.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn bypass_queries_return_requested_real_family_and_share_one_cache() {
        let (module, transport) = fixture(true, false);
        assert_eq!(module.resolve_fake("CHILD.BYPASS.TEST."), None);
        assert_eq!(
            module
                .resolve_intercepted("CHILD.BYPASS.TEST.", InterceptQueryType::A)
                .await
                .unwrap(),
            InterceptAnswer::Real(vec![transport.ips[0]])
        );
        assert_eq!(
            module
                .resolve_intercepted("child.bypass.test", InterceptQueryType::Aaaa)
                .await
                .unwrap(),
            InterceptAnswer::Real(vec![transport.ips[1]])
        );
        assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
        assert_eq!(module.reverse_fake("198.18.0.1".parse().unwrap()), None);
        // Bypassed queries consume none of the two-slot FakeIP pool.
        let a = module.resolve_fake("a.test").unwrap();
        module.resolve_fake("b.test").unwrap();
        assert_eq!(module.reverse_fake(a), Some("a.test".into()));
    }

    #[tokio::test]
    async fn disabled_fakeip_uses_real_queries_and_bypass_failures_propagate() {
        let (module, transport) = fixture(false, false);
        assert_eq!(
            module
                .resolve_intercepted("example.test", InterceptQueryType::Aaaa)
                .await
                .unwrap(),
            InterceptAnswer::Real(vec![transport.ips[1]])
        );
        assert_eq!(module.resolve_fake("example.test"), None);
        assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
        let (module, transport) = fixture(true, true);
        assert!(
            matches!(module.resolve_intercepted("localhost", InterceptQueryType::A).await, Err(ProxyError::DnsResolutionFailed(reason)) if reason.contains("configured failure"))
        );
        assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
        assert_eq!(module.reverse_fake("198.18.0.1".parse().unwrap()), None);
    }

    #[tokio::test]
    async fn literal_and_empty_queries_never_allocate_or_lookup() {
        let (module, transport) = fixture(true, true);
        for (name, query, expected) in [
            (
                "192.0.2.1",
                InterceptQueryType::A,
                vec!["192.0.2.1".parse().unwrap()],
            ),
            ("192.0.2.1", InterceptQueryType::Aaaa, vec![]),
            (
                "2001:db8::1",
                InterceptQueryType::Aaaa,
                vec!["2001:db8::1".parse().unwrap()],
            ),
            ("2001:db8::1", InterceptQueryType::A, vec![]),
        ] {
            assert_eq!(
                module.resolve_intercepted(name, query).await.unwrap(),
                InterceptAnswer::Real(expected)
            );
        }
        assert!(module
            .resolve_intercepted(".", InterceptQueryType::A)
            .await
            .is_err());
        assert_eq!(transport.calls.load(Ordering::Relaxed), 0);
        assert_eq!(module.reverse_fake("198.18.0.1".parse().unwrap()), None);
    }

    #[tokio::test]
    async fn concurrent_case_variants_share_a_single_mapping() {
        let (module, transport) = fixture(true, true);
        let module = Arc::new(module);
        let mut tasks = tokio::task::JoinSet::new();
        for name in [
            "example.test",
            "EXAMPLE.TEST.",
            "Example.Test",
            "example.test.",
        ] {
            let module = module.clone();
            tasks.spawn(async move {
                module
                    .resolve_intercepted(name, InterceptQueryType::A)
                    .await
                    .unwrap()
            });
        }
        while let Some(answer) = tasks.join_next().await {
            assert_eq!(
                answer.unwrap(),
                InterceptAnswer::FakeIp("198.18.0.1".parse().unwrap())
            );
        }
        assert_eq!(transport.calls.load(Ordering::Relaxed), 0);
    }
}
