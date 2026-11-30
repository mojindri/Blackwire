//! Real traffic destination lookups. Proxy-server/upstream bootstrap remains separate.

use std::net::{IpAddr, SocketAddr};

use blackwire_common::{Address, ProxyError};

use super::{policy::lookup_for_routing, DnsModule};

/// Lookup intent preserves the different error and timeout rules of consumers.
#[derive(Clone, Copy)]
pub enum LookupPurpose {
    /// Traffic lookup: propagate configured DNS failures without system retry.
    Destination,
    /// Foreground IP-rule probe with configured routing fallback/deadlines.
    Routing,
    /// Background IP-rule probe with configured prefetch fallback/deadlines.
    Prefetch,
}

/// Selection for single-address UDP consumers; TCP ordering stays with the outbound.
#[derive(Clone, Copy)]
pub enum AddressSelection {
    /// Select the first eligible resolved address.
    First,
    /// Prefer an IPv4 address when one is available.
    PreferIpv4,
}

/// Borrow the shared DNS module rather than owning another resolver/cache.
pub struct DestinationResolver<'a> {
    dns: Option<&'a DnsModule>,
}

impl<'a> DestinationResolver<'a> {
    /// Create a destination resolver using the optional configured DNS module.
    pub fn new(dns: Option<&'a DnsModule>) -> Self {
        Self { dns }
    }

    /// Resolve a hostname using the policy for the requested lookup purpose.
    pub async fn resolve_domain(
        &self,
        name: &str,
        purpose: LookupPurpose,
    ) -> Result<Vec<IpAddr>, ProxyError> {
        match purpose {
            LookupPurpose::Destination => match self.dns {
                Some(dns) => dns.resolve(name).await,
                None => lookup_system_ips(name).await,
            },
            LookupPurpose::Routing | LookupPurpose::Prefetch => {
                lookup_for_routing(self.dns, name, purpose).await
            }
        }
    }

    /// Return every answer in resolver order, preserving the requested port.
    /// Literal IPv4 and IPv6 addresses bypass DNS.
    pub async fn resolve_all(&self, dest: &Address) -> Result<Vec<SocketAddr>, ProxyError> {
        match dest {
            Address::Ipv4(ip, port) => Ok(vec![SocketAddr::new((*ip).into(), *port)]),
            Address::Ipv6(ip, port) => Ok(vec![SocketAddr::new((*ip).into(), *port)]),
            Address::Domain(name, port) if self.dns.is_none() => {
                lookup_system_addresses(name, *port).await
            }
            Address::Domain(name, port) => Ok(self
                .resolve_domain(name, LookupPurpose::Destination)
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect()),
        }
    }

    /// Resolve a destination and select one eligible socket address.
    pub async fn resolve_one(
        &self,
        dest: &Address,
        selection: AddressSelection,
    ) -> Result<SocketAddr, ProxyError> {
        let addrs = self.resolve_all(dest).await?;
        select_address(&addrs, selection).ok_or_else(|| {
            let name = match dest {
                Address::Domain(name, _) => name.clone(),
                _ => dest.to_string(),
            };
            let reason = if self.dns.is_some() {
                format!("{name}: no records")
            } else {
                name
            };
            ProxyError::DnsResolutionFailed(reason)
        })
    }
}

fn select_address(addrs: &[SocketAddr], selection: AddressSelection) -> Option<SocketAddr> {
    match selection {
        AddressSelection::First => addrs.first().copied(),
        AddressSelection::PreferIpv4 => addrs
            .iter()
            .find(|addr| addr.is_ipv4())
            .or_else(|| addrs.first())
            .copied(),
    }
}

pub(super) async fn lookup_system_ips(name: &str) -> Result<Vec<IpAddr>, ProxyError> {
    Ok(lookup_system_addresses(name, 0)
        .await?
        .into_iter()
        .map(|addr| addr.ip())
        .collect())
}

async fn lookup_system_addresses(name: &str, port: u16) -> Result<Vec<SocketAddr>, ProxyError> {
    blackwire_common::lookup_system_host(name, port).await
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

    struct Answers {
        ips: Vec<IpAddr>,
        failure: bool,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl DnsTransport for Answers {
        async fn lookup(&self, _: &str) -> Result<Vec<IpAddr>, ProxyError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.failure {
                Err(ProxyError::DnsResolutionFailed("configured failure".into()))
            } else {
                Ok(self.ips.clone())
            }
        }
    }

    fn module(transport: Arc<Answers>, policy: DnsFallbackPolicy) -> DnsModule {
        DnsModule {
            resolver: DnsResolver::with_transport(transport),
            fakeip: Some(FakeIpPool::new("198.18.0.0/15").unwrap()),
            filter: vec![],
            fallback: policy,
        }
    }

    fn answers(ips: &[&str], failure: bool) -> Arc<Answers> {
        Arc::new(Answers {
            ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            failure,
            calls: AtomicUsize::new(0),
        })
    }

    #[tokio::test]
    async fn traffic_and_routing_share_real_cache_preserve_order_and_ports() {
        let transport = answers(&["2001:db8::2", "192.0.2.2", "192.0.2.3"], false);
        let dns = module(transport.clone(), DnsFallbackPolicy::STRICT);
        let resolver = DestinationResolver::new(Some(&dns));
        dns.resolve_fake("example.test").unwrap();
        let all = resolver
            .resolve_all(&Address::Domain("example.test".into(), 443))
            .await
            .unwrap();
        assert_eq!(
            all,
            vec![
                "[2001:db8::2]:443".parse().unwrap(),
                "192.0.2.2:443".parse().unwrap(),
                "192.0.2.3:443".parse().unwrap()
            ]
        );
        for purpose in [LookupPurpose::Routing, LookupPurpose::Prefetch] {
            assert_eq!(
                resolver
                    .resolve_domain("EXAMPLE.TEST.", purpose)
                    .await
                    .unwrap(),
                transport.ips
            );
        }
        let dest = Address::Domain("example.test".into(), 53);
        assert_eq!(
            resolver
                .resolve_one(&dest, AddressSelection::First)
                .await
                .unwrap(),
            "[2001:db8::2]:53".parse().unwrap()
        );
        assert_eq!(
            resolver
                .resolve_one(&dest, AddressSelection::PreferIpv4)
                .await
                .unwrap(),
            "192.0.2.2:53".parse().unwrap()
        );
        assert_eq!(transport.calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn literals_bypass_lookup_and_ipv4_preference_retains_ipv6_only_answers() {
        let transport = answers(&["2001:db8::2", "2001:db8::3"], false);
        let dns = module(transport.clone(), DnsFallbackPolicy::STRICT);
        let resolver = DestinationResolver::new(Some(&dns));
        for dest in [
            Address::Ipv4("192.0.2.5".parse().unwrap(), 80),
            Address::Ipv6("2001:db8::5".parse().unwrap(), 80),
        ] {
            assert_eq!(
                resolver.resolve_all(&dest).await.unwrap()[0].to_string(),
                dest.to_string()
            );
        }
        assert_eq!(transport.calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            resolver
                .resolve_one(
                    &Address::Domain("example.test".into(), 53),
                    AddressSelection::PreferIpv4
                )
                .await
                .unwrap(),
            "[2001:db8::2]:53".parse().unwrap()
        );
    }

    #[tokio::test]
    async fn destination_failures_never_use_routing_fallback_and_empty_answers_fail() {
        for failure in [false, true] {
            let transport = answers(&[], failure);
            let dns = module(transport, DnsFallbackPolicy::default());
            let result = DestinationResolver::new(Some(&dns))
                .resolve_one(
                    &Address::Domain("localhost".into(), 53),
                    AddressSelection::First,
                )
                .await;
            let Err(ProxyError::DnsResolutionFailed(reason)) = result else {
                panic!("configured DNS failure must propagate even when OS localhost resolves");
            };
            assert!(reason.contains(if failure {
                "configured failure"
            } else {
                "no records"
            }));
        }
    }

    #[tokio::test]
    async fn system_primary_preserves_port_and_reports_lookup_errors() {
        let resolver = DestinationResolver::new(None);
        let addresses = resolver
            .resolve_all(&Address::Domain("localhost".into(), 5353))
            .await
            .unwrap();
        assert!(!addresses.is_empty());
        assert!(addresses
            .iter()
            .all(|addr| addr.port() == 5353 && addr.ip().is_loopback()));
        assert!(matches!(
            resolver
                .resolve_all(&Address::Domain("bad\0host".into(), 80))
                .await,
            Err(ProxyError::DnsResolutionFailed(_))
        ));
    }
}
