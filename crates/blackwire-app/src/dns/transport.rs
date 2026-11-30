//! DNS lookup transport boundary. Blackwire cache and FakeIP policy live above it.

use super::{policy::DnsFallbackPolicy, runtime::ProtectedRuntime, upstream::parse_dns_upstream};
use super::{DnsQueryPolicy, DnsUpstreamSelection};
use async_trait::async_trait;
use blackwire_common::ProxyError;
use hickory_resolver::proto::{
    op::{Message, MessageType, OpCode},
    rr::RecordType,
};
use hickory_resolver::{
    config::{
        LookupIpStrategy, NameServerConfig, ResolverConfig, ResolverOpts, ServerOrderingStrategy,
    },
    Resolver,
};
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

/// A positive answer with an absolute transport expiry, when available.
#[derive(Debug)]
pub struct DnsAnswer {
    /// Resolved IP addresses in resolver order.
    pub ips: Vec<IpAddr>,
    /// Cache expiry reported by the resolver, when available.
    pub valid_until: Option<Instant>,
}

/// Negative DNS expiry, when known (e.g. an SOA-derived TTL).
#[derive(Debug)]
pub struct DnsLookupError {
    /// Resolution error associated with this result.
    pub error: ProxyError,
    /// Cache expiry reported by the resolver, when available.
    pub valid_until: Option<Instant>,
}

/// Produces real addresses; no Blackwire caching, FakeIP or routing decisions.
#[async_trait]
pub trait DnsTransport: Send + Sync {
    /// DNS error payloads describe the failure; the resolver adds the query name.
    async fn lookup(&self, domain: &str) -> Result<Vec<IpAddr>, ProxyError>;

    /// Record queries share upstream policy but do not pollute the address cache.
    /// None means this custom transport does not support the requested type.
    async fn query_records(
        &self,
        _name: &str,
        _kind: RecordType,
    ) -> Result<Option<Message>, ProxyError> {
        Ok(None)
    }

    /// Existing transports can omit TTL metadata and use resolver fallback policy.
    async fn lookup_with_expiry(&self, domain: &str) -> Result<DnsAnswer, DnsLookupError> {
        self.lookup(domain)
            .await
            .map(|ips| DnsAnswer {
                ips,
                valid_until: None,
            })
            .map_err(|error| DnsLookupError {
                error,
                valid_until: None,
            })
    }
}

/// Hickory owns wire protocols and TLS. Its response cache is disabled;
/// the resolver owns address-result caching with transport expiry metadata.
pub struct HickoryTransport {
    inner: Resolver<ProtectedRuntime>,
}

impl HickoryTransport {
    /// Create an instance with the supplied configuration.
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
        let resolver = if servers.is_empty() {
            build_system_resolver(query)?
        } else {
            match build_custom_config(servers).await {
                Some(config) => {
                    let mut builder =
                        Resolver::builder_with_config(config, ProtectedRuntime::default());
                    apply_query_policy(builder.options_mut(), query);
                    builder.build().map_err(|e| {
                        ProxyError::Protocol(format!("DNS custom resolver build: {e}"))
                    })?
                }
                None if !fallback.invalid_upstreams => {
                    return Err(ProxyError::Protocol(
                        "no usable configured DNS upstreams; system fallback is disabled".into(),
                    ));
                }
                None => {
                    // All operator-configured servers were unparseable.
                    // Fall back to the system resolver (xray uses NewLocalDNSClient()).
                    tracing::warn!(
                        "all configured DNS servers are invalid; \
                         falling back to system resolver — check your config"
                    );
                    build_system_resolver(query)?
                }
            }
        };

        Ok(Self { inner: resolver })
    }
}

#[async_trait]
impl DnsTransport for HickoryTransport {
    async fn query_records(
        &self,
        name: &str,
        kind: RecordType,
    ) -> Result<Option<Message>, ProxyError> {
        use hickory_resolver::net::{DnsError, NetError};
        let response = match self.inner.lookup(name, kind).await {
            Ok(lookup) => lookup.message().clone(),
            Err(NetError::Dns(error)) => {
                let mut response = Message::new(0, MessageType::Response, OpCode::Query);
                match error {
                    DnsError::ResponseCode(code) => response.metadata.response_code = code,
                    DnsError::NoRecordsFound(records) => {
                        response.metadata.response_code = records.response_code;
                        if let Some(authorities) = records.authorities {
                            response.authorities = authorities.to_vec();
                        }
                    }
                    other => return Err(ProxyError::DnsResolutionFailed(other.to_string())),
                }
                response
            }
            Err(error) => return Err(ProxyError::DnsResolutionFailed(error.to_string())),
        };
        Ok(Some(response))
    }

    async fn lookup(&self, domain: &str) -> Result<Vec<IpAddr>, ProxyError> {
        self.lookup_with_expiry(domain)
            .await
            .map(|answer| answer.ips)
            .map_err(|failure| failure.error)
    }

    async fn lookup_with_expiry(&self, domain: &str) -> Result<DnsAnswer, DnsLookupError> {
        let lookup = self.inner.lookup_ip(domain).await.map_err(lookup_failure)?;
        let ips: Vec<_> = lookup.iter().collect();
        if ips.is_empty() {
            return Err(DnsLookupError {
                error: ProxyError::DnsResolutionFailed("no records returned".into()),
                valid_until: None,
            });
        }
        Ok(DnsAnswer {
            ips,
            valid_until: Some(lookup.valid_until()),
        })
    }
}

fn lookup_failure(error: hickory_resolver::net::NetError) -> DnsLookupError {
    use hickory_resolver::net::{DnsError, NetError};
    let valid_until = match &error {
        NetError::Dns(DnsError::NoRecordsFound(records)) => records
            .negative_ttl
            .map(|ttl| Instant::now() + Duration::from_secs(u64::from(ttl))),
        _ => None,
    };
    DnsLookupError {
        error: ProxyError::DnsResolutionFailed(error.to_string()),
        valid_until,
    }
}

/// Build a system resolver using `/etc/resolv.conf` (or OS equivalent).
///
/// This matches xray's `NewLocalDNSClient()` fallback path.
fn build_system_resolver(query: DnsQueryPolicy) -> Result<Resolver<ProtectedRuntime>, ProxyError> {
    let mut builder = Resolver::builder(ProtectedRuntime::default())
        .map_err(|error| ProxyError::Protocol(format!("DNS system configuration: {error}")))?;
    apply_query_policy(builder.options_mut(), query);
    builder
        .build()
        .map_err(|e| ProxyError::Protocol(format!("DNS system resolver build: {e}")))
}

fn apply_query_policy(options: &mut ResolverOpts, query: DnsQueryPolicy) {
    options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    options.cache_size = 0;
    match query.upstream_selection {
        // Preserve system-provided scheduling options in compatibility mode.
        DnsUpstreamSelection::Adaptive => {}
        DnsUpstreamSelection::Ordered => {
            options.server_ordering_strategy = ServerOrderingStrategy::UserProvidedOrder;
            options.num_concurrent_reqs = 1;
        }
    }
    // Hickory's lookup_ip request path does not insert EDNS Client Subnet.
    // Keep EDNS enabled for payload sizing; disabling ECS does not disable EDNS.
}

/// Build a custom resolver config from server address strings.
///
/// Returns `None` if all servers fail to parse (caller falls back to system
/// resolver with a warning).
///
/// Build resolver config from Xray/sing-box style server URLs (`udp://`, `tcp://`,
/// `tls://`, `https://`).
async fn build_custom_config(servers: &[String]) -> Option<ResolverConfig> {
    let mut name_servers: Vec<NameServerConfig> = Vec::new();

    for server in servers {
        if let Some(ns) = parse_dns_upstream(server).await {
            name_servers.push(ns);
        } else {
            tracing::warn!(server = %server, "cannot parse DNS server address; skipping");
        }
    }

    if name_servers.is_empty() {
        return None;
    }

    Some(ResolverConfig::from_parts(None, vec![], name_servers))
}

#[cfg(test)]
mod tests {
    use super::super::resolver::DnsResolver;
    use std::time::{Duration, Instant};

    #[test]
    fn query_options_preserve_adaptive_defaults_and_make_ordered_attempts_serial() {
        use super::*;
        let mut options = ResolverOpts::default();
        let concurrency = options.num_concurrent_reqs;
        let ordering = options.server_ordering_strategy;
        apply_query_policy(&mut options, DnsQueryPolicy::default());
        assert_eq!(options.num_concurrent_reqs, concurrency);
        assert_eq!(options.server_ordering_strategy, ordering);
        apply_query_policy(
            &mut options,
            DnsQueryPolicy {
                upstream_selection: DnsUpstreamSelection::Ordered,
                ..Default::default()
            },
        );
        assert_eq!(options.num_concurrent_reqs, 1);
        assert_eq!(
            options.server_ordering_strategy,
            ServerOrderingStrategy::UserProvidedOrder
        );
        assert_eq!(options.cache_size, 0);
        assert!(options.edns0);
    }

    #[tokio::test]
    async fn ordered_upstreams_stop_on_success_or_server_error_and_omit_ecs() {
        use super::*;
        use crate::dns::{DnsModule, DnsModuleConfig};
        use hickory_resolver::proto::{
            op::{Message, ResponseCode},
            rr::rdata::opt::EdnsCode,
        };
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        for first_fails in [false, true] {
            let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let servers = vec![
                format!("udp://{}", first.local_addr().unwrap()),
                format!("udp://{}", second.local_addr().unwrap()),
            ];
            let counts = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
            let mut responders = Vec::new();
            for (index, socket) in [first, second].into_iter().enumerate() {
                let count = counts[index].clone();
                responders.push(tokio::spawn(async move {
                    let mut buffer = [0; 4096];
                    loop {
                        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                        let request = Message::from_vec(&buffer[..len]).unwrap();
                        let edns = request
                            .edns
                            .as_ref()
                            .expect("EDNS payload sizing must remain enabled");
                        assert!(
                            edns.option(EdnsCode::Subnet).is_none(),
                            "client subnet must not be sent"
                        );
                        count.fetch_add(1, Ordering::Relaxed);
                        let mut response =
                            Message::from_vec(&dns_test_response(&buffer[..len], 60)).unwrap();
                        if index == 0 && first_fails {
                            response.answers.clear();
                            response.metadata.response_code = ResponseCode::ServFail;
                        }
                        socket
                            .send_to(&response.to_vec().unwrap(), peer)
                            .await
                            .unwrap();
                    }
                }));
            }
            let module = DnsModule::new_with_policy(
                DnsModuleConfig {
                    servers,
                    ..Default::default()
                },
                DnsFallbackPolicy::STRICT,
                DnsQueryPolicy {
                    upstream_selection: DnsUpstreamSelection::Ordered,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let result = tokio::time::timeout(
                Duration::from_secs(3),
                module.resolve("ordered-policy.example."),
            )
            .await;
            // Stop fixture tasks even if the wire assertions/lookup fail.
            for responder in responders {
                responder.abort();
            }
            let result = result.expect("ordered DNS lookup timed out");
            if first_fails {
                assert!(
                    matches!(result, Err(ProxyError::DnsResolutionFailed(reason)) if reason.contains("Server Failure"))
                );
            } else {
                let ips = result.unwrap();
                assert!(ips.contains(&"192.0.2.42".parse().unwrap()));
                assert!(ips.contains(&"2001:db8::42".parse().unwrap()));
            }
            assert!(counts[0].load(Ordering::Relaxed) > 0);
            assert_eq!(
                counts[1].load(Ordering::Relaxed),
                0,
                "ordered policy raced or retried a DNS error through another upstream"
            );
        }
    }

    #[tokio::test]
    async fn ordered_tcp_upstreams_fail_over_after_connection_refusal() {
        use super::*;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused_address = refused.local_addr().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(refused);
        let responder = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                connections.spawn(async move {
                    while let Ok(len) = stream.read_u16().await {
                        let mut packet = vec![0; len as usize];
                        stream.read_exact(&mut packet).await.unwrap();
                        let response = dns_test_response(&packet, 60);
                        stream.write_u16(response.len() as u16).await.unwrap();
                        stream.write_all(&response).await.unwrap();
                    }
                });
            }
        });
        let transport = HickoryTransport::new_with_policy(
            &[
                format!("tcp://{refused_address}"),
                format!("tcp://{address}"),
            ],
            DnsFallbackPolicy::STRICT,
            DnsQueryPolicy {
                upstream_selection: DnsUpstreamSelection::Ordered,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            transport.lookup("ordered-refusal.example."),
        )
        .await;
        responder.abort();
        let ips = result.expect("ordered TCP failover timed out").unwrap();
        assert!(ips.contains(&"192.0.2.42".parse().unwrap()));
        assert!(ips.contains(&"2001:db8::42".parse().unwrap()));
    }

    #[tokio::test]
    async fn adaptive_custom_upstreams_retain_parallel_queries() {
        use super::*;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let counts = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        let mut servers = Vec::new();
        let mut responders = Vec::new();
        for count in &counts {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            servers.push(format!("udp://{}", socket.local_addr().unwrap()));
            let count = count.clone();
            let barrier = barrier.clone();
            responders.push(tokio::spawn(async move {
                let mut buffer = [0; 4096];
                loop {
                    let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                    count.fetch_add(1, Ordering::Relaxed);
                    // Neither upstream answers until both have received a query.
                    barrier.wait().await;
                    socket
                        .send_to(&dns_test_response(&buffer[..len], 60), peer)
                        .await
                        .unwrap();
                }
            }));
        }
        let transport = HickoryTransport::new(&servers).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            transport.lookup("adaptive-policy.example."),
        )
        .await;
        for responder in responders {
            responder.abort();
        }
        assert!(!result
            .expect("adaptive parallel lookup timed out")
            .unwrap()
            .is_empty());
        assert!(counts.iter().all(|count| count.load(Ordering::Relaxed) > 0));
    }

    fn dns_test_response(packet: &[u8], ttl: u32) -> Vec<u8> {
        use hickory_resolver::proto::{
            op::{Message, MessageType},
            rr::{
                rdata::{A, AAAA},
                RData, Record, RecordType,
            },
        };
        let mut message = Message::from_vec(packet).unwrap();
        message.metadata.message_type = MessageType::Response;
        message.metadata.recursion_available = true;
        for query in message.queries.clone() {
            let data = match query.query_type() {
                RecordType::A => RData::A(A("192.0.2.42".parse().unwrap())),
                RecordType::AAAA => RData::AAAA(AAAA("2001:db8::42".parse().unwrap())),
                _ => continue,
            };
            message.add_answer(Record::from_rdata(query.name().clone(), ttl, data));
        }
        message.to_vec().unwrap()
    }

    async fn assert_local_resolution(server: String) {
        let resolver = DnsResolver::new(&[server]).await.unwrap();
        let ips = tokio::time::timeout(
            Duration::from_secs(3),
            resolver.resolve("port-test.example."),
        )
        .await
        .expect("custom-port DNS lookup timed out")
        .unwrap();
        assert!(ips.contains(&"192.0.2.42".parse().unwrap()));
        assert!(ips.contains(&"2001:db8::42".parse().unwrap()));
    }

    #[tokio::test]
    async fn udp_queries_reach_custom_upstream_port() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                socket
                    .send_to(&dns_test_response(&buffer[..len], 60), peer)
                    .await
                    .unwrap();
            }
        });
        assert_local_resolution(format!("udp://{address}")).await;
        // Bare SocketAddr form must preserve the same custom port too.
        assert_local_resolution(address.to_string()).await;
        responder.abort();
    }

    #[tokio::test]
    async fn zero_ttl_answers_are_not_retained_by_module_or_transport() {
        use crate::dns::{DnsModule, DnsModuleConfig};
        use std::sync::{
            atomic::{AtomicU32, AtomicUsize, Ordering},
            Arc,
        };
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let observed = queries.clone();
        let ttl = Arc::new(AtomicU32::new(60));
        let wire_ttl = ttl.clone();
        let responder = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                observed.fetch_add(1, Ordering::Relaxed);
                socket
                    .send_to(
                        &dns_test_response(&buffer[..len], wire_ttl.load(Ordering::Relaxed)),
                        peer,
                    )
                    .await
                    .unwrap();
            }
        });
        let transport = super::HickoryTransport::new(&[format!("udp://{address}")])
            .await
            .unwrap();
        use super::DnsTransport;
        tokio::time::timeout(
            Duration::from_secs(3),
            transport.lookup("transport.example."),
        )
        .await
        .unwrap()
        .unwrap();
        let before = queries.load(Ordering::Relaxed);
        tokio::time::timeout(
            Duration::from_secs(3),
            transport.lookup("transport.example."),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            queries.load(Ordering::Relaxed) > before,
            "transport retained its own DNS cache"
        );
        ttl.store(0, Ordering::Relaxed);
        let module = DnsModule::new(DnsModuleConfig {
            servers: vec![format!("udp://{address}")],
            fake_ip_enabled: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let fake = module.resolve_fake("port-test.example").unwrap();
        let first =
            tokio::time::timeout(Duration::from_secs(3), module.resolve("port-test.example."))
                .await
                .unwrap()
                .unwrap();
        let before = queries.load(Ordering::Relaxed);
        assert!(before > 0);
        let second =
            tokio::time::timeout(Duration::from_secs(3), module.resolve("port-test.example."))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(first, second);
        assert!(
            queries.load(Ordering::Relaxed) > before,
            "zero TTL answer was served from cache"
        );
        assert_eq!(module.resolve_fake("port-test.example"), Some(fake));
        assert_eq!(
            module.reverse_fake(fake).as_deref(),
            Some("port-test.example")
        );
        responder.abort();
    }

    #[test]
    fn negative_dns_ttl_is_preserved_in_transport_metadata() {
        use hickory_resolver::{
            net::{DnsError, NetError, NoRecords},
            proto::op::{Query, ResponseCode},
        };
        for ttl in [0, 1, 300] {
            let mut records = NoRecords::new(Query::default(), ResponseCode::NXDomain);
            records.negative_ttl = Some(ttl);
            let before = Instant::now();
            let failure = super::lookup_failure(NetError::Dns(DnsError::NoRecordsFound(records)));
            let after = Instant::now();
            let expiry = failure.valid_until.unwrap();
            let duration = Duration::from_secs(u64::from(ttl));
            assert!(expiry >= before + duration && expiry <= after + duration);
        }
        assert!(
            super::lookup_failure(hickory_resolver::net::NetError::Timeout)
                .valid_until
                .is_none()
        );
    }

    #[tokio::test]
    async fn tcp_queries_reach_custom_upstream_port() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                connections.spawn(async move {
                    while let Ok(len) = stream.read_u16().await {
                        let mut packet = vec![0; len as usize];
                        stream.read_exact(&mut packet).await.unwrap();
                        let response = dns_test_response(&packet, 60);
                        stream.write_u16(response.len() as u16).await.unwrap();
                        stream.write_all(&response).await.unwrap();
                    }
                });
            }
        });
        assert_local_resolution(format!("tcp://{address}")).await;
        responder.abort();
    }

    #[tokio::test]
    async fn invalid_upstream_fallback_is_explicit_and_strict_construction_fails() {
        use super::{DnsFallbackPolicy, HickoryTransport};
        use blackwire_common::ProxyError;
        let servers = vec!["udp://127.0.0.1:invalid".into()];
        assert!(HickoryTransport::new(&servers).await.is_ok());
        let error = HickoryTransport::new_with_fallback(&servers, DnsFallbackPolicy::STRICT)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(error, ProxyError::Protocol(message) if message.contains("fallback is disabled"))
        );
        // Empty server configuration selects system DNS as primary, even in strict mode.
        assert!(
            HickoryTransport::new_with_fallback(&[], DnsFallbackPolicy::STRICT)
                .await
                .is_ok()
        );
        let mixed = vec![servers[0].clone(), "udp://127.0.0.1:5353".into()];
        assert!(
            HickoryTransport::new_with_fallback(&mixed, DnsFallbackPolicy::STRICT)
                .await
                .is_ok()
        );
    }

    /// Resolver builds without panicking when given empty server list.
    #[tokio::test]
    async fn resolver_builds_system() {
        let r = DnsResolver::new(&[]).await;
        assert!(r.is_ok());
    }

    /// Resolver builds without panicking with a valid upstream IP.
    #[tokio::test]
    async fn resolver_builds_custom_ip() {
        let r = DnsResolver::new(&["8.8.8.8".to_string()]).await;
        assert!(r.is_ok());
    }

    /// Resolver builds with a DoH URL (Xray/sing-box style).
    #[tokio::test]
    async fn resolver_builds_with_doh() {
        let r = DnsResolver::new(&["https://dns.google/dns-query".to_string()]).await;
        assert!(r.is_ok());
    }
}
