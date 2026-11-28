use super::*;
use crate::connect::PROTECTION_TEST_LOCK;
use hickory_resolver::{
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    proto::{
        op::{Message, MessageType, ResponseCode},
        rr::{
            rdata::{A, AAAA},
            RData, Record, RecordType,
        },
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

#[test]
fn protection_selection_includes_explicit_inherited_and_interface_policy() {
    assert!(!needs_protection(None, None, None));
    assert!(needs_protection(Some(42), None, None));
    assert!(needs_protection(None, Some(42), None));
    assert!(needs_protection(None, None, Some(1)));
    assert!(needs_protection(Some(0), Some(42), None));
}
#[tokio::test]
async fn endpoint_forms_preserve_scopes_ports_and_order_without_dns() {
    let _guard = PROTECTION_TEST_LOCK.lock().await;
    async fn endpoints(value: impl ToEndpoints) -> Vec<SocketAddr> {
        // A mark requests protected DNS, but literal inputs must not need sockets.
        value
            .to_endpoints()
            .unwrap()
            .resolve(Some(42))
            .await
            .unwrap()
    }
    let ipv4: Ipv4Addr = "192.0.2.1".parse().unwrap();
    let ipv6: Ipv6Addr = "fe80::1".parse().unwrap();
    let v4 = SocketAddrV4::new(ipv4, 80);
    let v6 = SocketAddrV6::new(ipv6, 443, 9, 7);
    assert_eq!(endpoints(v4).await, vec![SocketAddr::V4(v4)]);
    assert_eq!(endpoints(v6).await, vec![SocketAddr::V6(v6)]);
    assert_eq!(endpoints((ipv4, 53)).await[0].port(), 53);
    assert_eq!(endpoints((IpAddr::V6(ipv6), 53)).await[0].ip(), ipv6);
    assert_eq!(endpoints((ipv6, 53)).await[0].port(), 53);
    assert_eq!(endpoints(("192.0.2.1", 123)).await[0].port(), 123);
    assert_eq!(
        endpoints(("192.0.2.1".to_string(), 123)).await[0].port(),
        123
    );
    assert_eq!(
        endpoints("[fe80::1%7]:5353").await[0],
        SocketAddr::V6(SocketAddrV6::new(ipv6, 5353, 0, 7))
    );
    let addresses = [SocketAddr::V6(v6), SocketAddr::V4(v4)];
    assert_eq!(endpoints(&addresses[..]).await, addresses);
    assert!(endpoints(&[][..] as &[SocketAddr]).await.is_empty());
    assert_eq!(
        endpoints("192.0.2.1:80".to_string()).await,
        vec![SocketAddr::V4(v4)]
    );
    for bad in [
        "missing-port",
        "host:bad",
        "host:65536",
        "::1:80",
        "[example.test]:53",
        ":53",
    ] {
        assert!(bad.to_endpoints().is_err(), "accepted {bad}");
    }
}
#[tokio::test]
async fn system_lookup_keeps_os_hosts_semantics_and_rejects_invalid_names() {
    let _guard = PROTECTION_TEST_LOCK.lock().await;
    let addresses = lookup_system_host("localhost", 5353).await.unwrap();
    assert!(!addresses.is_empty());
    assert!(addresses
        .iter()
        .all(|addr| addr.ip().is_loopback() && addr.port() == 5353));
    assert!(matches!(
        lookup_system_host("bad\0host", 53).await,
        Err(ProxyError::DnsResolutionFailed(_))
    ));
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn named_ipv6_scope_is_resolved_locally() {
    let _guard = PROTECTION_TEST_LOCK.lock().await;
    let name = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let host = format!("fe80::1%{name}");
    let addr = lookup_host_with_mark(&host, 443, Some(42)).await.unwrap();
    let SocketAddr::V6(addr) = addr[0] else {
        panic!("expected scoped IPv6");
    };
    assert_eq!(addr.scope_id(), interface_index(name).unwrap());
    assert_eq!(addr.port(), 443);
    let authority = format!("[{host}]:443");
    let endpoints = authority
        .to_endpoints()
        .unwrap()
        .resolve(Some(42))
        .await
        .unwrap();
    assert_eq!(endpoints, vec![SocketAddr::V6(addr)]);
}
fn resolver(address: SocketAddr, tcp: bool) -> Resolver<ProtectedDnsRuntime> {
    let mut connection = if tcp {
        ConnectionConfig::tcp()
    } else {
        ConnectionConfig::udp()
    };
    connection.port = address.port();
    let config = ResolverConfig::from_parts(
        None,
        vec![],
        vec![NameServerConfig::new(address.ip(), true, vec![connection])],
    );
    let mut builder = Resolver::builder_with_config(config, ProtectedDnsRuntime::default());
    builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    builder.options_mut().cache_size = 0;
    builder.options_mut().attempts = 1;
    builder.options_mut().timeout = Duration::from_millis(100);
    builder.build().unwrap()
}
fn response(packet: &[u8], reject: bool) -> Vec<u8> {
    let mut message = Message::from_vec(packet).unwrap();
    message.metadata.message_type = MessageType::Response;
    message.metadata.recursion_available = true;
    if reject {
        message.metadata.response_code = ResponseCode::NXDomain;
    } else {
        for query in message.queries.clone() {
            let data = match query.query_type() {
                RecordType::A => RData::A(A("192.0.2.42".parse().unwrap())),
                RecordType::AAAA => RData::AAAA(AAAA("2001:db8::42".parse().unwrap())),
                _ => continue,
            };
            message.add_answer(Record::from_rdata(query.name().clone(), 60, data));
        }
    }
    message.to_vec().unwrap()
}
struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}
#[tokio::test]
async fn protected_bootstrap_uses_local_udp_and_tcp_dns_preserving_both_families() {
    let _guard = PROTECTION_TEST_LOCK.lock().await;
    for tcp in [false, true] {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = if tcp {
            listener.local_addr().unwrap()
        } else {
            udp.local_addr().unwrap()
        };
        let _task = Task(tokio::spawn(async move {
            if tcp {
                let mut jobs = tokio::task::JoinSet::new();
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    jobs.spawn(async move {
                        while let Ok(length) = stream.read_u16().await {
                            let mut data = vec![0; length as usize];
                            stream.read_exact(&mut data).await.unwrap();
                            let reply = response(&data, false);
                            stream.write_u16(reply.len() as u16).await.unwrap();
                            stream.write_all(&reply).await.unwrap();
                        }
                    });
                }
            } else {
                let mut buffer = [0; 4096];
                loop {
                    let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
                    udp.send_to(&response(&buffer[..n], false), peer)
                        .await
                        .unwrap();
                }
            }
        }));
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            lookup_protected(&resolver(address, tcp), "bootstrap.test.", 8443),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.contains(&"192.0.2.42:8443".parse().unwrap()));
        assert!(result.contains(&"[2001:db8::42]:8443".parse().unwrap()));
    }
}
#[tokio::test]
async fn protected_dns_errors_propagate_and_do_not_select_another_resolver() {
    let _guard = PROTECTION_TEST_LOCK.lock().await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let _task = Task(tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (n, peer) = socket.recv_from(&mut buffer).await.unwrap();
            socket
                .send_to(&response(&buffer[..n], true), peer)
                .await
                .unwrap();
        }
    }));
    let result = lookup_protected(&resolver(address, false), "bootstrap.test.", 443).await;
    assert!(
        matches!(result, Err(ProxyError::DnsResolutionFailed(reason)) if reason.contains("bootstrap.test."))
    );
}
