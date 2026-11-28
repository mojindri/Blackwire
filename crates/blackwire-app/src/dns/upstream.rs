//! Upstream parsing and system bootstrap through shared socket protection.

use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use url::{Host, Url};

/// Transport description before bootstrap resolution. Keep the TLS name separate
/// from the socket port and preserve the HTTPS request path/query.
pub(super) struct ParsedUpstream {
    host: String,
    connections: Vec<ConnectionConfig>,
}

pub(super) fn parse_upstream(server: &str) -> Option<ParsedUpstream> {
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Some(ParsedUpstream {
            host: ip.to_string(),
            connections: plain_connections(53, true),
        });
    }
    if let Ok(addr) = server.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return None;
        }
        return Some(ParsedUpstream {
            host: addr.ip().to_string(),
            connections: plain_connections(addr.port(), true),
        });
    }

    let url = Url::parse(server).ok()?;
    let default_port = match url.scheme() {
        "udp" | "tcp" => 53,
        "tls" => 853,
        "https" => 443,
        _ => return None,
    };
    // Do not silently drop credentials, fragments or malformed empty ports.
    let authority = server.split_once("://")?.1.split(['/', '?', '#']).next()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || authority.contains('@')
        || authority.ends_with(':')
    {
        return None;
    }
    let host = match url.host()? {
        Host::Domain(name) if !name.is_empty() => name.to_string(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
        _ => return None,
    };
    let port = url.port().unwrap_or(default_port);
    if port == 0 {
        return None;
    }
    if url.scheme() != "https" && (!matches!(url.path(), "" | "/") || url.query().is_some()) {
        return None;
    }
    let connections = match url.scheme() {
        "udp" => plain_connections(port, true),
        "tcp" => plain_connections(port, false),
        "tls" => vec![connection_on_port(
            ConnectionConfig::tls(Arc::from(host.as_str())),
            port,
        )],
        "https" => {
            // Retain the existing '/' default when no DoH path is supplied.
            let mut path = if url.path().is_empty() {
                "/"
            } else {
                url.path()
            }
            .to_string();
            if let Some(query) = url.query() {
                path.push('?');
                path.push_str(query);
            }
            vec![connection_on_port(
                ConnectionConfig::https(Arc::from(host.as_str()), Some(Arc::from(path))),
                port,
            )]
        }
        _ => return None,
    };
    Some(ParsedUpstream { host, connections })
}

fn connection_on_port(mut connection: ConnectionConfig, port: u16) -> ConnectionConfig {
    connection.port = port;
    connection
}

fn plain_connections(port: u16, prefer_udp: bool) -> Vec<ConnectionConfig> {
    let tcp = connection_on_port(ConnectionConfig::tcp(), port);
    if prefer_udp {
        vec![connection_on_port(ConnectionConfig::udp(), port), tcp]
    } else {
        vec![tcp]
    }
}

pub(super) async fn parse_dns_upstream(server: &str) -> Option<NameServerConfig> {
    let upstream = parse_upstream(server)?;
    let ip = match upstream.host.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => blackwire_common::lookup_system_host(
            upstream.host.as_str(),
            upstream.connections[0].port,
        )
        .await
        .ok()?
        .into_iter()
        .next()?
        .ip(),
    };
    Some(NameServerConfig::new(ip, true, upstream.connections))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_ports_protocols_and_ipv6_are_preserved() {
        use hickory_resolver::config::ProtocolConfig;
        for (server, host, port, udp) in [
            ("8.8.8.8", "8.8.8.8", 53, true),
            ("8.8.8.8:5353", "8.8.8.8", 5353, true),
            ("2001:db8::1", "2001:db8::1", 53, true),
            ("[2001:db8::1]:5354", "2001:db8::1", 5354, true),
            ("udp://127.0.0.1:5353", "127.0.0.1", 5353, true),
            ("tcp://[2001:db8::1]:5354", "2001:db8::1", 5354, false),
            ("udp://resolver.example", "resolver.example", 53, true),
            (
                "tcp://resolver.example:5353",
                "resolver.example",
                5353,
                false,
            ),
        ] {
            let upstream = parse_upstream(server).unwrap();
            assert_eq!(upstream.host, host);
            assert!(upstream.connections.iter().all(|c| c.port == port));
            assert_eq!(upstream.connections.len(), if udp { 2 } else { 1 });
            assert_eq!(
                upstream.connections.last().unwrap().protocol,
                ProtocolConfig::Tcp
            );
            if udp {
                assert_eq!(upstream.connections[0].protocol, ProtocolConfig::Udp);
            }
        }
    }

    #[test]
    fn encrypted_upstreams_separate_server_name_port_and_path() {
        use hickory_resolver::config::ProtocolConfig;
        for (server, host, port) in [
            ("tls://resolver.example", "resolver.example", 853),
            ("tls://resolver.example:8853", "resolver.example", 8853),
            ("tls://[2001:db8::1]:8853", "2001:db8::1", 8853),
        ] {
            let upstream = parse_upstream(server).unwrap();
            assert_eq!(upstream.host, host);
            assert_eq!(upstream.connections[0].port, port);
            assert_eq!(
                upstream.connections[0].protocol,
                ProtocolConfig::Tls {
                    server_name: Arc::from(host)
                }
            );
        }
        for (server, host, port, path) in [
            ("https://resolver.example", "resolver.example", 443, "/"),
            (
                "https://resolver.example:8443/dns-query?profile=one",
                "resolver.example",
                8443,
                "/dns-query?profile=one",
            ),
            (
                "https://[2001:db8::1]:8443/dns-query",
                "2001:db8::1",
                8443,
                "/dns-query",
            ),
        ] {
            let upstream = parse_upstream(server).unwrap();
            assert_eq!(upstream.host, host);
            assert_eq!(upstream.connections[0].port, port);
            assert_eq!(
                upstream.connections[0].protocol,
                ProtocolConfig::Https {
                    server_name: Arc::from(host),
                    path: Arc::from(path)
                }
            );
        }
    }

    #[tokio::test]
    async fn hostname_bootstrap_preserves_tls_identity_and_port() {
        use hickory_resolver::config::ProtocolConfig;
        let upstream = parse_dns_upstream("tls://localhost:8853").await.unwrap();
        assert!(upstream.ip.is_loopback());
        assert_eq!(upstream.connections[0].port, 8853);
        assert_eq!(
            upstream.connections[0].protocol,
            ProtocolConfig::Tls {
                server_name: Arc::from("localhost")
            }
        );
        let literal = parse_dns_upstream("https://[2001:db8::1]:8443/dns-query?profile=test")
            .await
            .unwrap();
        assert_eq!(literal.ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(literal.connections[0].port, 8443);
    }

    #[test]
    fn malformed_upstream_authorities_are_rejected() {
        for server in [
            "udp://127.0.0.1:wrong",
            "tcp://resolver.example:65536",
            "tls://resolver.example:",
            "https://resolver.example:0/dns-query",
            "127.0.0.1:0",
            "udp://[::1]:0",
            "https://user:secret@resolver.example/dns-query",
            "tls://resolver.example/path",
            "https://resolver.example/dns-query#fragment",
            "udp:///",
            "quic://resolver.example",
        ] {
            assert!(parse_upstream(server).is_none(), "accepted {server}");
        }
    }
}
