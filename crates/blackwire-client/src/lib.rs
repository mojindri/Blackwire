//! Client-only runtime assembly for full-device Blackwire operation.
//!
//! The proxy protocols and TUN implementation remain shared crates. This crate
//! owns the client product boundary: validating a local SOCKS interception
//! endpoint, creating the OS TUN device, and applying protected egress policy.

use std::time::Duration;

use anyhow::{Context, Result};
use blackwire_common::{
    clear_outbound_bypass_mark, clear_outbound_interface_index, set_outbound_bypass_mark,
    set_outbound_interface_name,
};
use blackwire_config::schema::{Config, Protocol};
use blackwire_transport::{TunBatchConfig, TunConfig};
use validator::Validate;

/// A validated client configuration split into proxy-core and OS-capture parts.
pub struct ClientConfig {
    /// Shared proxy runtime configuration, with TUN ownership removed.
    pub proxy: Config,
    /// Client-owned OS TUN configuration.
    pub tun: TunConfig,
}

impl ClientConfig {
    /// Validate and split a complete client configuration.
    pub fn from_config(mut config: Config) -> Result<Self> {
        config
            .validate()
            .context("client configuration validation failed")?;
        let source = config
            .tun
            .take()
            .context("client configuration requires a top-level 'tun' section")?;

        let has_redirect_inbound = config.inbounds.iter().any(|inbound| {
            inbound.protocol == Protocol::Socks
                && inbound.port == source.redirect_port
                && inbound.listen.is_loopback()
        });
        anyhow::ensure!(
            has_redirect_inbound,
            "TUN redirectPort {} requires a loopback SOCKS inbound on the same port",
            source.redirect_port
        );
        anyhow::ensure!(source.dns_port != 0, "TUN dnsPort must not be zero");
        // Interception and traffic must share one module, even with system DNS.
        config.dns.get_or_insert_with(Default::default);

        let tun = TunConfig {
            name: source.name,
            address: source
                .address
                .parse()
                .with_context(|| format!("invalid TUN address '{}'", source.address))?,
            netmask: source
                .netmask
                .parse()
                .with_context(|| format!("invalid TUN netmask '{}'", source.netmask))?,
            mtu: source.mtu,
            bypass_mark: source.bypass_mark,
            outbound_interface: source.outbound_interface,
            redirect_port: source.redirect_port,
            dns_port: source.dns_port,
            wintun_file: source.wintun_file,
            batch: TunBatchConfig {
                enabled: source.batch.enabled,
                max_packets: source.batch.max_packets,
                max_delay: Duration::from_micros(source.batch.max_delay_us),
                latency_flush_bytes: source.batch.latency_flush_bytes,
            },
            udp_max_sessions: source.sessions.udp_max,
            udp_idle_timeout: Duration::from_secs(source.sessions.udp_idle_timeout_sec),
            tcp_max_sessions: source.sessions.tcp_max,
        };

        Ok(Self { proxy: config, tun })
    }
}

/// Process-wide protected-egress settings owned by the client lifetime.
pub struct ProtectedEgressGuard {
    has_mark: bool,
    has_interface: bool,
}

impl ProtectedEgressGuard {
    /// Apply the bypass mark and optional physical interface before TUN routes
    /// begin capturing traffic.
    pub fn apply(config: &TunConfig) -> Result<Self> {
        set_outbound_bypass_mark(config.bypass_mark);
        let has_interface = if let Some(interface) = &config.outbound_interface {
            if let Err(error) = set_outbound_interface_name(interface) {
                clear_outbound_bypass_mark();
                return Err(error)
                    .with_context(|| format!("invalid TUN outbound interface '{interface}'"));
            }
            true
        } else {
            false
        };
        Ok(Self {
            has_mark: true,
            has_interface,
        })
    }
}

impl Drop for ProtectedEgressGuard {
    fn drop(&mut self) {
        if self.has_mark {
            clear_outbound_bypass_mark();
        }
        if self.has_interface {
            clear_outbound_interface_index();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ClientConfig;
    use blackwire_config::schema::Config;

    fn parse(value: serde_json::Value) -> Config {
        serde_json::from_value(value).expect("valid fixture")
    }

    #[test]
    fn client_config_requires_tun() {
        let config = parse(serde_json::json!({
            "inbounds": [],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }));
        assert!(ClientConfig::from_config(config).is_err());
    }

    #[test]
    fn client_config_requires_matching_loopback_socks_inbound() {
        let config = parse(serde_json::json!({
            "tun": { "redirectPort": 12345 },
            "inbounds": [{
                "tag": "local-http", "protocol": "http",
                "listen": "127.0.0.1", "port": 12345
            }],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }));
        assert!(ClientConfig::from_config(config).is_err());
    }

    #[test]
    fn client_config_extracts_tun_from_proxy_core() {
        let config = parse(serde_json::json!({
            "tun": { "redirectPort": 12345, "dnsPort": 5300 },
            "inbounds": [{
                "tag": "tun-socks", "protocol": "socks",
                "listen": "127.0.0.1", "port": 12345
            }],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        }));
        let client = ClientConfig::from_config(config).expect("client config");
        assert!(client.proxy.tun.is_none());
        assert_eq!(client.tun.redirect_port, 12345);
        assert_eq!(client.tun.dns_port, 5300);
        assert!(client.proxy.dns.is_some());
    }

    #[test]
    fn client_rejects_zero_dns_port_before_runtime_startup() {
        let config = parse(serde_json::json!({
            "tun": { "redirectPort": 12345, "dnsPort": 0 },
            "inbounds": [{"tag": "tun-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 12345}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }));
        assert!(ClientConfig::from_config(config).is_err());
    }

    #[tokio::test]
    async fn tun_udp_uses_instance_routing_and_returns_wire_reply() {
        use blackwire_core::Instance;
        use blackwire_transport::tun::{
            build_udp_response_packet, parse_ip_packet, IpPacket, TransportProtocol, UdpNatTable,
        };
        use std::sync::Arc;
        let remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = remote.local_addr().unwrap();
        let config = parse(serde_json::json!({
            "inbounds": [],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }));
        let instance = Instance::from_config(Arc::new(config)).await.unwrap();
        let mut table = UdpNatTable::new(0, std::time::Duration::from_secs(60), 4)
            .with_dispatcher(instance.dispatcher(), "tun-socks");
        let request = IpPacket {
            src: destination.ip(),
            dst: "10.0.0.2".parse().unwrap(),
            src_port: destination.port(),
            dst_port: 12345,
            protocol: TransportProtocol::Udp,
            header_len: 0,
            payload_offset: 0,
            transport_offset: 0,
            payload_len: 0,
            tcp_seq: None,
            tcp_ack: None,
            tcp_flags: None,
        };
        let raw = build_udp_response_packet(&request, b"ping").unwrap();
        let packet = parse_ip_packet(&raw).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        table.forward(&packet, &raw, &tx).await.unwrap();
        let mut buf = [0; 32];
        let (n, source) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            remote.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..n], b"ping");
        remote.send_to(b"pong", source).await.unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let packet = parse_ip_packet(&reply).unwrap();
        assert_eq!(packet.src, destination.ip());
        assert_eq!(packet.src_port, destination.port());
        assert_eq!(packet.dst_port, 12345);
        assert_eq!(packet.payload(&reply).unwrap(), b"pong");
    }

    #[tokio::test]
    async fn tun_udp_persistent_session_reuses_port_and_accepts_multiple_replies() {
        use blackwire_core::Instance;
        use blackwire_transport::tun::{
            build_udp_response_packet, parse_ip_packet, IpPacket, TransportProtocol, UdpNatTable,
        };
        use std::sync::Arc;
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let remote = tokio::net::UdpSocket::bind(bind).await.unwrap();
            let destination = remote.local_addr().unwrap();
            let client_ip = if destination.is_ipv6() {
                "fd00::2"
            } else {
                "10.0.0.2"
            };
            let instance = Instance::from_config(Arc::new(parse(serde_json::json!({
                "inbounds": [], "outbounds": [{"tag":"direct","protocol":"freedom"}]
            }))))
            .await
            .unwrap();
            let mut table = UdpNatTable::new(0, std::time::Duration::from_secs(60), 4)
                .with_dispatcher(instance.dispatcher(), "tun-socks");
            let request = IpPacket {
                src: destination.ip(),
                dst: client_ip.parse().unwrap(),
                src_port: destination.port(),
                dst_port: 12345,
                protocol: TransportProtocol::Udp,
                header_len: 0,
                payload_offset: 0,
                transport_offset: 0,
                payload_len: 0,
                tcp_seq: None,
                tcp_ack: None,
                tcp_flags: None,
            };
            let (tx, mut rx) = tokio::sync::mpsc::channel(8);
            // Send twice before any reply: receiving must not block sending.
            for payload in [b"first".as_slice(), b"second".as_slice()] {
                let raw = build_udp_response_packet(&request, payload).unwrap();
                let packet = parse_ip_packet(&raw).unwrap();
                table.forward(&packet, &raw, &tx).await.unwrap();
            }
            let mut buf = [0; 32];
            let (n, peer) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                remote.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf[..n], b"first");
            let (n, second_peer) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                remote.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf[..n], b"second");
            assert_eq!(peer, second_peer);
            // More replies than requests, including a zero-length datagram.
            for payload in [
                b"one".as_slice(),
                b"two".as_slice(),
                b"extra".as_slice(),
                b"".as_slice(),
            ] {
                remote.send_to(payload, peer).await.unwrap();
                let raw = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                let packet = parse_ip_packet(&raw).unwrap();
                assert_eq!(packet.src, destination.ip());
                assert_eq!(packet.src_port, destination.port());
                assert_eq!(packet.dst, client_ip.parse::<std::net::IpAddr>().unwrap());
                assert_eq!(packet.dst_port, 12345);
                assert_eq!(packet.payload(&raw).unwrap(), payload);
            }
            assert_eq!(table.len(), 1);
            assert_eq!(table.clear_for_network_change(), 1);
        }
    }

    #[tokio::test]
    async fn client_dns_listener_uses_instance_fakeip_state_without_installing_routes() {
        use blackwire_app::dns::listener::DnsListener;
        use blackwire_core::Instance;
        use std::sync::Arc;
        let temporary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = temporary.local_addr().unwrap().port();
        drop(temporary);
        let config = parse(serde_json::json!({
            "tun": {"redirectPort": port, "dnsPort": 5300},
            "dns": {"servers": [], "fake_ip": {"enabled": true, "pool": "198.18.0.0/30"}},
            "inbounds": [{"tag": "tun-socks", "protocol": "socks", "listen": "127.0.0.1", "port": port}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }));
        let client = ClientConfig::from_config(config).unwrap();
        let instance = Instance::from_config(Arc::new(client.proxy)).await.unwrap();
        let dns = instance.dns_module().unwrap().clone();
        let listener = DnsListener::bind_loopback(dns, 0).await.unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["example", "test"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        socket.send_to(&query, listener.local_addr()).await.unwrap();
        let mut response = [0; 512];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            socket.recv_from(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&response[..2], &[0x12, 0x34]);
        assert_eq!(&response[len - 4..len], &[198, 18, 0, 1]);
        assert_eq!(
            instance
                .dns_module()
                .unwrap()
                .reverse_fake("198.18.0.1".parse().unwrap()),
            Some("example.test".into())
        );
    }
}
