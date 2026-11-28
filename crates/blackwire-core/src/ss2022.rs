//! Shadowsocks-2022 protocol wiring for `instance.rs`.
//!
//! Reads SS-2022-specific settings from config JSON and builds the
//! `Ss2022Inbound` / `Ss2022Outbound` handlers.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use dashmap::DashMap;

use blackwire_app::features::{InboundHandler, OutboundHandler};
use blackwire_app::user_limits::UserConnectionLimiter;
use blackwire_protocol::ss2022::{
    inbound::{Ss2022AuthStore, Ss2022Inbound},
    outbound::Ss2022Outbound,
};

use crate::net::socket_addr_from_address_port;

/// Build an SS-2022 inbound handler from config.
///
/// Expected config shape:
/// ```json
/// {
///   "settings": {
///     "method": "2022-blake3-aes-256-gcm",
///     "password": "your-password"
///   }
/// }
/// ```
pub(crate) fn build_ss2022_inbound(
    cfg: &blackwire_config::schema::InboundConfig,
    auth_stores: &Arc<DashMap<String, Arc<Ss2022AuthStore>>>,
    handshake_timeout: Option<Duration>,
    user_limiter: Option<Arc<UserConnectionLimiter>>,
) -> Result<Arc<dyn InboundHandler>> {
    #[allow(clippy::unwrap_or_default)]
    let auth = auth_stores
        .entry(cfg.tag.clone())
        .or_insert_with(Ss2022AuthStore::new)
        .clone();
    populate_ss2022_auth_store(&auth, cfg)?;
    Ok(Ss2022Inbound::new_with_auth_store(
        cfg.tag.as_str(),
        auth,
        handshake_timeout,
        user_limiter,
    ))
}

pub(crate) fn populate_ss2022_auth_store(
    auth: &Ss2022AuthStore,
    cfg: &blackwire_config::schema::InboundConfig,
) -> Result<()> {
    let password = cfg
        .settings
        .password
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SS-2022 inbound '{}' missing 'password'", cfg.tag))?
        .to_string();
    let user = ss2022_user_label(&cfg.settings, &password);
    auth.replace_password(&password, user);
    Ok(())
}

pub(crate) fn ss2022_user_label(
    settings: &blackwire_config::schema::EndpointSettings,
    password: &str,
) -> Option<String> {
    let direct = settings
        .email
        .as_deref()
        .or(settings.name.as_deref())
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    if direct.is_some() {
        return direct;
    }

    settings.clients.iter().find_map(|client| {
        let client_password = client.password.as_deref()?;
        if client_password != password {
            return None;
        }
        client
            .label()
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
    })
}

/// Build an SS-2022 outbound handler from config.
///
/// Expected config shape:
/// ```json
/// {
///   "settings": {
///     "address": "1.2.3.4",
///     "port": 8388,
///     "method": "2022-blake3-aes-256-gcm",
///     "password": "your-password"
///   }
/// }
/// ```
pub(crate) fn build_ss2022_outbound(
    cfg: &blackwire_config::schema::OutboundConfig,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings = &cfg.settings;

    let server_str = settings
        .address
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SS-2022 outbound '{}' missing 'address'", cfg.tag))?;
    let port = settings
        .port
        .map(u64::from)
        .ok_or_else(|| anyhow::anyhow!("SS-2022 outbound '{}' missing 'port'", cfg.tag))?;
    let server = socket_addr_from_address_port(
        server_str,
        port,
        &format!("invalid SS-2022 server address for outbound '{}'", cfg.tag),
    )?;

    let password = settings
        .password
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SS-2022 outbound '{}' missing 'password'", cfg.tag))?
        .to_string();

    Ok(Ss2022Outbound::new(&cfg.tag, server, &password))
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwire_config::schema::EndpointSettings;
    use serde_json::json;

    fn settings(value: serde_json::Value) -> EndpointSettings {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn ss2022_user_label_prefers_direct_label() {
        let settings = settings(json!({
            "password": "secret",
            "email": "ss@example.local",
            "clients": [{"password": "secret", "email": "client@example.local"}]
        }));

        assert_eq!(
            ss2022_user_label(&settings, "secret").as_deref(),
            Some("ss@example.local")
        );
    }

    #[test]
    fn ss2022_user_label_matches_client_password() {
        let settings = settings(json!({
            "clients": [
                {"password": "other", "email": "other@example.local"},
                {"password": "secret", "name": "ss-user"}
            ]
        }));

        assert_eq!(
            ss2022_user_label(&settings, "secret").as_deref(),
            Some("ss-user")
        );
    }

    #[tokio::test]
    async fn instance_tun_ss2022_udp_restores_fakeip_and_reuses_native_association() {
        use blackwire_protocol::ss2022::{inbound::Ss2022AuthStore, udp::relay_ss2022_udp};
        use blackwire_transport::tun::{
            build_udp_response_packet, parse_ip_packet, IpPacket, TransportProtocol, UdpNatTable,
        };
        use tokio::net::UdpSocket;
        tokio::time::timeout(Duration::from_secs(3), async {
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream_port = upstream.local_addr().unwrap().port();
            let proxy = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let proxy_port = proxy.local_addr().unwrap().port();
            let auth = Ss2022AuthStore::new();
            auth.replace_password("udp-password", None::<String>);
            let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dns_addr = dns.local_addr().unwrap();
            let dns_task = tokio::spawn(async move {
                let mut query = [0;4096];
                loop {
                    let (n, peer) = dns.recv_from(&mut query).await.unwrap();
                    let mut end = 12;
                    while query[end] != 0 { end += 1 + usize::from(query[end]); }
                    end += 5; assert!(end <= n);
                    let ipv4 = query[end-4..end-2] == [0,1];
                    let mut response = query[..2].to_vec();
                    response.extend_from_slice(&[0x81,0x80,0,1,0,u8::from(ipv4),0,0,0,0]);
                    response.extend_from_slice(&query[12..end]);
                    if ipv4 { response.extend_from_slice(&[0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,127,0,0,1]); }
                    dns.send_to(&response,peer).await.unwrap();
                }
            });
            let upstream_task = tokio::spawn(async move {
                let mut buffer = [0;4096];
                let (n, first) = upstream.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..n], b"one");
                let (n, second) = upstream.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..n], b"two");
                assert_eq!(first, second);
                for reply in [b"first".as_slice(), b"extra".as_slice(), b"third".as_slice()] {
                    upstream.send_to(reply, first).await.unwrap();
                }
            });
            let config = serde_json::from_value(json!({
                "inbounds": [],
                "dns": {"servers": [format!("udp://{dns_addr}")], "fake_ip": {"enabled": true, "pool": "198.18.0.0/30"}},
                "outbounds": [{"tag": "proxy", "protocol": "shadowsocks", "settings": {
                    "address": "127.0.0.1", "port": proxy_port, "password": "udp-password", "method": "2022-blake3-aes-256-gcm"
                }}]
            })).unwrap();
            let instance = crate::Instance::from_config(Arc::new(config)).await.unwrap();
            let server_config = serde_json::from_value(json!({"inbounds": [], "dns": {"servers": [format!("udp://{dns_addr}")]}, "outbounds": [{"tag":"direct", "protocol":"freedom"}]})).unwrap();
            let server_instance = crate::Instance::from_config(Arc::new(server_config)).await.unwrap();
            let relay = tokio::spawn(relay_ss2022_udp(proxy, auth, server_instance.dispatcher(), Arc::from("ss-test")));
            let fake = instance.dns_module().unwrap().resolve_fake("session.test").unwrap();
            let request = IpPacket {
                src: fake.into(), dst: "10.0.0.2".parse().unwrap(),
                src_port: upstream_port, dst_port: 12345, protocol: TransportProtocol::Udp,
                header_len: 0, payload_offset: 0, transport_offset: 0, payload_len: 0,
                tcp_seq: None, tcp_ack: None, tcp_flags: None,
            };
            let mut table = UdpNatTable::new(0, Duration::from_secs(60), 4).with_dispatcher(instance.dispatcher(), "tun-socks");
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            for payload in [b"one".as_slice(), b"two".as_slice()] {
                let raw = build_udp_response_packet(&request, payload).unwrap();
                table.forward(&parse_ip_packet(&raw).unwrap(), &raw, &tx).await.unwrap();
            }
            for payload in [b"first".as_slice(), b"extra".as_slice(), b"third".as_slice()] {
                let raw = rx.recv().await.unwrap(); let reply = parse_ip_packet(&raw).unwrap();
                assert_eq!(reply.src, fake); assert_eq!(reply.src_port, upstream_port); assert_eq!(reply.dst_port,12345);
                assert_eq!(reply.payload(&raw).unwrap(),payload);
            }
            assert_eq!(table.len(),1);
            table.clear_for_network_change(); assert!(table.is_empty());
            upstream_task.await.unwrap(); relay.abort(); let _ = relay.await;
            dns_task.abort(); let _ = dns_task.await;
        }).await.unwrap();
    }
}
