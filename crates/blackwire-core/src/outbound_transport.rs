//! Outbound transport wrapping for protocol clients.
//!
//! Protocol outbounds such as VLESS and Trojan first dial a server, then write
//! their protocol header. Optional transport layers can stack in between:
//!
//! ```text
//! TCP -> [TLS] -> [WebSocket] -> VLESS/Trojan header -> proxied bytes
//! ```
//!
//! The inbound side unwraps these layers in reverse order before handing the
//! stream to the protocol handler.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tracing::debug;

use blackwire_app::context::Context;
use blackwire_app::features::{OutboundConnectResult, OutboundHandler, UdpOutboundSession};
use blackwire_common::{Address, BoxedStream, ProxyError};
use blackwire_config::schema::{NetworkType, SecurityType, StreamSettingsConfig};
use blackwire_protocol::trojan::{
    compute_token, connect_trojan_on_stream, connect_trojan_on_stream_with_early_payload,
};
use blackwire_protocol::vless::codec::Command;
use blackwire_protocol::vless::{
    connect_vless_on_stream, connect_vless_on_stream_with_early_payload,
};
use blackwire_protocol::vmess::{auth::cmd_key, connect_vmess_on_stream};
use blackwire_transport::{
    dial_httpupgrade, grpc_connect, splithttp_connect, ws_connect, SecurityLayer,
    ShadowTlsClientSecurity, TlsClientSecurity, WsConnectConfig,
};

const OUTBOUND_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// VLESS outbound that honors `streamSettings.network = "ws"` and
/// `streamSettings.security = "tls"` before sending the VLESS header.
pub(crate) struct TransportVlessOutbound {
    tag: String,
    server: SocketAddr,
    uuid: [u8; 16],
    flow: String,
    stream_settings: Option<StreamSettingsConfig>,
}

impl TransportVlessOutbound {
    pub(crate) fn new(
        tag: impl Into<String>,
        server: SocketAddr,
        uuid: [u8; 16],
        flow: String,
        stream_settings: Option<StreamSettingsConfig>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            server,
            uuid,
            flow,
            stream_settings,
        })
    }
}

#[async_trait]
impl OutboundHandler for TransportVlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn open_udp_session(
        &self,
        _ctx: &Context,
        dest: &Address,
    ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        blackwire_protocol::vless::udp_session::validate_udp_target(&self.uuid, &self.flow, dest)?;
        if !self.flow.is_empty()
            && !self.stream_settings.as_ref().is_some_and(|settings| {
                settings.security == SecurityType::Tls && settings.network == NetworkType::Tcp
            })
        {
            return Err(ProxyError::Protocol(
                "Vision UDP requires TLS over TCP or REALITY".into(),
            ));
        }
        let stream = connect_transport(self.server, &self.stream_settings).await?;
        blackwire_protocol::vless::open_vless_udp_session(stream, &self.uuid, &self.flow, dest)
            .await
            .map(Some)
    }

    async fn connect(&self, _ctx: &Context, dest: &Address) -> Result<BoxedStream, ProxyError> {
        debug!(server = %self.server, dest = %dest, "VLESS transport outbound connecting");
        let stream = connect_transport(self.server, &self.stream_settings).await?;
        connect_vless_on_stream(stream, &self.uuid, &self.flow, Command::Tcp, dest).await
    }

    async fn connect_with_early_payload(
        &self,
        _ctx: &Context,
        dest: &Address,
        early_payload: Option<&[u8]>,
    ) -> Result<OutboundConnectResult, ProxyError> {
        debug!(server = %self.server, dest = %dest, "VLESS transport outbound connecting with early payload");
        let stream = connect_transport(self.server, &self.stream_settings).await?;
        connect_vless_on_stream_with_early_payload(
            stream,
            &self.uuid,
            &self.flow,
            Command::Tcp,
            dest,
            early_payload,
        )
        .await
    }
}

/// Trojan outbound that honors stream transport settings before sending the
/// Trojan auth token and destination header.
pub(crate) struct TransportTrojanOutbound {
    tag: String,
    server: SocketAddr,
    token: String,
    stream_settings: Option<StreamSettingsConfig>,
}

impl TransportTrojanOutbound {
    pub(crate) fn new(
        tag: impl Into<String>,
        server: SocketAddr,
        password: String,
        stream_settings: Option<StreamSettingsConfig>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            server,
            token: compute_token(&password),
            stream_settings,
        })
    }
}

#[async_trait]
impl OutboundHandler for TransportTrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect(&self, _ctx: &Context, dest: &Address) -> Result<BoxedStream, ProxyError> {
        debug!(server = %self.server, dest = %dest, "Trojan transport outbound connecting");
        let stream = connect_transport(self.server, &self.stream_settings).await?;
        connect_trojan_on_stream(stream, &self.token, dest).await
    }

    async fn open_udp_session(
        &self,
        _ctx: &Context,
        dest: &Address,
    ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        blackwire_protocol::trojan::codec::encode_udp_datagram(dest, &[])?;
        let stream = connect_transport(self.server, &self.stream_settings).await?;
        blackwire_protocol::trojan::open_trojan_udp_session(stream, &self.token, dest)
            .await
            .map(Some)
    }

    async fn connect_with_early_payload(
        &self,
        _ctx: &Context,
        dest: &Address,
        early_payload: Option<&[u8]>,
    ) -> Result<OutboundConnectResult, ProxyError> {
        debug!(server = %self.server, dest = %dest, "Trojan transport outbound connecting with early payload");
        let stream = connect_transport(self.server, &self.stream_settings).await?;
        connect_trojan_on_stream_with_early_payload(stream, &self.token, dest, early_payload).await
    }
}

/// VMess outbound that honors stream transport settings before sending the
/// VMess AEAD handshake.
pub(crate) struct TransportVmessOutbound {
    tag: String,
    server: SocketAddr,
    uuid: [u8; 16],
    cmd_key: [u8; 16],
    stream_settings: Option<StreamSettingsConfig>,
}

impl TransportVmessOutbound {
    pub(crate) fn new(
        tag: impl Into<String>,
        server: SocketAddr,
        uuid: [u8; 16],
        stream_settings: Option<StreamSettingsConfig>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            server,
            uuid,
            cmd_key: cmd_key(&uuid),
            stream_settings,
        })
    }
}

#[async_trait]
impl OutboundHandler for TransportVmessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn open_udp_session(
        &self,
        _ctx: &Context,
        dest: &Address,
    ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        blackwire_protocol::vmess::udp_session::validate_udp_target(dest)?;
        let stream = connect_transport(self.server, &self.stream_settings).await?;
        blackwire_protocol::vmess::open_vmess_udp_session(stream, &self.cmd_key, dest)
            .await
            .map(Some)
    }

    async fn connect(&self, _ctx: &Context, dest: &Address) -> Result<BoxedStream, ProxyError> {
        debug!(server = %self.server, dest = %dest, "VMess transport outbound connecting");
        let stream = connect_transport(self.server, &self.stream_settings).await?;
        connect_vmess_on_stream(stream, &self.uuid, &self.cmd_key, dest).await
    }
}

/// Dial TCP, then apply client-side TLS and WebSocket layers from config.
fn socket_policy(
    settings: Option<&StreamSettingsConfig>,
) -> Result<blackwire_common::SocketConfig, ProxyError> {
    let mut policy = blackwire_common::SocketConfig::default();
    if let Some(socket) = settings.and_then(|settings| settings.sockopt.as_ref()) {
        socket
            .validate_platform(std::env::consts::OS)
            .map_err(ProxyError::Protocol)?;
        policy.routing_mark = socket.routing_mark;
        policy.tcp_fast_open = socket.tcp_fast_open;
        policy.nodelay = socket.nodelay.unwrap_or(true);
        policy.recv_buffer_size = socket.recv_buffer_size;
        policy.send_buffer_size = socket.send_buffer_size;
        if let Some(timeout) = socket.connect_timeout_ms {
            policy.connect_timeout = Duration::from_millis(timeout);
        }
        policy.keepalive =
            socket
                .keepalive
                .as_ref()
                .map(|value| blackwire_common::KeepaliveConfig {
                    idle: Duration::from_secs(value.idle_secs.into()),
                    interval: Duration::from_secs(value.interval_secs.into()),
                    retries: value
                        .retries
                        .unwrap_or_else(|| blackwire_common::KeepaliveConfig::default().retries),
                });
    }
    Ok(policy)
}

async fn connect_transport(
    server: SocketAddr,
    stream_settings: &Option<StreamSettingsConfig>,
) -> Result<BoxedStream, ProxyError> {
    let settings = stream_settings.as_ref();
    let network = settings.map(|s| &s.network);
    let security = settings.map(|s| &s.security);

    if network == Some(&NetworkType::HttpUpgrade) {
        let Some(settings) = settings else {
            return Err(ProxyError::Protocol(
                "network=httpupgrade requested without streamSettings".into(),
            ));
        };
        let host = settings
            .tls_settings
            .as_ref()
            .map(|t| t.server_name.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("localhost");
        return dial_httpupgrade(server, host, settings).await;
    }

    let tcp = blackwire_common::Dialer::new(socket_policy(settings)?)
        .dial(server)
        .await?;
    let mut stream: BoxedStream = Box::new(tcp);

    if security == Some(&SecurityType::ShadowTls) {
        let shadow = settings
            .and_then(|s| s.shadow_tls_settings.as_ref())
            .ok_or_else(|| {
                ProxyError::Protocol("security=shadowtls but no shadowTlsSettings provided".into())
            })?;
        if shadow.version != 3 {
            return Err(ProxyError::Protocol(format!(
                "unsupported ShadowTLS version {}",
                shadow.version
            )));
        }
        if shadow.password.is_empty() || shadow.dest.is_empty() {
            return Err(ProxyError::Protocol(
                "ShadowTLS requires non-empty password and dest".into(),
            ));
        }
        stream = ShadowTlsClientSecurity::new(shadow.password.as_bytes(), shadow.dest.clone())
            .handshake(stream)
            .await?;
    }

    if security == Some(&SecurityType::Tls) {
        let Some(settings) = settings else {
            return Err(ProxyError::Protocol(
                "security=tls requested without streamSettings".into(),
            ));
        };
        let tls = settings.tls_settings.as_ref();
        let server_name = tls
            .map(|t| t.server_name.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("localhost");
        let allow_insecure = tls.is_some_and(|t| t.allow_insecure);
        let alpn = tls
            .map(|t| t.alpn.iter().map(String::as_str).collect::<Vec<_>>())
            .unwrap_or_default();

        let security = TlsClientSecurity::with_fingerprint(
            server_name,
            &alpn,
            allow_insecure,
            tls.and_then(|tls| tls.fingerprint.as_deref()),
        )?;
        stream = tokio::time::timeout(OUTBOUND_TLS_HANDSHAKE_TIMEOUT, security.handshake(stream))
            .await
            .map_err(|_| ProxyError::Tls("outbound TLS handshake timed out".into()))??;
    }

    if network == Some(&NetworkType::Grpc) {
        let Some(settings) = settings else {
            return Err(ProxyError::Protocol(
                "network=grpc requested without streamSettings".into(),
            ));
        };
        let grpc_cfg = settings.grpc_settings.as_ref();
        let service_name = grpc_cfg
            .map(|g| g.service_name.as_str())
            .unwrap_or("GunService");

        let authority = settings
            .tls_settings
            .as_ref()
            .map(|t| t.server_name.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("localhost");

        stream = grpc_connect(stream, authority, service_name).await?;
        return Ok(stream);
    }

    if network == Some(&NetworkType::SplitHttp) {
        let Some(settings) = stream_settings.as_ref() else {
            return Err(ProxyError::Protocol(
                "network=splithttp requested without streamSettings".into(),
            ));
        };
        let authority = settings
            .tls_settings
            .as_ref()
            .map(|t| t.server_name.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("localhost");
        stream = splithttp_connect(stream, authority, settings).await?;
        return Ok(stream);
    }

    if network == Some(&NetworkType::Ws) {
        let Some(settings) = stream_settings.as_ref() else {
            return Err(ProxyError::Protocol(
                "network=ws requested without streamSettings".into(),
            ));
        };
        let ws = settings.ws_settings.as_ref();
        let mut headers = Vec::new();
        let mut host: Option<String> = None;
        if let Some(ws) = ws {
            headers.reserve(ws.headers.len());
            for (key, value) in &ws.headers {
                if key.eq_ignore_ascii_case("host") {
                    host = Some(value.clone());
                } else {
                    headers.push((key.clone(), value.clone()));
                }
            }
        }
        // The Host header belongs in WsConnectConfig.host because tungstenite
        // also uses it to build the HTTP upgrade request URI.
        let host = host
            .or_else(|| {
                settings
                    .tls_settings
                    .as_ref()
                    .map(|t| t.server_name.clone())
                    .filter(|name| !name.is_empty())
            })
            .unwrap_or_else(|| "localhost".to_string());

        // Keep custom headers deterministic for easier debugging.
        if headers.len() > 1 {
            headers.sort_by(|a, b| a.0.cmp(&b.0));
        }

        stream = ws_connect(
            stream,
            WsConnectConfig {
                path: ws
                    .map(|w| w.path.clone())
                    .unwrap_or_else(|| "/".to_string()),
                host,
                headers,
            },
        )
        .await?;
    }

    Ok(stream)
}

pub(crate) fn uses_outbound_transport(stream_settings: &Option<StreamSettingsConfig>) -> bool {
    stream_settings
        .as_ref()
        .is_some_and(|s| s.sockopt.is_some())
        || uses_tls(stream_settings)
        || uses_shadowtls(stream_settings)
        || uses_httpupgrade(stream_settings)
        || uses_splithttp(stream_settings)
        || uses_ws(stream_settings)
        || uses_grpc(stream_settings)
}

fn uses_httpupgrade(stream_settings: &Option<StreamSettingsConfig>) -> bool {
    stream_settings
        .as_ref()
        .is_some_and(|s| s.network == NetworkType::HttpUpgrade)
}

fn uses_grpc(stream_settings: &Option<StreamSettingsConfig>) -> bool {
    stream_settings
        .as_ref()
        .is_some_and(|s| s.network == NetworkType::Grpc)
}

fn uses_tls(stream_settings: &Option<StreamSettingsConfig>) -> bool {
    stream_settings
        .as_ref()
        .is_some_and(|s| s.security == SecurityType::Tls)
}

fn uses_shadowtls(stream_settings: &Option<StreamSettingsConfig>) -> bool {
    stream_settings
        .as_ref()
        .is_some_and(|s| s.security == SecurityType::ShadowTls)
}

fn uses_ws(stream_settings: &Option<StreamSettingsConfig>) -> bool {
    stream_settings
        .as_ref()
        .is_some_and(|s| s.network == NetworkType::Ws)
}

fn uses_splithttp(stream_settings: &Option<StreamSettingsConfig>) -> bool {
    stream_settings
        .as_ref()
        .is_some_and(|s| s.network == NetworkType::SplitHttp)
}

#[cfg(test)]
mod udp_session_tests {
    use super::*;
    use blackwire_protocol::trojan::codec::{
        decode_request, encode_udp_datagram, CMD_UDP_ASSOCIATE,
    };
    use blackwire_transport::tun::{
        build_udp_response_packet, parse_ip_packet, IpPacket, TransportProtocol, UdpNatTable,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn instance_tun_proxy_udp_reuses_plain_tls_ws_and_tls_ws_associations() {
        for protocol in ["trojan", "vless", "vmess"] {
            let vless = protocol == "vless";
            let vmess = protocol == "vmess";
            for (tls, ws) in [(false, false), (true, false), (false, true), (true, true)] {
                tokio::time::timeout(Duration::from_secs(3), async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let server = listener.local_addr().unwrap();
                let destination = Address::Domain("session.test".into(), 443);
                let token = compute_token("udp-password");
                let expected_token = token.clone();
                let server_dest = destination.clone();
                let server_task = tokio::spawn(async move {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let mut stream: BoxedStream = Box::new(tcp);
                    if tls {
                        let (cert, key) = blackwire_transport::quic::dev_self_signed().unwrap();
                        stream = blackwire_transport::tls_accept(stream, &cert, &key, &[]).await.unwrap();
                    }
                    if ws { stream = blackwire_transport::ws_accept(stream).await.unwrap(); }
                    if vmess {
                        use blackwire_protocol::vmess::{auth::{cmd_key, validate_auth_id, MAX_TIME_DIFF_SECS}, codec::{decode_header, decrypt_length_field, response_body_key, response_body_iv, send_response_header, VmessCommand}, stream::VmessStream};
                        let key = cmd_key(&[0x11;16]);
                        let mut auth = [0;16]; stream.read_exact(&mut auth).await.unwrap();
                        assert!(validate_auth_id(&key, &auth, MAX_TIME_DIFF_SECS));
                        let mut length = [0;18]; stream.read_exact(&mut length).await.unwrap();
                        let mut nonce = [0;8]; stream.read_exact(&mut nonce).await.unwrap();
                        let size = decrypt_length_field(&key, &auth, &nonce, &length).unwrap();
                        let request = decode_header(&mut stream, &key, &auth, &nonce, size).await.unwrap();
                        assert_eq!(request.command, VmessCommand::Udp);
                        assert_eq!(request.dest, server_dest);
                        let response_key = response_body_key(&request.key);
                        let response_iv = response_body_iv(&request.iv);
                        send_response_header(&mut stream, request.v, &response_key, &response_iv).await.unwrap();
                        stream.flush().await.unwrap();
                        let mut stream = VmessStream::new_bidir(stream, &request.key, &request.iv, &response_key, &response_iv, request.security, request.options).into_datagram_mode();
                        let mut buffer = [0;65535];
                        for packet in [b"one", b"two"] {
                            let n = stream.read(&mut buffer).await.unwrap();
                            assert_eq!(&buffer[..n], packet);
                        }
                        for packet in [b"first".as_slice(), b"extra".as_slice(), b"third".as_slice()] {
                            stream.write_all(packet).await.unwrap();
                        }
                        stream.flush().await.unwrap();
                        let result = stream.read(&mut buffer).await;
                        assert!(matches!(result, Ok(0) | Err(_)));
                        return;
                    }
                    if vless {
                        let request = blackwire_protocol::vless::codec::decode_request(&mut stream).await.unwrap();
                        assert_eq!(request.command, blackwire_protocol::vless::codec::Command::Udp);
                        assert_eq!(request.uuid, [0x11; 16]);
                        assert!(request.flow.is_empty());
                        assert_eq!(request.dest, server_dest);
                    } else {
                    let request = decode_request(&mut stream).await.unwrap();
                    assert_eq!(request.command, CMD_UDP_ASSOCIATE);
                    assert_eq!(request.token, expected_token.as_bytes());
                    assert_eq!(request.dest, Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED, 0));
                    }
                    let frame = |payload: &[u8]| {
                        if vless {
                            let mut bytes = (payload.len() as u16).to_be_bytes().to_vec();
                            bytes.extend_from_slice(payload);
                            bytes
                        } else { encode_udp_datagram(&server_dest, payload).unwrap() }
                    };
                    let expected: Vec<u8> = [b"one".as_slice(), b"two".as_slice()]
                        .into_iter().flat_map(frame).collect();
                    let mut received = vec![0; expected.len()];
                    stream.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, expected);
                    let responses: Vec<u8> = [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()]
                        .into_iter().flat_map(frame).collect();
                    // Ordinary VLESS peers may wait for payload before flushing the header.
                    if vless { stream.write_all(&[0, 2, 8, 0]).await.unwrap(); }
                    stream.write_all(&responses[..3]).await.unwrap();
                    stream.flush().await.unwrap();
                    stream.write_all(&responses[3..]).await.unwrap();
                    stream.flush().await.unwrap();
                    // Table cleanup must close this single association.
                    let result = stream.read(&mut [0; 1]).await;
                    assert!(matches!(result, Ok(0) | Err(_)));
                });
                let config = serde_json::from_value(serde_json::json!({
                    "inbounds": [],
                    "dns": {"servers": [], "fake_ip": {"enabled": true, "pool": "198.18.0.0/30"}},
                    "outbounds": [{"tag": "proxy", "protocol": protocol,
                        "settings": {"address": "127.0.0.1", "port": server.port(), "password": "udp-password", "users": [{"id": "11111111-1111-1111-1111-111111111111", "flow": ""}]},
                        "streamSettings": {"network": if ws {"ws"} else {"tcp"},
                            "security": if tls {"tls"} else {"none"},
                            "tlsSettings": {"serverName": "localhost", "allowInsecure": true},
                            "wsSettings": {"path": "/udp"}}
                    }]
                })).unwrap();
                let instance = crate::Instance::from_config(Arc::new(config)).await.unwrap();
                let fake = instance.dns_module().unwrap().resolve_fake("session.test").unwrap();
                let request = IpPacket {
                    src: fake.into(), dst: "10.0.0.2".parse().unwrap(),
                    src_port: 443, dst_port: 12345, protocol: TransportProtocol::Udp,
                    header_len: 0, payload_offset: 0, transport_offset: 0, payload_len: 0,
                    tcp_seq: None, tcp_ack: None, tcp_flags: None,
                };
                let mut table = UdpNatTable::new(0, Duration::from_secs(60), 4)
                    .with_dispatcher(instance.dispatcher(), "tun-socks");
                let (tx, mut rx) = tokio::sync::mpsc::channel(4);
                for payload in [b"one".as_slice(), b"two".as_slice()] {
                    let raw = build_udp_response_packet(&request, payload).unwrap();
                    let packet = parse_ip_packet(&raw).unwrap();
                    table.forward(&packet, &raw, &tx).await.unwrap();
                }
                for payload in [b"first".as_slice(), b"extra".as_slice(), if vmess { b"third".as_slice() } else { b"".as_slice() }] {
                    let raw = rx.recv().await.unwrap();
                    let packet = parse_ip_packet(&raw).unwrap();
                    assert_eq!(packet.src, fake);
                    assert_eq!(packet.src_port, 443);
                    assert_eq!(packet.dst_port, 12345);
                    assert_eq!(packet.payload(&raw).unwrap(), payload);
                }
                assert_eq!(table.len(), 1);
                table.clear_for_network_change();
                server_task.await.unwrap();
            }).await.expect("TUN proxy fixture must complete without routes");
            }
        }
    }
}

#[cfg(test)]
mod socket_mapping_tests {
    use super::*;
    #[tokio::test]
    async fn mapped_socket_policy_reaches_plain_tcp_and_forces_wrapped_factory_path() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let settings: StreamSettingsConfig = serde_json::from_value(serde_json::json!({"network":"tcp","sockopt":{"nodelay":false,"connectTimeoutMs":500,"keepalive":{"idleSecs":30,"intervalSecs":10}}})).unwrap();
        let settings = Some(settings);
        assert!(uses_outbound_transport(&settings));
        let stream = connect_transport(listener.local_addr().unwrap(), &settings)
            .await
            .unwrap();
        let tcp = stream
            .as_ref()
            .as_any()
            .downcast_ref::<tokio::net::TcpStream>()
            .unwrap();
        assert!(!tcp.nodelay().unwrap());
        let policy = socket_policy(settings.as_ref()).unwrap();
        assert_eq!(policy.connect_timeout, Duration::from_millis(500));
        assert_eq!(policy.keepalive.unwrap().idle, Duration::from_secs(30));
    }
    #[tokio::test]
    async fn unsupported_socket_or_tls_profile_fails_before_listener_bind() {
        for stream in [
            serde_json::json!({"network":"tcp","sockopt":{"recvBufferSize":0}}),
            serde_json::json!({"network":"ws","sockopt":{"nodelay":false}}),
            serde_json::json!({"network":"tcp","security":"tls","tlsSettings":{"fingerprint":"unsupported"}}),
        ] {
            let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = reservation.local_addr().unwrap();
            drop(reservation);
            let config=serde_json::from_value(serde_json::json!({"inbounds":[{"tag":"listener","protocol":"socks","listen":"127.0.0.1","port":address.port()}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":9,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]},"streamSettings":stream}]})).unwrap();
            assert!(crate::Instance::from_config(Arc::new(config))
                .await
                .is_err());
            assert!(std::net::TcpListener::bind(address).is_ok());
        }
    }
    #[test]
    fn socket_and_tls_profile_edits_require_structural_handover() {
        let original:blackwire_config::schema::Config=serde_json::from_value(serde_json::json!({"inbounds":[],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"localhost"}}}]})).unwrap();
        let mut socket = original.clone();
        socket.outbounds[0]
            .stream_settings
            .as_mut()
            .unwrap()
            .sockopt = Some(blackwire_config::schema::SocketOptionsConfig {
            nodelay: Some(false),
            ..Default::default()
        });
        assert!(crate::requires_instance_handover(&original, &socket));
        let mut fingerprint = original.clone();
        fingerprint.outbounds[0]
            .stream_settings
            .as_mut()
            .unwrap()
            .tls_settings
            .as_mut()
            .unwrap()
            .fingerprint = Some("chrome-131".into());
        assert!(crate::requires_instance_handover(&original, &fingerprint));
        assert!(!crate::requires_instance_handover(&original, &original));
    }
    #[tokio::test]
    async fn capability_rejections_precede_listener_and_transport_creation() {
        for (protocol, network, security, flow, expected) in [
            ("vless", "ws", "reality", "", "raw TCP"),
            ("vless", "grpc", "tls", "xtls-rprx-vision", "raw TCP"),
            ("tuic", "tcp", "tls", "", "QUIC-only"),
            ("hysteria2", "tcp", "tls", "", "QUIC-only"),
        ] {
            let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = reservation.local_addr().unwrap();
            drop(reservation);
            let config=serde_json::from_value(serde_json::json!({"inbounds":[{"tag":"listener","protocol":"socks","listen":"127.0.0.1","port":address.port()}],"outbounds":[{"tag":"invalid","protocol":protocol,"settings":{"address":"127.0.0.1","port":9,"users":[{"id":"11111111-1111-1111-1111-111111111111","flow":flow}]},"streamSettings":{"network":network,"security":security}}]})).unwrap();
            let error = match crate::Instance::from_config(Arc::new(config)).await {
                Ok(_) => panic!("capability must reject startup"),
                Err(error) => error,
            };
            assert!(error.to_string().contains(expected), "{error}");
            assert!(std::net::TcpListener::bind(address).is_ok());
        }
    }
}
