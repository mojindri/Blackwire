//! Loopback transport/protocol/TUN fixtures. No privileged routes are installed.
use base64::Engine as _;
use blackwire_app::features::InboundHandler;
use blackwire_common::BoxedStream;
use blackwire_protocol::vless::{VlessInbound, VlessUser, VlessUserRegistry};
use blackwire_transport::tun::{
    build_udp_response_packet, parse_ip_packet, IpPacket, TransportProtocol, UdpNatTable,
};
use blackwire_transport::{
    RealityServer, RealityServerConfig, RealityTlsServerSecurity, SecurityLayer,
};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, UdpSocket},
};

const PRIVATE_KEY: &str = "8cb13706aa547712de8f687dc32e66b0ec2e753ba310e734b72fb52ce5e6a4a8";
const PUBLIC_KEY: &str = "bbf29cec98e1aff519fcd09456d90407804f91ae62be4b8aac48f6d676807865";

#[tokio::test]
async fn tun_vision_tls_and_reality_udp_restore_fakeip_for_both_upstream_families() {
    for (reality, vision) in [(false, true), (true, false), (true, true)] {
        for ipv6 in [false, true] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let upstream = UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).await.unwrap();
                let upstream_port = upstream.local_addr().unwrap().port();
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let proxy_port = listener.local_addr().unwrap().port();
                let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let dns_addr = dns.local_addr().unwrap();
                let dns_task = tokio::spawn(async move {
                    let mut query = [0; 4096];
                    loop {
                        let (n, peer) = dns.recv_from(&mut query).await.unwrap();
                        let mut end = 12;
                        while query[end] != 0 { end += 1 + usize::from(query[end]); }
                        end += 5; assert!(end <= n);
                        let qtype = u16::from_be_bytes([query[end - 4], query[end - 3]]);
                        let answer = if ipv6 { qtype == 28 } else { qtype == 1 };
                        let mut response = query[..2].to_vec();
                        response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(answer), 0, 0, 0, 0]);
                        response.extend_from_slice(&query[12..end]);
                        if answer {
                            response.extend_from_slice(&[0xc0, 0x0c]);
                            response.extend_from_slice(&qtype.to_be_bytes());
                            response.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                            if ipv6 { response.extend_from_slice(&[0, 16]); response.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets()); }
                            else { response.extend_from_slice(&[0, 4, 127, 0, 0, 1]); }
                        }
                        dns.send_to(&response, peer).await.unwrap();
                    }
                });
                let cover = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let cover_address = cover.local_addr().unwrap();
                let cover_task = tokio::spawn(async move {
                    loop {
                        let (mut stream, _) = cover.accept().await.unwrap();
                        tokio::spawn(async move { let mut buf = [0; 4096]; while stream.read(&mut buf).await.unwrap_or(0) != 0 {} });
                    }
                });
                let flow = if vision { "xtls-rprx-vision" } else { "" };
                let config = serde_json::from_value(json!({
                    "inbounds": [],
                    "dns": {"servers": [format!("udp://{dns_addr}")], "fake_ip": {"enabled": true, "pool": "198.18.0.0/30"}},
                    "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"address": "127.0.0.1", "port": proxy_port,
                        "users": [{"id": "11111111-1111-1111-1111-111111111111", "flow": flow}]},
                        "streamSettings": {"network": "tcp", "security": if reality {"reality"} else {"tls"},
                            "tlsSettings": {"serverName": "localhost", "allowInsecure": true},
                            "realitySettings": {"publicKey": PUBLIC_KEY, "shortId": "0123456789abcdef", "serverName": "localhost", "fingerprint": "chrome"}}
                    }]
                })).unwrap();
                let instance = crate::Instance::from_config(Arc::new(config)).await.unwrap();
                let registry = VlessUserRegistry::new();
                registry.add_user(VlessUser { uuid: [0x11; 16], email: Arc::from("udp-test"), flow: flow.into() });
                let inbound = VlessInbound::new("vless-test", registry, None, Some(Duration::from_secs(2)), instance.dns_module().cloned(), None);
                let peer_config = serde_json::from_value(json!({
                    "inbounds": [],
                    "dns": {"servers": [format!("udp://{dns_addr}")]},
                    "outbounds": [{"tag": "direct", "protocol": "freedom"}]
                })).unwrap();
                let peer_instance = crate::Instance::from_config(Arc::new(peer_config)).await.unwrap();
                let dispatcher = peer_instance.dispatcher();
                let server_task = tokio::spawn(async move {
                    let (tcp, peer) = listener.accept().await.unwrap();
                    let mut stream: BoxedStream = Box::new(tcp);
                    if reality {
                        let server = RealityServer::new(RealityServerConfig {
                            private_key: hex::decode(PRIVATE_KEY).unwrap().try_into().unwrap(),
                            short_ids: vec![hex::decode("0123456789abcdef").unwrap()], server_names: vec!["localhost".into()], fallback: cover_address, max_time_diff: 60,
                        });
                        let accepted = server.accept_with_key(stream).await.unwrap();
                        let (security, raw) = RealityTlsServerSecurity::from_accepted(accepted, "localhost");
                        stream = security.handshake(raw).await.unwrap();
                    } else {
                        let (cert, key) = blackwire_transport::quic::dev_self_signed().unwrap();
                        stream = blackwire_transport::tls_accept(stream, &cert, &key, &[]).await.unwrap();
                    }
                    let result = inbound.handle(stream, peer, dispatcher).await;
                    if let Err(error) = result {
                        assert!(matches!(error, blackwire_common::ProxyError::Io(ref io) if io.kind() == std::io::ErrorKind::UnexpectedEof), "unexpected relay termination: {error}");
                    }
                });
                let upstream_task = tokio::spawn(async move {
                    let mut buffer = [0; 4096];
                    let (n, first) = upstream.recv_from(&mut buffer).await.unwrap();
                    assert_eq!(&buffer[..n], b"one");
                    let (n, second) = upstream.recv_from(&mut buffer).await.unwrap();
                    assert_eq!(&buffer[..n], b"two");
                    assert_eq!(first, second);
                    // Extra responses and zero-length datagrams are independent of sends.
                    for payload in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()] { upstream.send_to(payload, first).await.unwrap(); }
                });
                let fake = instance.dns_module().unwrap().resolve_fake("session.test").unwrap();
                let request = IpPacket {
                    src: fake.into(), dst: "10.0.0.2".parse().unwrap(), src_port: upstream_port, dst_port: 12345, protocol: TransportProtocol::Udp,
                    header_len: 0, payload_offset: 0, transport_offset: 0, payload_len: 0, tcp_seq: None, tcp_ack: None, tcp_flags: None,
                };
                let mut table = UdpNatTable::new(0, Duration::from_secs(60), 4).with_dispatcher(instance.dispatcher(), "tun-socks");
                let (tx, mut rx) = tokio::sync::mpsc::channel(4);
                for payload in [b"one".as_slice(), b"two".as_slice()] {
                    let raw = build_udp_response_packet(&request, payload).unwrap();
                    table.forward(&parse_ip_packet(&raw).unwrap(), &raw, &tx).await.unwrap();
                }
                for payload in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()] {
                    let raw = rx.recv().await.unwrap(); let reply = parse_ip_packet(&raw).unwrap();
                    assert_eq!(reply.src, fake); assert_eq!(reply.src_port, upstream_port); assert_eq!(reply.dst_port, 12345); assert_eq!(reply.payload(&raw).unwrap(), payload);
                }
                assert_eq!(table.len(), 1);
                table.clear_for_network_change(); assert!(table.is_empty());
                upstream_task.await.unwrap(); server_task.await.unwrap();
                dns_task.abort(); let _ = dns_task.await;
                cover_task.abort(); let _ = cover_task.await;
            }).await.unwrap_or_else(|_| panic!("TUN fixture timed out: reality={reality}, vision={vision}, ipv6={ipv6}"));
        }
    }
}

struct AbortTask(tokio::task::JoinHandle<()>);
impl Drop for AbortTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct ExternalServer {
    process: std::process::Child,
    directory: std::path::PathBuf,
}
impl Drop for ExternalServer {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// Opt in with BLACKWIRE_SING_BOX pointing to a local executable. The process
/// listens only on loopback; all keys/certificates are disposable test fixtures.
#[tokio::test]
#[ignore = "requires local sing-box executable via BLACKWIRE_SING_BOX"]
async fn sing_box_vision_tls_and_reality_xudp_tun_interoperability() {
    let binary = std::env::var_os("BLACKWIRE_SING_BOX").expect("set BLACKWIRE_SING_BOX");
    for reality in [false, true] {
        tokio::time::timeout(Duration::from_secs(10), async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        drop(listener);
        let directory = std::env::temp_dir().join(format!("blackwire-xudp-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&directory).unwrap();
        let cover = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cover_port = cover.local_addr().unwrap().port();
        let cover_task = AbortTask(tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    connection = cover.accept() => {
                        let (stream, _) = connection.unwrap();
                        tasks.spawn(async move {
                            let (cert, key) = blackwire_transport::quic::dev_self_signed().unwrap();
                            if let Ok(mut stream) = blackwire_transport::tls_accept(Box::new(stream), &cert, &key, &["h2", "http/1.1"]).await {
                                let mut bytes = [0; 4096]; while stream.read(&mut bytes).await.unwrap_or(0) != 0 {}
                            }
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                }
            }
        }));
        let (certificate, key) = blackwire_transport::quic::dev_self_signed().unwrap();
        let cert_path = directory.join("cert.pem");
        let key_path = directory.join("key.pem");
        std::fs::write(&cert_path, certificate).unwrap();
        std::fs::write(&key_path, key).unwrap();
        let config_path = directory.join("config.json");
        std::fs::write(&config_path, serde_json::to_vec(&json!({
            "log": {"level": "error"},
            "inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": proxy_port,
                "users": [{"uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}],
                "tls": if reality {json!({"enabled": true, "server_name": "localhost", "reality": {
                    "enabled": true, "handshake": {"server": "127.0.0.1", "server_port": cover_port},
                    "private_key": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hex::decode(PRIVATE_KEY).unwrap()), "short_id": ["0123456789abcdef"]
                }})} else {json!({"enabled": true, "server_name": "localhost", "min_version": "1.3", "certificate_path": cert_path, "key_path": key_path})}}],
            "outbounds": [{"type": "direct"}]
        })).unwrap()).unwrap();
        let process = std::process::Command::new(&binary).args(["run", "-c"]).arg(&config_path)
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::inherit()).spawn().unwrap();
        let mut external = ExternalServer { process, directory };
        loop {
            assert!(external.process.try_wait().unwrap().is_none(), "sing-box exited during startup");
            // Check that the child bound its port without sending an invalid
            // TLS/REALITY probe that would produce unrelated server errors.
            match std::net::TcpListener::bind(("127.0.0.1", proxy_port)) {
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => break,
                Ok(probe) => drop(probe),
                Err(error) => panic!("cannot inspect external listener: {error}"),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0; 4096];
            let (n, first) = upstream.recv_from(&mut buf).await.unwrap(); assert_eq!(&buf[..n], b"one");
            let (n, second) = upstream.recv_from(&mut buf).await.unwrap(); assert_eq!(&buf[..n], b"two"); assert_eq!(first, second);
            for reply in [b"first".as_slice(), b"extra".as_slice(), b"third".as_slice()] { upstream.send_to(reply, first).await.unwrap(); }
        });
        let config = serde_json::from_value(json!({
            "inbounds": [],
            "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"address": "127.0.0.1", "port": proxy_port,
                "users": [{"id": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}]},
                "streamSettings": {"network": "tcp", "security": if reality {"reality"} else {"tls"},
                    "tlsSettings": {"serverName": "localhost", "allowInsecure": true},
                    "realitySettings": {"publicKey": PUBLIC_KEY, "shortId": "0123456789abcdef", "serverName": "localhost", "fingerprint": "chrome"}}}]
        })).unwrap();
        let instance = crate::Instance::from_config(Arc::new(config)).await.unwrap();
        let request = IpPacket {
            src: "127.0.0.1".parse().unwrap(), dst: "10.0.0.2".parse().unwrap(), src_port: upstream_port, dst_port: 12345, protocol: TransportProtocol::Udp,
            header_len: 0, payload_offset: 0, transport_offset: 0, payload_len: 0, tcp_seq: None, tcp_ack: None, tcp_flags: None,
        };
        let mut table = UdpNatTable::new(0, Duration::from_secs(60), 4).with_dispatcher(instance.dispatcher(), "tun-socks");
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        for payload in [b"one".as_slice(), b"two".as_slice()] {
            let raw = build_udp_response_packet(&request, payload).unwrap();
            table.forward(&parse_ip_packet(&raw).unwrap(), &raw, &tx).await.unwrap();
        }
        for payload in [b"first".as_slice(), b"extra".as_slice(), b"third".as_slice()] {
            let raw = rx.recv().await.unwrap(); let reply = parse_ip_packet(&raw).unwrap();
            assert_eq!(reply.src, request.src); assert_eq!(reply.src_port, upstream_port); assert_eq!(reply.dst_port, 12345); assert_eq!(reply.payload(&raw).unwrap(), payload);
        }
        assert_eq!(table.len(), 1);
        table.clear_for_network_change(); assert!(table.is_empty());
        upstream_task.await.unwrap();
        drop(cover_task);
    }).await.unwrap_or_else(|_| panic!("external sing-box XUDP timed out: reality={reality}"));
    }
}

#[tokio::test]
async fn ordinary_vless_udp_uses_configured_tuic_peer_without_direct_bypass() {
    use blackwire_common::Address;
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let unreachable_peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_port = unreachable_peer.local_addr().unwrap().port();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let config = serde_json::from_value(serde_json::json!({
        "inbounds": [{"tag":"in", "listen":"127.0.0.1", "port":port, "protocol":"vless",
            "settings":{"clients":[{"id":"11111111-1111-1111-1111-111111111111"}]}}],
        "outbounds":[{"tag":"proxy", "protocol":"tuic", "settings":{
            "address":"127.0.0.1", "port":peer_port, "skipCertVerify":true,
            "serverName":"localhost", "uuid":"11111111-1111-1111-1111-111111111111",
            "password":"test", "udpPoolEnabled":true}}]
    }))
    .unwrap();
    let instance = crate::Instance::from_config(std::sync::Arc::new(config))
        .await
        .unwrap();
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let session = blackwire_protocol::vless::open_vless_udp_session(
        Box::new(stream),
        &[0x11; 16],
        "",
        &Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, echo_port),
    )
    .await
    .unwrap();
    session
        .send(bytes::Bytes::from_static(b"must-not-bypass-routing"))
        .await
        .unwrap();
    assert!(!matches!(
        tokio::time::timeout(std::time::Duration::from_millis(100), session.recv()).await,
        Ok(Ok(_))
    ));
    let mut initial = [0; 2048];
    assert!(
        tokio::time::timeout(
            Duration::from_secs(2),
            unreachable_peer.recv_from(&mut initial)
        )
        .await
        .unwrap()
        .unwrap()
        .0 > 0
    );
    let mut packet = [0; 64];
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(100),
        echo.recv_from(&mut packet)
    )
    .await
    .is_err());
    drop(session);
    drop(instance);
}
