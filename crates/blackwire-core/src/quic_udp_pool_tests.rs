//! Configured handler selection and generation isolation during instance replacement.
use crate::Instance;
use blackwire_app::{features::UdpOutboundSession, Context};
use blackwire_common::Address;
use blackwire_config::schema::Config;
use blackwire_transport::{hysteria2, quic, tuic};
use bytes::Bytes;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, Notify},
    time::timeout,
};

struct Peer(tokio::task::JoinHandle<()>);
impl Drop for Peer {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn server(hysteria: bool) -> (SocketAddr, mpsc::Receiver<SocketAddr>, Peer) {
    server_with_reply_gate(hysteria, None).await
}
async fn server_with_reply_gate(
    hysteria: bool,
    gate: Option<Arc<Notify>>,
) -> (SocketAddr, mpsc::Receiver<SocketAddr>, Peer) {
    let (cert, key) = quic::dev_self_signed().unwrap();
    let endpoint =
        quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key).unwrap();
    let address = endpoint.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        let mut children = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = children.join_next(), if !children.is_empty() => {},
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let tx = tx.clone();
                    let gate = gate.clone();
                    children.spawn(async move {
                        let conn = incoming.await.unwrap();
                        let h3 = if hysteria {
                            let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone())).await.unwrap();
                            let (request, mut stream) = h3.accept().await.unwrap().unwrap().resolve_request().await.unwrap();
                            assert_eq!(request.headers().get("hysteria-auth").unwrap(), "secret");
                            stream.send_response(http::Response::builder().status(233).header("hysteria-udp", "true").header("hysteria-cc-rx", "0").body(()).unwrap()).await.unwrap();
                            stream.finish().await.unwrap();
                            Some(h3)
                        } else {
                            let raw = conn.accept_uni().await.unwrap().read_to_end(128).await.unwrap();
                            assert_eq!(&raw[..2], &[5,0]);
                            let uuid = uuid::Uuid::from_u128(1);
                            assert_eq!(&raw[2..18], uuid.as_bytes());
                            let mut token = [0;32];
                            conn.export_keying_material(&mut token, uuid.as_bytes(), b"secret").unwrap();
                            assert_eq!(&raw[18..], &token);
                            None
                        };
                        while let Ok(raw) = conn.read_datagram().await {
                            // Echo wire fragments independently, just as a datagram peer
                            // would transport them. Validate first-fragment addressing;
                            // the real outbound must reassemble the full reply.
                            let complete = if hysteria {
                                let packet = hysteria2::udp::decode_udp_datagram(&raw).unwrap();
                                assert_eq!(packet.dest, hysteria2::UdpDestination::Domain("session.test".into(), 443));
                                packet.frag_id + 1 == packet.frag_num
                            } else {
                                assert!(raw.len() >= 11 && raw[7] < raw[6]);
                                if raw[7] == 0 {
                                    let mut first = raw.to_vec();
                                    first[6] = 1; // Decode the first fragment's address in isolation.
                                    assert_eq!(tuic::decode_udp_packet(Bytes::from(first)).unwrap().addr,
                                        Address::Domain("session.test".into(), 443));
                                }
                                raw[7] + 1 == raw[6]
                            };
                            if let Some(gate) = &gate {
                                assert!(complete, "held-reply fixture uses one wire fragment");
                                tx.send(conn.remote_address()).await.unwrap();
                                gate.notified().await;
                                conn.send_datagram(raw).unwrap();
                            } else {
                                conn.send_datagram(raw).unwrap();
                                if complete { tx.send(conn.remote_address()).await.unwrap(); }
                            }
                        }
                        drop(h3);
                    });
                }
            }
        }
    });
    (address, rx, Peer(task))
}

#[tokio::test]
async fn routing_reload_preserves_a_peer_confirmed_in_flight_udp_exchange() {
    timeout(Duration::from_secs(8), async {
        let gate = Arc::new(Notify::new());
        let (address, mut incoming, _peer) =
            server_with_reply_gate(false, Some(Arc::clone(&gate))).await;
        let mut initial = (*config("tuic", address, Some(true))).clone();
        let mut replacement = initial.outbounds[0].clone();
        replacement.tag = "next".into();
        initial.outbounds.push(replacement);
        initial.routing = Some(
            serde_json::from_value(serde_json::json!({"rules":[{
                "type":"field","domain":["domain:session.test"],"outboundTag":"proxy"
            }]}))
            .unwrap(),
        );
        let instance = Instance::from_config(Arc::new(initial.clone()))
            .await
            .unwrap();
        let old = open(&instance).await;
        old.send(Bytes::from_static(b"pending-old")).await.unwrap();
        // Receipt is confirmed before reload; the peer holds its response.
        let old_source = incoming.recv().await.unwrap();
        let mut next = initial.clone();
        next.routing.as_mut().unwrap().rules[0].outbound_tag = "next".into();
        assert!(!crate::requires_instance_handover(&initial, &next));
        instance.reload.apply(&next).unwrap();
        gate.notify_one();
        assert_eq!(old.recv().await.unwrap().data.as_ref(), b"pending-old");
        let fresh = open(&instance).await;
        fresh
            .send(Bytes::from_static(b"after-reload"))
            .await
            .unwrap();
        let fresh_source = incoming.recv().await.unwrap();
        assert_ne!(fresh_source, old_source);
        gate.notify_one();
        assert_eq!(fresh.recv().await.unwrap().data.as_ref(), b"after-reload");
        old.send(Bytes::from_static(b"old-still-live"))
            .await
            .unwrap();
        assert_eq!(incoming.recv().await.unwrap(), old_source);
        gate.notify_one();
        assert_eq!(old.recv().await.unwrap().data.as_ref(), b"old-still-live");
    })
    .await
    .expect("in-flight reload fixture must finish");
}
fn config(protocol: &str, server: SocketAddr, policy: Option<bool>) -> Arc<Config> {
    let mut settings = serde_json::json!({
        "address":"127.0.0.1", "port":server.port(), "serverName":"localhost", "skipCertVerify":true,
        "auth":"secret", "password":"secret", "uuid":"00000000-0000-0000-0000-000000000001"
    });
    if let Some(policy) = policy {
        settings["udpPoolEnabled"] = policy.into();
    }
    Arc::new(
        serde_json::from_value(serde_json::json!({
            "inbounds":[], "outbounds":[{"tag":"proxy","protocol":protocol,"settings":settings}],
            "dns":{"servers":[],"fake_ip":{"enabled":true,"pool":"198.18.0.0/30"}}
        }))
        .unwrap(),
    )
}

#[tokio::test]
async fn socks_udp_associate_routes_fakeip_through_native_quic_outbounds() {
    use blackwire_app::features::InboundHandler;
    use blackwire_protocol::{
        socks::Socks5Inbound,
        socks5_udp::{encode_udp_datagram, parse_udp_datagram},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    timeout(Duration::from_secs(12), async {
        for (protocol, ipv6) in [("tuic", false), ("hysteria2", true)] {
            let (address, mut incoming, _peer) = server(protocol == "hysteria2").await;
            let instance = Instance::from_config(config(protocol, address, Some(true)))
                .await
                .unwrap();
            let fake = instance
                .dns_module()
                .unwrap()
                .resolve_fake("session.test")
                .unwrap();
            let destination = Address::Ipv4(fake, 443);
            let socket = tokio::net::UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" })
                .await
                .unwrap();
            let source = socket.local_addr().unwrap();
            let (mut control, stream) = tokio::io::duplex(1024);
            let dispatcher = instance.dispatcher();
            let task = tokio::spawn(async move {
                Socks5Inbound::new("socks-test", None)
                    .handle(Box::new(stream), source, dispatcher)
                    .await
                    .unwrap();
            });
            let mut task_guard = Peer(task);
            control.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0; 2];
            control.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 0]);
            control
                .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut header = [0; 4];
            control.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..3], &[5, 0, 0]);
            assert_eq!(header[3], if ipv6 { 4 } else { 1 });
            let mut tail = vec![0; if ipv6 { 18 } else { 6 }];
            control.read_exact(&mut tail).await.unwrap();
            let port = u16::from_be_bytes(tail[tail.len() - 2..].try_into().unwrap());
            let relay = SocketAddr::new(source.ip(), port);
            let payload = vec![42; 4096];
            let packet = encode_udp_datagram(&destination, &payload).unwrap();
            let mut buffer = vec![0; 8192];
            let mut observed_source = None;
            for _ in 0..2 {
                socket.send_to(&packet, relay).await.unwrap();
                let (n, _) = socket.recv_from(&mut buffer).await.unwrap();
                let (reply_destination, response) = parse_udp_datagram(&buffer[..n]).unwrap();
                assert_eq!(reply_destination, destination);
                assert_eq!(response, payload);
                let source = incoming.recv().await.unwrap();
                if let Some(previous) = observed_source {
                    assert_eq!(source, previous);
                }
                observed_source = Some(source);
            }
            control.shutdown().await.unwrap();
            // Wait for association cleanup before the fixture/peer is dropped.
            let mut eof = [0; 1];
            assert_eq!(control.read(&mut eof).await.unwrap(), 0);
            (&mut task_guard.0).await.unwrap();
        }
    })
    .await
    .expect("SOCKS native QUIC fixture must finish");
}

#[tokio::test]
async fn trojan_udp_associate_routes_fakeip_through_native_quic_outbounds() {
    use blackwire_app::features::InboundHandler;
    use blackwire_protocol::trojan::{
        compute_token, open_trojan_udp_session, TrojanInbound, TrojanUser,
    };
    timeout(Duration::from_secs(12), async {
        for protocol in ["tuic", "hysteria2"] {
            let (address, mut incoming, _peer) = server(protocol == "hysteria2").await;
            let instance = Instance::from_config(config(protocol, address, Some(true)))
                .await
                .unwrap();
            let fake = instance
                .dns_module()
                .unwrap()
                .resolve_fake("session.test")
                .unwrap();
            let destination = Address::Ipv4(fake, 443);
            let (stream, peer) = tokio::io::duplex(32768);
            let dispatcher = instance.dispatcher();
            let inbound = TrojanInbound::new_with_users(
                "trojan-test",
                &[TrojanUser {
                    password: "password".into(),
                    label: Some("native-trojan-user".into()),
                }],
                None,
                None,
            );
            let task = tokio::spawn(async move {
                inbound
                    .handle(
                        Box::new(peer),
                        "127.0.0.1:3210".parse().unwrap(),
                        dispatcher,
                    )
                    .await
                    .unwrap();
            });
            let mut task_guard = Peer(task);
            let flow =
                open_trojan_udp_session(Box::new(stream), &compute_token("password"), &destination)
                    .await
                    .unwrap();
            let mut previous_source = None;
            for size in [4096, 8192] {
                let payload = Bytes::from(vec![42; size]);
                flow.send(payload.clone()).await.unwrap();
                let reply = flow.recv().await.unwrap();
                assert_eq!(reply.source, destination);
                assert_eq!(reply.data, payload);
                let source = incoming.recv().await.unwrap();
                if let Some(previous) = previous_source {
                    assert_eq!(source, previous);
                }
                previous_source = Some(source);
            }
            drop(flow);
            (&mut task_guard.0).await.unwrap();
        }
    })
    .await
    .expect("Trojan native QUIC fixture must finish");
}
#[tokio::test]
async fn vmess_udp_associate_routes_fakeip_through_native_quic_outbounds() {
    use blackwire_app::features::InboundHandler;
    use blackwire_protocol::vmess::{
        auth::cmd_key, open_vmess_udp_session, VmessInbound, VmessUserRegistry,
    };
    timeout(Duration::from_secs(12), async {
        for protocol in ["tuic", "hysteria2"] {
            let (address, mut incoming, _peer) = server(protocol == "hysteria2").await;
            let instance = Instance::from_config(config(protocol, address, Some(true)))
                .await
                .unwrap();
            let fake = instance
                .dns_module()
                .unwrap()
                .resolve_fake("session.test")
                .unwrap();
            let destination = Address::Ipv4(fake, 443);
            let (stream, peer) = tokio::io::duplex(32768);
            let dispatcher = instance.dispatcher();
            let registry = VmessUserRegistry::new();
            let uuid = [1; 16];
            registry.add_user(uuid, "native-vmess-user");
            let inbound = VmessInbound::new("vmess-test", registry, None, None);
            let task = tokio::spawn(async move {
                inbound
                    .handle(
                        Box::new(peer),
                        "127.0.0.1:3210".parse().unwrap(),
                        dispatcher,
                    )
                    .await
                    .unwrap();
            });
            let mut task_guard = Peer(task);
            let flow = open_vmess_udp_session(Box::new(stream), &cmd_key(&uuid), &destination)
                .await
                .unwrap();
            let mut previous_source = None;
            for size in [512, 2030] {
                let payload = Bytes::from(vec![42; size]);
                flow.send(payload.clone()).await.unwrap();
                let reply = flow.recv().await.unwrap();
                assert_eq!(reply.source, destination);
                assert_eq!(reply.data, payload);
                let source = incoming.recv().await.unwrap();
                if let Some(previous) = previous_source {
                    assert_eq!(source, previous);
                }
                previous_source = Some(source);
            }
            drop(flow);
            (&mut task_guard.0).await.unwrap();
        }
    })
    .await
    .expect("VMess native QUIC fixture must finish");
}
#[tokio::test]
async fn ss2022_udp_listener_routes_fakeip_through_native_quic_outbounds() {
    use blackwire_protocol::ss2022::{
        inbound::Ss2022AuthStore, udp_session::open_ss2022_udp_session,
    };
    timeout(Duration::from_secs(12), async {
        for protocol in ["tuic", "hysteria2"] {
            let (address, mut incoming, _peer) = server(protocol == "hysteria2").await;
            let reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let listener = reservation.local_addr().unwrap();
            drop(reservation);
            let mut initial = (*config(protocol, address, Some(true))).clone();
            initial.inbounds = vec![serde_json::from_value(serde_json::json!({
                "tag":"ss-routed-test", "listen":"127.0.0.1", "port":listener.port(), "protocol":"shadowsocks",
                "settings":{"password":"native-ss-password", "method":"2022-blake3-aes-256-gcm", "network":"udp"}
            })).unwrap()];
            let instance = Instance::from_config(Arc::new(initial)).await.unwrap();
            let fake = instance.dns_module().unwrap().resolve_fake("session.test").unwrap();
            let destination = Address::Ipv4(fake, 443);
            let auth = Ss2022AuthStore::new();
            auth.replace_password("native-ss-password", Some("native-ss-user"));
            let flow = open_ss2022_udp_session(listener, &auth.load().unwrap().psk, &destination).await.unwrap();
            let mut previous_source = None;
            for size in [4096,8192] {
                let payload = Bytes::from(vec![42;size]);
                flow.send(payload.clone()).await.unwrap();
                let reply = flow.recv().await.unwrap();
                assert_eq!(reply.source, destination);
                assert_eq!(reply.data, payload);
                let source = incoming.recv().await.unwrap();
                if let Some(previous) = previous_source { assert_eq!(source, previous); }
                previous_source = Some(source);
            }
            drop(flow);
            drop(instance);
            timeout(Duration::from_secs(2), async {
                loop {
                    if std::net::UdpSocket::bind(listener).is_ok() { break; }
                    tokio::task::yield_now().await;
                }
            }).await.expect("instance drop releases its SS2022 UDP listener");
        }
    }).await.expect("SS2022 routed native QUIC fixture must finish");
}

#[tokio::test]
async fn vless_mux_and_xudp_listeners_route_fakeip_through_native_quic_outbounds() {
    use blackwire_protocol::vless::{
        codec::{encode_request, Command},
        mux,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    timeout(Duration::from_secs(15), async {
        for protocol in ["tuic", "hysteria2"] {
            let (address, mut incoming, _peer) = server(protocol == "hysteria2").await;
            let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let listener = reservation.local_addr().unwrap();
            drop(reservation);
            let mut initial = (*config(protocol, address, Some(true))).clone();
            initial.inbounds = vec![serde_json::from_value(serde_json::json!({
                "tag":"mux-routed-test", "listen":"127.0.0.1", "port":listener.port(), "protocol":"vless",
                "settings":{"clients":[{"id":"11111111-1111-1111-1111-111111111111", "email":"native-mux-user"}]}
            })).unwrap()];
            let instance = Instance::from_config(Arc::new(initial)).await.unwrap();
            let fake = instance.dns_module().unwrap().resolve_fake("session.test").unwrap();
            let destination = Address::Ipv4(fake, 443);
            for xudp in [false, true] {
                let mut connection = tokio::net::TcpStream::connect(listener).await.unwrap();
                connection.write_all(&encode_request(&[0x11;16], "", Command::Mux, &Address::Domain(mux::MUX_DOMAIN.into(),666)).unwrap()).await.unwrap();
                let mut response_header = [0;2];
                connection.read_exact(&mut response_header).await.unwrap();
                assert_eq!(response_header,[0,0]);
                let id = if xudp {0} else {7};
                let mut source = None;
                for (index, size) in [0,4096,8192].into_iter().enumerate() {
                    let metadata = if index == 0 {
                        if xudp { mux::encode_new_metadata_xudp(&destination,&[1;8],mux::OPT_DATA).unwrap() }
                        else { let mut meta = mux::encode_new_metadata(id,&destination,mux::OPT_DATA).unwrap(); meta[4]=mux::TargetNetwork::Udp as u8; meta }
                    } else if xudp { mux::encode_keep_metadata_udp(id,&destination,mux::OPT_DATA).unwrap() }
                    else { mux::encode_keep_metadata(id,mux::OPT_DATA) };
                    let payload = vec![42;size];
                    connection.write_all(&mux::encode_frame(&metadata,Some(&payload)).unwrap()).await.unwrap();
                    let length = connection.read_u16().await.unwrap() as usize;
                    let mut metadata = vec![0;length];
                    connection.read_exact(&mut metadata).await.unwrap();
                    let metadata = mux::parse_metadata(&metadata).unwrap();
                    assert_eq!(metadata.session_id,id);
                    assert_eq!(metadata.status,mux::SessionStatus::Keep);
                    assert_eq!(metadata.target,if xudp { Some((mux::TargetNetwork::Udp,destination.clone())) } else {None});
                    let length = connection.read_u16().await.unwrap() as usize;
                    let mut reply = vec![0;length];
                    connection.read_exact(&mut reply).await.unwrap();
                    assert_eq!(reply,payload);
                    let current = incoming.recv().await.unwrap();
                    if let Some(previous) = source {assert_eq!(previous,current);}
                    source = Some(current);
                }
                connection.write_all(&mux::encode_frame(&mux::encode_end_metadata(id,0),None).unwrap()).await.unwrap();
                connection.shutdown().await.unwrap();
            }
            drop(instance);
            timeout(Duration::from_secs(2), async {
                loop { if std::net::TcpListener::bind(listener).is_ok() {break;} tokio::task::yield_now().await; }
            }).await.expect("instance drop releases its VLESS mux listener");
        }
    }).await.expect("VLESS mux native QUIC fixture must finish");
}

#[tokio::test]
async fn tuic_udp_listener_routes_fakeip_through_native_quic_outbounds() {
    struct Certificates(std::path::PathBuf);
    impl Drop for Certificates {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    timeout(Duration::from_secs(15), async {
        let directory = Certificates(std::env::temp_dir().join(format!("blackwire-tuic-routing-{}", uuid::Uuid::new_v4())));
        std::fs::create_dir(&directory.0).unwrap();
        let (certificate, key) = quic::dev_self_signed().unwrap();
        let cert_path = directory.0.join("cert.pem");
        let key_path = directory.0.join("key.pem");
        std::fs::write(&cert_path, certificate).unwrap();
        std::fs::write(&key_path, key).unwrap();
        for protocol in ["tuic", "hysteria2"] {
            let (address, mut incoming, _peer) = server(protocol == "hysteria2").await;
            let reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let listener = reservation.local_addr().unwrap();
            drop(reservation);
            let mut initial = (*config(protocol, address, Some(true))).clone();
            initial.inbounds = vec![serde_json::from_value(serde_json::json!({
                "tag":"tuic-routed-test", "listen":"127.0.0.1", "port":listener.port(), "protocol":"tuic",
                "settings":{"users":[{"uuid":"11111111-1111-1111-1111-111111111111", "password":"native-tuic-password", "email":"native-tuic-user"}], "network":"udp"},
                "streamSettings":{"network":"quic", "security":"tls", "tlsSettings":{"serverName":"localhost", "certificateFile":cert_path, "keyFile":key_path}}
            })).unwrap()];
            let instance = Instance::from_config(Arc::new(initial)).await.unwrap();
            let fake = instance.dns_module().unwrap().resolve_fake("session.test").unwrap();
            let destination = Address::Ipv4(fake, 443);
            let flow = tuic::TuicUdpSession::connect(&tuic::TuicClientConfig {
                server:listener, server_name:"localhost".into(), uuid:uuid::Uuid::from_bytes([0x11;16]),
                password:"native-tuic-password".into(), skip_cert_verify:true, endpoint_shards:1,
                socket:Default::default(), enable_udp:true,
            }).await.unwrap();
            let mut previous_source = None;
            for size in [0,4096,8192] {
                let payload = vec![42;size];
                flow.send(destination.clone(), &payload).await.unwrap();
                let reply = flow.recv().await.unwrap();
                assert_eq!(reply.addr, destination);
                assert_eq!(reply.data.as_ref(), payload);
                let source = incoming.recv().await.unwrap();
                if let Some(previous) = previous_source { assert_eq!(source, previous); }
                previous_source = Some(source);
            }
            drop(flow);
            drop(instance);
            timeout(Duration::from_secs(2), async {
                loop { if std::net::UdpSocket::bind(listener).is_ok() { break; } tokio::task::yield_now().await; }
            }).await.expect("instance drop releases its TUIC listener");
        }
    }).await.expect("TUIC routed native QUIC fixture must finish");
}

#[tokio::test]
async fn hysteria2_udp_listener_routes_fakeip_through_native_quic_outbounds() {
    struct Certificates(std::path::PathBuf);
    impl Drop for Certificates {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    timeout(Duration::from_secs(15), async {
        let directory = Certificates(std::env::temp_dir().join(format!("blackwire-hy-routing-{}", uuid::Uuid::new_v4())));
        std::fs::create_dir(&directory.0).unwrap();
        let (certificate, key) = quic::dev_self_signed().unwrap();
        let cert_path = directory.0.join("cert.pem");
        let key_path = directory.0.join("key.pem");
        std::fs::write(&cert_path, certificate).unwrap();
        std::fs::write(&key_path, key).unwrap();
        for protocol in ["tuic", "hysteria2"] {
            let (address, mut incoming, _peer) = server(protocol == "hysteria2").await;
            let reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let listener = reservation.local_addr().unwrap();
            drop(reservation);
            let mut initial = (*config(protocol, address, Some(true))).clone();
            initial.inbounds = vec![serde_json::from_value(serde_json::json!({
                "tag":"hy-routed-test", "listen":"127.0.0.1", "port":listener.port(), "protocol":"hysteria2",
                "settings":{"auth":"native-hy-password"},
                "streamSettings":{"network":"quic", "security":"tls", "tlsSettings":{"serverName":"localhost", "certificateFile":cert_path, "keyFile":key_path}}
            })).unwrap()];
            let instance = Instance::from_config(Arc::new(initial)).await.unwrap();
            let fake = instance.dns_module().unwrap().resolve_fake("session.test").unwrap();
            let flow = hysteria2::Hysteria2UdpSession::connect(&hysteria2::Hysteria2ClientConfig {
                server: listener, server_name: "localhost".into(), password: "native-hy-password".into(),
                up_mbps: 50, down_mbps: 50, skip_cert_verify: true,
                congestion: Default::default(), endpoint_shards: 1, socket: Default::default(),
                datagram_enabled: true, fec: Default::default(), datagram_policy: Default::default(),
            }).await.unwrap();
            let mut previous_source = None;
            for size in [0,4096,8192] {
                let payload = vec![42;size];
                flow.send(hysteria2::udp::Destination::V4(fake, 443), Bytes::from(payload.clone())).unwrap();
                let reply = flow.recv().await.unwrap();
                assert_eq!(reply.dest, hysteria2::udp::Destination::V4(fake, 443));
                assert_eq!(reply.data.as_ref(), payload);
                let source = incoming.recv().await.unwrap();
                if let Some(previous) = previous_source { assert_eq!(source, previous); }
                previous_source = Some(source);
            }
            drop(flow);
            drop(instance);
            timeout(Duration::from_secs(2), async {
                loop { if std::net::UdpSocket::bind(listener).is_ok() { break; } tokio::task::yield_now().await; }
            }).await.expect("instance drop releases its Hysteria2 listener");
        }
    }).await.expect("Hysteria2 routed native QUIC fixture must finish");
}

async fn open(instance: &Instance) -> Arc<dyn UdpOutboundSession> {
    let fake = instance
        .dns_module()
        .unwrap()
        .resolve_fake("session.test")
        .unwrap();
    let route = instance
        .dispatcher()
        .prepare_udp_route(Context::default(), Address::Ipv4(fake, 443))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        route.destination,
        Address::Domain("session.test".into(), 443)
    );
    route.open_session().await.unwrap().unwrap()
}
async fn roundtrip(
    flow: &Arc<dyn UdpOutboundSession>,
    incoming: &mut mpsc::Receiver<SocketAddr>,
    payload: &'static [u8],
) -> SocketAddr {
    flow.send(Bytes::from_static(payload)).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), flow.recv())
            .await
            .unwrap()
            .unwrap()
            .data
            .as_ref(),
        payload
    );
    incoming.recv().await.unwrap()
}
#[tokio::test]
async fn config_selects_pool_and_replacement_instances_preserve_old_leases_without_sharing() {
    for (protocol, hysteria) in [("tuic", false), ("hysteria2", true)] {
        for policy in [None, Some(false), Some(true)] {
            timeout(Duration::from_secs(8), async {
                let (address, mut incoming, _peer) = server(hysteria).await;
                let initial = config(protocol, address, policy);
                let old = Instance::from_config(Arc::clone(&initial)).await.unwrap();
                let one = open(&old).await;
                let two = open(&old).await;
                let first = roundtrip(&one, &mut incoming, b"one").await;
                let second = roundtrip(&two, &mut incoming, b"two").await;
                assert_eq!(first == second, policy == Some(true));
                let replacement_config = config(protocol, address, Some(policy != Some(true)));
                assert!(crate::requires_instance_handover(
                    &initial,
                    &replacement_config
                ));
                let replacement = Instance::from_config(replacement_config).await.unwrap();
                let next = open(&replacement).await;
                let next_peer = roundtrip(&next, &mut incoming, b"replacement").await;
                assert_ne!(next_peer, first);
                assert_ne!(next_peer, second);
                // The handover drops the old instance; existing leases retain its generation.
                drop(old);
                drop(one);
                assert_eq!(
                    roundtrip(&two, &mut incoming, b"old lease drains").await,
                    second
                );
                assert_eq!(
                    roundtrip(&next, &mut incoming, b"new lease live").await,
                    next_peer
                );
                drop(two);
                drop(next);
                drop(replacement);
            })
            .await
            .expect("configured pool/handover fixture must finish");
        }
    }
}
