//! Local wire fixtures; these do not install TUN routes or use external peers.
use crate::{hysteria2, quic, tuic, tun};
use blackwire_app::{
    dispatcher::DefaultDispatcher,
    dns::{DnsModule, DnsModuleConfig},
    features::OutboundHandler,
    router::{Route, Router, RoutingContext},
};
use blackwire_common::{Address, Network};
use bytes::Bytes;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::time::timeout;

struct SessionRouter;
impl Router for SessionRouter {
    fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
        assert_eq!(ctx.network, Network::Udp);
        assert_eq!(*ctx.dest, Address::Domain("session.test".into(), 443));
        (
            Route {
                outbound_tag: Arc::from("proxy"),
            },
            true,
        )
    }
}
fn hysteria_config(server: SocketAddr) -> hysteria2::Hysteria2ClientConfig {
    hysteria2::Hysteria2ClientConfig {
        server,
        server_name: "localhost".into(),
        password: "secret".into(),
        up_mbps: 10,
        down_mbps: 10,
        skip_cert_verify: true,
        congestion: quic::CongestionConfig::default(),
        endpoint_shards: 1,
        socket: quic::QuicSocketConfig::default(),
        datagram_enabled: true,
        fec: hysteria2::FecPolicy::default(),
        datagram_policy: hysteria2::DatagramPolicy::default(),
    }
}
fn tuic_config(server: SocketAddr) -> tuic::TuicClientConfig {
    tuic::TuicClientConfig {
        server,
        server_name: "localhost".into(),
        uuid: uuid::Uuid::from_u128(1),
        password: "secret".into(),
        skip_cert_verify: true,
        endpoint_shards: 1,
        socket: quic::QuicSocketConfig::default(),
        enable_udp: true,
    }
}
async fn h3_auth(
    conn: &quinn::Connection,
    udp_enabled: bool,
) -> h3::server::Connection<h3_quinn::Connection, Bytes> {
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    let (request, mut stream) = h3
        .accept()
        .await
        .unwrap()
        .unwrap()
        .resolve_request()
        .await
        .unwrap();
    assert_eq!(request.headers().get("hysteria-auth").unwrap(), "secret");
    let mut headers = http::HeaderMap::new();
    hysteria2::proto::auth_response_to_headers(
        &mut headers,
        &hysteria2::AuthResponse {
            ok: true,
            udp_enabled,
            rx_bps: 0,
            rx_auto: true,
        },
    );
    let mut response = http::Response::builder().status(233);
    for (name, value) in &headers {
        response = response.header(name, value);
    }
    stream
        .send_response(response.body(()).unwrap())
        .await
        .unwrap();
    stream.finish().await.unwrap();
    h3
}

#[tokio::test]
async fn native_quic_outbounds_reuse_flows_filter_ids_preserve_fakeip_and_close() {
    for (hysteria, pooled) in [(true, false), (true, true), (false, false), (false, true)] {
        timeout(Duration::from_secs(5), async {
            let (cert, key) = quic::dev_self_signed().unwrap();
            let endpoint =
                quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key).unwrap();
            let server = endpoint.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                let h3 = if hysteria {
                    Some(h3_auth(&conn, true).await)
                } else {
                    let mut auth = conn.accept_uni().await.unwrap();
                    let raw = auth.read_to_end(128).await.unwrap();
                    assert_eq!(&raw[..2], &[5, 0]);
                    let uuid = uuid::Uuid::from_u128(1);
                    assert_eq!(&raw[2..18], uuid.as_bytes());
                    let mut token = [0; 32];
                    conn.export_keying_material(&mut token, uuid.as_bytes(), b"secret")
                        .unwrap();
                    assert_eq!(&raw[18..], &token);
                    None
                };
                let mut flow_id = None;
                let mut packet_id = None;
                let mut payloads = Vec::new();
                for _ in 0..2 {
                    let raw = conn.read_datagram().await.unwrap();
                    let (id, sequence, address, payload) = if hysteria {
                        let packet = hysteria2::udp::decode_udp_datagram(&raw).unwrap();
                        assert_eq!(
                            packet.dest,
                            hysteria2::UdpDestination::Domain("session.test".into(), 443)
                        );
                        (
                            packet.session_id,
                            packet.packet_id,
                            Address::Domain("session.test".into(), 443),
                            packet.data,
                        )
                    } else {
                        let packet = tuic::decode_udp_packet(raw).unwrap();
                        (
                            u32::from(packet.assoc_id),
                            packet.pkt_id,
                            packet.addr,
                            packet.data,
                        )
                    };
                    assert_eq!(address, Address::Domain("session.test".into(), 443));
                    if let Some(previous) = flow_id {
                        assert_eq!(previous, id);
                    }
                    if let Some(previous) = packet_id {
                        assert_ne!(previous, sequence);
                    }
                    flow_id = Some(id);
                    packet_id = Some(sequence);
                    payloads.push(payload.to_vec());
                }
                payloads.sort();
                assert_eq!(payloads, vec![b"one".to_vec(), b"two".to_vec()]);
                let id = flow_id.unwrap();
                // A foreign association must never be returned to this TUN flow.
                for (index, payload) in [
                    b"foreign".as_slice(),
                    b"first".as_slice(),
                    b"extra".as_slice(),
                    b"".as_slice(),
                ]
                .into_iter()
                .enumerate()
                {
                    let flow = if index == 0 { id.wrapping_add(1) } else { id };
                    let encoded = if hysteria {
                        hysteria2::udp::encode_udp_datagram(&hysteria2::udp::UdpDatagram {
                            session_id: flow,
                            packet_id: index as u16,
                            frag_id: 0,
                            frag_num: 1,
                            dest: hysteria2::UdpDestination::Domain("session.test".into(), 443),
                            data: Bytes::copy_from_slice(payload),
                        })
                    } else {
                        tuic::encode_udp_packet(&tuic::TuicUdpPacket {
                            assoc_id: flow as u16,
                            pkt_id: index as u16,
                            addr: Address::Domain("session.test".into(), 443),
                            data: Bytes::copy_from_slice(payload),
                        })
                        .unwrap()
                    };
                    conn.send_datagram(encoded).unwrap();
                }
                conn.closed().await;
                drop(h3);
                endpoint.wait_idle().await;
            });
            let outbound: Arc<dyn OutboundHandler> = if hysteria && pooled {
                hysteria2::Hysteria2OutboundHandler::new_with_udp_pool(
                    hysteria_config(server),
                    "proxy".into(),
                )
            } else if hysteria {
                hysteria2::Hysteria2OutboundHandler::new(hysteria_config(server), "proxy".into())
            } else if pooled {
                tuic::TuicOutboundHandler::new_with_udp_pool(tuic_config(server), "proxy".into())
            } else {
                tuic::TuicOutboundHandler::new(tuic_config(server), "proxy".into())
            };
            let dns = Arc::new(
                DnsModule::new(DnsModuleConfig {
                    fake_ip_enabled: true,
                    ..Default::default()
                })
                .await
                .unwrap(),
            );
            let fake = dns.resolve_fake("session.test").unwrap();
            let dispatcher = DefaultDispatcher::new_with_dns(
                Arc::new(SessionRouter),
                std::collections::HashMap::from([("proxy".into(), outbound)]),
                dns,
            );
            let mut table = tun::UdpNatTable::new(0, Duration::from_secs(60), 4)
                .with_dispatcher(dispatcher, "tun-socks");
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let reversed = tun::IpPacket {
                src: fake.into(),
                dst: "10.0.0.2".parse().unwrap(),
                src_port: 443,
                dst_port: 12345,
                protocol: tun::TransportProtocol::Udp,
                header_len: 0,
                payload_offset: 0,
                transport_offset: 0,
                payload_len: 0,
                tcp_seq: None,
                tcp_ack: None,
                tcp_flags: None,
            };
            for payload in [b"one".as_slice(), b"two".as_slice()] {
                let raw = tun::build_udp_response_packet(&reversed, payload).unwrap();
                table
                    .forward(&tun::parse_ip_packet(&raw).unwrap(), &raw, &tx)
                    .await
                    .unwrap();
            }
            for expected in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()] {
                let raw = rx.recv().await.unwrap();
                let packet = tun::parse_ip_packet(&raw).unwrap();
                assert_eq!(packet.src, fake);
                assert_eq!(packet.src_port, 443);
                assert_eq!(packet.dst_port, 12345);
                assert_eq!(packet.payload(&raw).unwrap(), expected);
            }
            assert_eq!(table.len(), 1);
            table.clear_for_network_change();
            if pooled {
                // The idle pool belongs to the dispatcher; drop that owner to
                // verify shutdown without waiting for the ordinary idle timeout.
                drop(table);
            }
            peer.await.unwrap();
        })
        .await
        .expect("native QUIC flow must complete and clean up");
    }
}

#[tokio::test]
async fn disabled_native_udp_is_rejected_before_dialing() {
    let unreachable = "127.0.0.1:9".parse().unwrap();
    let dest = Address::Domain("session.test".into(), 443);
    let ctx = blackwire_app::Context::default();
    let mut h2 = hysteria_config(unreachable);
    h2.datagram_enabled = false;
    let handler = hysteria2::Hysteria2OutboundHandler::new(h2, "proxy".into());
    assert!(matches!(
        handler.open_udp_session(&ctx, &dest).await,
        Err(blackwire_common::ProxyError::Protocol(_))
    ));
    let mut config = tuic_config(unreachable);
    config.enable_udp = false;
    let handler = tuic::TuicOutboundHandler::new(config, "proxy".into());
    assert!(matches!(
        handler.open_udp_session(&ctx, &dest).await,
        Err(blackwire_common::ProxyError::Protocol(_))
    ));
}

#[tokio::test]
async fn hysteria_remote_udp_disabled_fails_session_open_and_closes_auth_connection() {
    timeout(Duration::from_secs(5), async {
        let (cert, key) = quic::dev_self_signed().unwrap();
        let endpoint =
            quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key).unwrap();
        let server = endpoint.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let _h3 = h3_auth(&conn, false).await;
            conn.closed().await;
        });
        let handler =
            hysteria2::Hysteria2OutboundHandler::new(hysteria_config(server), "proxy".into());
        assert!(matches!(
            handler
                .open_udp_session(
                    &blackwire_app::Context::default(),
                    &Address::Domain("session.test".into(), 443)
                )
                .await,
            Err(blackwire_common::ProxyError::UnsupportedNetwork)
        ));
        peer.await.unwrap();
    })
    .await
    .expect("failed H3 auth must not leak its driver/connection");
}

#[tokio::test]
async fn incomplete_fragmented_replies_are_not_delivered_and_invalid_sends_are_recoverable() {
    for (hysteria, pooled) in [(true, false), (true, true), (false, false), (false, true)] {
        timeout(Duration::from_secs(5), async {
            let (cert, key) = quic::dev_self_signed().unwrap();
            let endpoint =
                quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key).unwrap();
            let server = endpoint.local_addr().unwrap();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            let peer = tokio::spawn(async move {
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                let h3 = if hysteria {
                    Some(h3_auth(&conn, true).await)
                } else {
                    let mut auth = conn.accept_uni().await.unwrap();
                    auth.read_to_end(128).await.unwrap();
                    None
                };
                let raw = conn.read_datagram().await.unwrap();
                let response = if hysteria {
                    let mut packet = hysteria2::udp::decode_udp_datagram(&raw).unwrap();
                    packet.frag_num = 2;
                    hysteria2::udp::encode_udp_datagram(&packet)
                } else {
                    let packet = tuic::decode_udp_packet(raw).unwrap();
                    let mut encoded = tuic::encode_udp_packet(&packet).unwrap().to_vec();
                    encoded[6] = 2;
                    Bytes::from(encoded)
                };
                conn.send_datagram(response.clone()).unwrap();
                resume_rx.await.unwrap();
                let mut complete = response.to_vec();
                if hysteria {
                    complete[7] = 1;
                } else {
                    complete[6] = 1;
                }
                conn.send_datagram(Bytes::from(complete)).unwrap();
                conn.closed().await;
                drop(h3);
            });
            let handler: Arc<dyn OutboundHandler> = if hysteria && pooled {
                hysteria2::Hysteria2OutboundHandler::new_with_udp_pool(
                    hysteria_config(server),
                    "proxy".into(),
                )
            } else if hysteria {
                hysteria2::Hysteria2OutboundHandler::new(hysteria_config(server), "proxy".into())
            } else if pooled {
                tuic::TuicOutboundHandler::new_with_udp_pool(tuic_config(server), "proxy".into())
            } else {
                tuic::TuicOutboundHandler::new(tuic_config(server), "proxy".into())
            };
            let session = handler
                .open_udp_session(
                    &blackwire_app::Context::default(),
                    &Address::Ipv6("2001:db8::1".parse().unwrap(), 443),
                )
                .await
                .unwrap()
                .unwrap();
            // Cancelling an idle recv must leave the association usable.
            let mut receive = Box::pin(session.recv());
            std::future::poll_fn(|cx| {
                use std::future::Future;
                assert!(receive.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            drop(receive);
            assert!(session.send(Bytes::from(vec![0; 65508])).await.is_err());
            session.send(Bytes::from_static(b"valid")).await.unwrap();
            assert!(timeout(Duration::from_millis(30), session.recv())
                .await
                .is_err());
            resume_tx.send(()).unwrap();
            assert_eq!(session.recv().await.unwrap().data.as_ref(), b"valid");
            drop(session);
            drop(handler);
            peer.await.unwrap();
        })
        .await
        .expect("missing fragments must not deliver a partial payload");
    }
}

#[tokio::test]
async fn invalid_h3_auth_header_does_not_leak_a_driver_or_connection() {
    timeout(Duration::from_secs(5), async {
        let (cert, key) = quic::dev_self_signed().unwrap();
        let endpoint =
            quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key).unwrap();
        let server = endpoint.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            conn.closed().await;
        });
        let mut config = hysteria_config(server);
        config.password = "invalid\nheader".into();
        let handler = hysteria2::Hysteria2OutboundHandler::new(config, "proxy".into());
        assert!(matches!(
            handler
                .open_udp_session(
                    &blackwire_app::Context::default(),
                    &Address::Domain("session.test".into(), 443)
                )
                .await,
            Err(blackwire_common::ProxyError::Protocol(_))
        ));
        peer.await.unwrap();
    })
    .await
    .expect("auth setup error must release the H3 driver");
}

#[tokio::test]
async fn large_native_packets_reassemble_after_reordering_and_receive_cancellation() {
    for (hysteria, pooled) in [(true, false), (true, true), (false, false), (false, true)] {
        timeout(Duration::from_secs(5), async {
            let (cert, key) = quic::dev_self_signed().unwrap();
            let endpoint =
                quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key).unwrap();
            let server = endpoint.local_addr().unwrap();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            let payload: Vec<u8> = (0..65507).map(|index| (index % 251) as u8).collect();
            let expected = payload.clone();
            let peer = tokio::spawn(async move {
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                let h3 = if hysteria {
                    Some(h3_auth(&conn, true).await)
                } else {
                    conn.accept_uni()
                        .await
                        .unwrap()
                        .read_to_end(128)
                        .await
                        .unwrap();
                    None
                };
                let mut fragments = Vec::new();
                let mut count = None;
                let mut packet_id = None;
                loop {
                    let wire = conn.read_datagram().await.unwrap();
                    let (total, index, id, data) = if hysteria {
                        let packet = hysteria2::udp::decode_udp_datagram(&wire).unwrap();
                        assert_eq!(
                            packet.dest,
                            hysteria2::UdpDestination::V6("2001:db8::1".parse().unwrap(), 443)
                        );
                        (
                            packet.frag_num,
                            packet.frag_id,
                            packet.packet_id,
                            packet.data,
                        )
                    } else {
                        // Decode the fixed TUIC fields independently of the packet codec.
                        assert_eq!(&wire[..2], &[5, 2]);
                        let size = usize::from(u16::from_be_bytes([wire[8], wire[9]]));
                        if wire[7] == 0 {
                            assert_eq!(wire[10], 2);
                        } else {
                            assert_eq!(wire[10], 255);
                        }
                        (
                            wire[6],
                            wire[7],
                            u16::from_be_bytes([wire[4], wire[5]]),
                            wire.slice(wire.len() - size..),
                        )
                    };
                    assert!(total > 1);
                    assert_eq!(*count.get_or_insert(total), total);
                    assert_eq!(*packet_id.get_or_insert(id), id);
                    assert_eq!(usize::from(index), fragments.len());
                    fragments.push((wire, data));
                    if fragments.len() == usize::from(total) {
                        break;
                    }
                }
                let received: Vec<u8> = fragments
                    .iter()
                    .flat_map(|(_, data)| data.iter().copied())
                    .collect();
                assert_eq!(received, expected);
                // Foreign associations cannot enter this client's reassembly state.
                let mut foreign = fragments.last().unwrap().0.to_vec();
                if hysteria {
                    foreign[0] ^= 1;
                } else {
                    foreign[2] ^= 1;
                }
                conn.send_datagram(Bytes::from(foreign)).unwrap();
                let first = fragments.pop().unwrap().0;
                conn.send_datagram(first.clone()).unwrap();
                conn.send_datagram(first).unwrap(); // duplicate is ignored
                resume_rx.await.unwrap();
                for (wire, _) in fragments.into_iter().rev() {
                    conn.send_datagram(wire).unwrap();
                }
                conn.closed().await;
                drop(h3);
            });
            let handler: Arc<dyn OutboundHandler> = if hysteria && pooled {
                hysteria2::Hysteria2OutboundHandler::new_with_udp_pool(
                    hysteria_config(server),
                    "proxy".into(),
                )
            } else if hysteria {
                hysteria2::Hysteria2OutboundHandler::new(hysteria_config(server), "proxy".into())
            } else if pooled {
                tuic::TuicOutboundHandler::new_with_udp_pool(tuic_config(server), "proxy".into())
            } else {
                tuic::TuicOutboundHandler::new(tuic_config(server), "proxy".into())
            };
            let session = handler
                .open_udp_session(
                    &blackwire_app::Context::default(),
                    &Address::Ipv6("2001:db8::1".parse().unwrap(), 443),
                )
                .await
                .unwrap()
                .unwrap();
            session
                .send(Bytes::copy_from_slice(&payload))
                .await
                .unwrap();
            assert!(timeout(Duration::from_millis(30), session.recv())
                .await
                .is_err());
            resume_tx.send(()).unwrap();
            let response = session.recv().await.unwrap();
            assert_eq!(
                response.source,
                Address::Ipv6("2001:db8::1".parse().unwrap(), 443)
            );
            assert_eq!(response.data.as_ref(), payload);
            drop(session);
            drop(handler);
            peer.await.unwrap();
        })
        .await
        .expect("fragmented packet must survive reordered replies and cancelled receive");
    }
}
