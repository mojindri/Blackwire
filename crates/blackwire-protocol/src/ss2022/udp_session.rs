//! Native SIP022 UDP association over one protected connected socket.
use super::udp::{decode_server_response, encode_client_packet, max_client_payload};
use async_trait::async_trait;
use blackwire_app::features::{UdpOutboundResponse, UdpOutboundSession};
use blackwire_common::{udp_bind, Address, ProxyError};
use bytes::Bytes;
use rand::RngExt;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::Mutex};

use super::udp_replay::ReplayWindow;
const SERVER_SESSION_RETENTION: Duration = Duration::from_secs(60);

struct ServerSession {
    id: u64,
    replay: ReplayWindow,
    last_seen: Instant,
}
#[derive(Default)]
struct ServerSessions {
    current: Option<ServerSession>,
    previous: Option<ServerSession>,
}
impl ServerSessions {
    fn accept(&mut self, id: u64, packet: u64, now: Instant) -> bool {
        for session in [&mut self.current, &mut self.previous]
            .into_iter()
            .flatten()
        {
            if session.id == id {
                if !session.replay.accept(packet) {
                    return false;
                }
                session.last_seen = now;
                return true;
            }
        }
        // SIP022 permits keeping current+old sessions, provided a newer session
        // is rejected until the old one's last accepted packet is >=60s old.
        if self
            .previous
            .as_ref()
            .is_some_and(|s| now.duration_since(s.last_seen) < SERVER_SESSION_RETENTION)
        {
            return false;
        }
        let mut replay = ReplayWindow::default();
        replay.accept(packet);
        self.previous = self.current.take();
        self.current = Some(ServerSession {
            id,
            replay,
            last_seen: now,
        });
        true
    }
}
struct Ss2022UdpSession {
    socket: UdpSocket,
    psk: [u8; 32],
    destination: Address,
    client_session_id: u64,
    next_packet: Mutex<Option<u64>>,
    responses: Mutex<ServerSessions>,
    max_payload: usize,
}

/// Open a persistent authenticated Shadowsocks 2022 UDP session for the destination.
pub async fn open_ss2022_udp_session(
    server: SocketAddr,
    psk: &[u8; 32],
    destination: &Address,
) -> Result<Arc<dyn UdpOutboundSession>, ProxyError> {
    Ok(new_session(server, psk, destination).await?)
}

async fn new_session(
    server: SocketAddr,
    psk: &[u8; 32],
    destination: &Address,
) -> Result<Arc<Ss2022UdpSession>, ProxyError> {
    let max_payload = max_client_payload(destination)?;
    let socket = udp_bind(if server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    socket.connect(server).await?;
    let client_session_id = rand::rng().random();
    Ok(Arc::new(Ss2022UdpSession {
        socket,
        psk: *psk,
        destination: destination.clone(),
        client_session_id,
        next_packet: Mutex::new(Some(0)),
        responses: Mutex::new(ServerSessions::default()),
        max_payload,
    }))
}
#[async_trait]
impl UdpOutboundSession for Ss2022UdpSession {
    async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
        if payload.len() > self.max_payload {
            return Err(ProxyError::Protocol(
                "SS2022 UDP payload exceeds encrypted datagram limit".into(),
            ));
        }
        let mut next = self.next_packet.lock().await;
        let packet =
            next.ok_or_else(|| ProxyError::Protocol("SS2022 UDP packet counter exhausted".into()))?;
        let wire = encode_client_packet(
            &self.psk,
            self.client_session_id,
            packet,
            &self.destination,
            &payload,
        )?;
        // Burn the nonce before the await: cancellation or I/O errors must never
        // permit a later send to reuse this packet ID.
        *next = packet.checked_add(1);
        let sent = self.socket.send(&wire).await?;
        if sent != wire.len() {
            return Err(ProxyError::Transport(
                "SS2022 UDP incomplete datagram send".into(),
            ));
        }
        Ok(())
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        let mut sessions = self.responses.lock().await;
        let mut wire = vec![0; 65535];
        loop {
            let size = self.socket.recv(&mut wire).await?;
            let response = match decode_server_response(&wire[..size], &self.psk) {
                Ok(response) => response,
                Err(_) => continue,
            };
            // Every semantic check precedes replay-window mutation. Invalid or
            // unrelated datagrams are discarded without killing the association.
            if response.client_session_id != self.client_session_id
                || response.server_session_id == self.client_session_id
            {
                continue;
            }
            if !sessions.accept(
                response.server_session_id,
                response.packet_id,
                Instant::now(),
            ) {
                continue;
            }
            return Ok(UdpOutboundResponse {
                source: response.source,
                data: Bytes::from(response.payload),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::udp::{decode_client_packet, MAX_UDP_WIRE_LEN};
    use super::*;
    use aes::Aes256;
    use aes_gcm::{
        aead::{generic_array::GenericArray, Aead},
        Aes256Gcm, KeyInit,
    };
    use cipher::BlockEncrypt;
    use std::{
        future::Future,
        task::Poll,
        time::{SystemTime, UNIX_EPOCH},
    };

    // Independent server wire fixture, including a literal SOCKS5 IPv4 address.
    fn body(client: u64, payload: &[u8]) -> Vec<u8> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut body = vec![1];
        body.extend_from_slice(&now.to_be_bytes());
        body.extend_from_slice(&client.to_be_bytes());
        body.extend_from_slice(&[0, 0, 1, 203, 0, 113, 9, 0, 53]);
        body.extend_from_slice(payload);
        body
    }
    fn wire(psk: &[u8; 32], server: u64, packet: u64, body: &[u8]) -> Vec<u8> {
        let mut material = psk.to_vec();
        material.extend_from_slice(&server.to_be_bytes());
        let key = blake3::derive_key("shadowsocks 2022 session subkey", &material);
        let mut header = server.to_be_bytes().to_vec();
        header.extend_from_slice(&packet.to_be_bytes());
        let encrypted = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(GenericArray::from_slice(&header[4..16]), body)
            .unwrap();
        let mut separate = GenericArray::clone_from_slice(&header);
        Aes256::new_from_slice(psk)
            .unwrap()
            .encrypt_block(&mut separate);
        let mut wire = separate.to_vec();
        wire.extend_from_slice(&encrypted);
        wire
    }
    async fn fixture(destination: &Address) -> (Arc<Ss2022UdpSession>, UdpSocket) {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let session = new_session(peer.local_addr().unwrap(), &[0x11; 32], destination)
            .await
            .unwrap();
        (session, peer)
    }
    async fn receive(session: &Ss2022UdpSession) -> UdpOutboundResponse {
        tokio::time::timeout(Duration::from_secs(2), session.recv())
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn reuses_socket_session_and_counter_with_independent_extra_empty_replies() {
        let destination = Address::Domain("session.test".into(), 53);
        let (session, peer) = fixture(&destination).await;
        for packet in [b"one".as_slice(), b"two".as_slice(), b"".as_slice()] {
            session.send(Bytes::copy_from_slice(packet)).await.unwrap();
        }
        let mut buffer = [0; 65535];
        let mut source = None;
        for (id, payload) in [b"one".as_slice(), b"two".as_slice(), b"".as_slice()]
            .into_iter()
            .enumerate()
        {
            let (n, addr) = peer.recv_from(&mut buffer).await.unwrap();
            assert_eq!(*source.get_or_insert(addr), addr);
            let (client, packet, dest, data) =
                decode_client_packet(&buffer[..n], &session.psk).unwrap();
            assert_eq!(client, session.client_session_id);
            assert_eq!(packet, id as u64);
            assert_eq!(dest, destination);
            assert_eq!(data, payload);
        }
        let client = source.unwrap();
        let server = session.client_session_id.wrapping_add(1);
        for (id, payload) in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()]
            .into_iter()
            .enumerate()
        {
            peer.send_to(
                &wire(
                    &session.psk,
                    server,
                    id as u64,
                    &body(session.client_session_id, payload),
                ),
                client,
            )
            .await
            .unwrap();
        }
        for payload in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()] {
            let reply = receive(&session).await;
            assert_eq!(
                reply.source,
                Address::Ipv4("203.0.113.9".parse().unwrap(), 53)
            );
            assert_eq!(reply.data.as_ref(), payload);
        }
        let local = session.socket.local_addr().unwrap();
        drop(session);
        let reopened = UdpSocket::bind(local).await.unwrap();
        drop(reopened);
    }
    #[tokio::test]
    async fn invalid_packets_cannot_update_replay_or_server_session_state() {
        let dest = Address::Ipv4("192.0.2.1".parse().unwrap(), 53);
        let (session, peer) = fixture(&dest).await;
        let client = session.socket.local_addr().unwrap();
        let client = SocketAddr::new(peer.local_addr().unwrap().ip(), client.port());
        let sid = session.client_session_id.wrapping_add(1);
        let valid = body(session.client_session_id, b"good");
        let mut bad_timestamp = valid.clone();
        bad_timestamp[1..9].copy_from_slice(&0u64.to_be_bytes());
        let mut bad_type = valid.clone();
        bad_type[0] = 0;
        let mut bad_padding = valid.clone();
        bad_padding[17..19].copy_from_slice(&65535u16.to_be_bytes());
        let mut bad_address = valid.clone();
        bad_address[19] = 0xff;
        let mut corrupt = wire(&session.psk, sid, 0, &valid);
        *corrupt.last_mut().unwrap() ^= 1;
        for packet in [
            vec![1, 2],
            corrupt,
            wire(&session.psk, sid, 0, &bad_timestamp),
            wire(&session.psk, sid, 0, &bad_type),
            wire(&session.psk, sid, 0, &bad_padding),
            wire(&session.psk, sid, 0, &bad_address),
            wire(
                &session.psk,
                sid,
                0,
                &body(session.client_session_id.wrapping_add(99), b"wrong-client"),
            ),
            wire(&session.psk, session.client_session_id, 0, &valid),
        ] {
            peer.send_to(&packet, client).await.unwrap();
        }
        peer.send_to(&wire(&session.psk, sid, 0, &valid), client)
            .await
            .unwrap();
        assert_eq!(receive(&session).await.data.as_ref(), b"good");
        // Duplicate is discarded; lower, unseen packet inside the window is accepted.
        peer.send_to(&wire(&session.psk, sid, 0, &valid), client)
            .await
            .unwrap();
        peer.send_to(
            &wire(
                &session.psk,
                sid,
                2,
                &body(session.client_session_id, b"two"),
            ),
            client,
        )
        .await
        .unwrap();
        peer.send_to(
            &wire(
                &session.psk,
                sid,
                1,
                &body(session.client_session_id, b"one"),
            ),
            client,
        )
        .await
        .unwrap();
        assert_eq!(receive(&session).await.data.as_ref(), b"two");
        assert_eq!(receive(&session).await.data.as_ref(), b"one");
    }
    #[tokio::test]
    async fn foreign_peer_is_filtered_and_cancelled_receive_keeps_replay_state() {
        let dest = Address::Ipv4("192.0.2.1".parse().unwrap(), 53);
        let (session, peer) = fixture(&dest).await;
        let local = SocketAddr::new(
            peer.local_addr().unwrap().ip(),
            session.socket.local_addr().unwrap().port(),
        );
        let sid = session.client_session_id.wrapping_add(1);
        let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reply = wire(
            &session.psk,
            sid,
            0,
            &body(session.client_session_id, b"good"),
        );
        foreign.send_to(&reply, local).await.unwrap();
        let mut recv = Box::pin(session.recv());
        std::future::poll_fn(|cx| {
            assert!(recv.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(recv);
        peer.send_to(&reply, local).await.unwrap();
        assert_eq!(receive(&session).await.data.as_ref(), b"good");
        peer.send_to(&reply, local).await.unwrap();
        let mut recv = Box::pin(session.recv());
        std::future::poll_fn(|cx| {
            assert!(recv.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(recv);
        peer.send_to(
            &wire(
                &session.psk,
                sid,
                1,
                &body(session.client_session_id, b"next"),
            ),
            local,
        )
        .await
        .unwrap();
        assert_eq!(receive(&session).await.data.as_ref(), b"next");
    }
    #[test]
    fn replay_window_handles_boundaries_large_jumps_and_u64_max() {
        let mut window = ReplayWindow::default();
        assert!(window.accept(0));
        assert!(window.accept(1023));
        assert!(!window.accept(0));
        assert!(window.accept(1024));
        assert!(!window.accept(0));
        assert!(window.accept(1));
        assert!(!window.accept(1));
        assert!(window.accept(4096));
        assert!(!window.accept(1024));
        assert!(window.accept(4095));
        assert!(window.accept(u64::MAX - 1));
        assert!(window.accept(u64::MAX));
        assert!(!window.accept(u64::MAX));
        assert!(window.accept(u64::MAX - 2));
    }
    #[test]
    fn server_rotation_remembers_two_sessions_for_one_minute() {
        let mut sessions = ServerSessions::default();
        let now = Instant::now();
        assert!(sessions.accept(1, 0, now));
        assert!(sessions.accept(2, 0, now));
        assert!(!sessions.accept(3, 0, now + Duration::from_secs(59)));
        assert!(sessions.accept(1, 1, now + Duration::from_secs(59)));
        assert!(!sessions.accept(3, 0, now + Duration::from_secs(60)));
        assert!(sessions.accept(3, 0, now + Duration::from_secs(119)));
        assert!(!sessions.accept(2, 0, now + Duration::from_secs(119)));
        assert!(sessions.accept(2, 1, now + Duration::from_secs(119)));
    }
    #[tokio::test]
    async fn wire_size_validation_is_recoverable_and_counter_never_wraps() {
        for destination in [
            Address::Ipv4("192.0.2.1".parse().unwrap(), 53),
            Address::Ipv6("2001:db8::1".parse().unwrap(), 53),
            Address::Domain("session.test".into(), 53),
        ] {
            let (session, peer) = fixture(&destination).await;
            assert!(session
                .send(Bytes::from(vec![0; session.max_payload + 1]))
                .await
                .is_err());
            // Verify the protocol maximum without depending on platform UDP limits
            // (macOS defaults can reject datagrams well below 65507 bytes).
            let maximum = encode_client_packet(
                &session.psk,
                session.client_session_id,
                0,
                &destination,
                &vec![0; session.max_payload],
            )
            .unwrap();
            assert_eq!(maximum.len(), MAX_UDP_WIRE_LEN);
            session.send(Bytes::from(vec![0; 4096])).await.unwrap();
            let mut buffer = [0; 65535];
            let (n, _) = peer.recv_from(&mut buffer).await.unwrap();
            assert!(n < MAX_UDP_WIRE_LEN);
            let (_, id, _, data) = decode_client_packet(&buffer[..n], &session.psk).unwrap();
            assert_eq!(id, 0);
            assert_eq!(data.len(), 4096);
            *session.next_packet.lock().await = Some(u64::MAX);
            session.send(Bytes::from_static(b"last")).await.unwrap();
            let (n, _) = peer.recv_from(&mut buffer).await.unwrap();
            assert_eq!(
                decode_client_packet(&buffer[..n], &session.psk).unwrap().1,
                u64::MAX
            );
            assert!(session.send(Bytes::from_static(b"fail")).await.is_err());
        }
    }
}
