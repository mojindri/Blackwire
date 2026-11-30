//! Persistent ordinary VLESS UDP or Vision/XUDP over a supplied transport stream.
use super::{
    codec::{encode_request, Command},
    udp::{encode_udp_packet, UdpPacketReader},
};
use async_trait::async_trait;
use blackwire_app::features::{UdpOutboundResponse, UdpOutboundSession};
use blackwire_common::{Address, BoxedStream, ProxyError};
use bytes::Bytes;
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

/// Reject destinations or session parameters unsupported by UDP forwarding.
pub fn validate_udp_target(
    uuid: &[u8; 16],
    flow: &str,
    destination: &Address,
) -> Result<(), ProxyError> {
    match flow {
        "" | "xtls-rprx-vision-udp443" => {}
        "xtls-rprx-vision" if destination.port() != 443 => {}
        "xtls-rprx-vision" => {
            return Err(ProxyError::Protocol(
                "Vision rejects UDP/443; use xtls-rprx-vision-udp443 to allow it".into(),
            ))
        }
        _ => return Err(ProxyError::Protocol("unsupported VLESS UDP flow".into())),
    }
    encode_request(uuid, "", Command::Udp, destination)?;
    Ok(())
}
struct Writer {
    stream: WriteHalf<BoxedStream>,
    failed: bool,
}
struct VlessUdpSession {
    destination: Address,
    reader: Mutex<UdpPacketReader<ReadHalf<BoxedStream>>>,
    writer: Mutex<Writer>,
}
/// Send the request immediately, but parse the response header on receive.
/// Some peers buffer that header until the first UDP reply; waiting for it in
/// open would prevent the first send and deadlock the association.
pub async fn open_vless_udp_session(
    mut stream: BoxedStream,
    uuid: &[u8; 16],
    flow: &str,
    destination: &Address,
) -> Result<Arc<dyn UdpOutboundSession>, ProxyError> {
    validate_udp_target(uuid, flow, destination)?;
    if !flow.is_empty() {
        return super::xudp_session::open(stream, uuid, destination).await;
    }
    stream
        .write_all(&encode_request(uuid, "", Command::Udp, destination)?)
        .await?;
    stream.flush().await?;
    let (reader, writer) = tokio::io::split(stream);
    Ok(Arc::new(VlessUdpSession {
        destination: destination.clone(),
        reader: Mutex::new(UdpPacketReader::with_response_header(reader)),
        writer: Mutex::new(Writer {
            stream: writer,
            failed: false,
        }),
    }))
}
#[async_trait]
impl UdpOutboundSession for VlessUdpSession {
    async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
        let frame = encode_udp_packet(&payload)?;
        let mut writer = self.writer.lock().await;
        if writer.failed {
            return Err(ProxyError::Transport(
                "VLESS UDP writer closed after incomplete send".into(),
            ));
        }
        writer.failed = true;
        writer.stream.write_all(&frame).await?;
        writer.stream.flush().await?;
        writer.failed = false;
        Ok(())
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        let data = self
            .reader
            .lock()
            .await
            .read_packet()
            .await?
            .ok_or_else(|| {
                ProxyError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "VLESS UDP stream ended",
                ))
            })?;
        Ok(UdpOutboundResponse {
            source: self.destination.clone(),
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::codec::decode_request;
    use super::super::udp::MAX_UDP_PAYLOAD_LEN;
    use super::*;
    use std::{future::Future, task::Poll};
    use tokio::io::{AsyncReadExt, DuplexStream};

    async fn fixture(
        capacity: usize,
        destination: &Address,
    ) -> (Arc<dyn UdpOutboundSession>, DuplexStream) {
        let (client, mut peer) = tokio::io::duplex(capacity);
        let (session, request) = tokio::join!(
            open_vless_udp_session(Box::new(client), &[0x11; 16], "", destination),
            decode_request(&mut peer)
        );
        let request = request.unwrap();
        assert_eq!(request.uuid, [0x11; 16]);
        assert_eq!(request.command, Command::Udp);
        assert_eq!(&request.dest, destination);
        assert!(request.flow.is_empty());
        (session.unwrap(), peer)
    }

    #[tokio::test]
    async fn opens_before_response_and_reuses_fixed_destination_with_extra_replies() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            for destination in [
                Address::Domain("session.test".into(), 443),
                Address::Ipv4("192.0.2.1".parse().unwrap(), 53),
                Address::Ipv6("2001:db8::1".parse().unwrap(), 123),
            ] {
                let (session, mut peer) = fixture(1024, &destination).await;
                session.send(Bytes::from_static(b"one")).await.unwrap();
                session.send(Bytes::from_static(b"two")).await.unwrap();
                let mut sent = [0; 10];
                peer.read_exact(&mut sent).await.unwrap();
                assert_eq!(&sent, b"\x00\x03one\x00\x03two");
                // Header is deliberately withheld until both requests arrive.
                peer.write_all(b"\x00\x02\x08\x00\x00\x05first\x00\x05extra\x00\x00")
                    .await
                    .unwrap();
                for payload in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()] {
                    let reply = session.recv().await.unwrap();
                    assert_eq!(reply.source, destination);
                    assert_eq!(reply.data.as_ref(), payload);
                }
                drop(session);
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_retains_every_partial_header_and_packet_boundary() {
        let destination = Address::Domain("partial.test".into(), 53);
        let response = b"\x00\x02\x08\x00\x00\x05first";
        for split in 1..response.len() {
            let (session, mut peer) = fixture(1024, &destination).await;
            peer.write_all(&response[..split]).await.unwrap();
            let mut receive = Box::pin(session.recv());
            std::future::poll_fn(|cx| {
                assert!(receive.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(receive);
            peer.write_all(&response[split..]).await.unwrap();
            assert_eq!(session.recv().await.unwrap().data.as_ref(), b"first");
        }
    }

    #[tokio::test]
    async fn oversized_send_is_recoverable_but_cancelled_partial_write_is_not() {
        let destination = Address::Domain("session.test".into(), 53);
        let (session, mut peer) = fixture(64, &destination).await;
        assert!(session
            .send(Bytes::from(vec![0; MAX_UDP_PAYLOAD_LEN + 1]))
            .await
            .is_err());
        session.send(Bytes::from_static(b"ok")).await.unwrap();
        let mut wire = [0; 4];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire, b"\x00\x02ok");
        let mut send = Box::pin(session.send(Bytes::from(vec![1; MAX_UDP_PAYLOAD_LEN])));
        std::future::poll_fn(|cx| {
            assert!(send.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(send);
        assert!(session.send(Bytes::from_static(b"fail")).await.is_err());
    }

    #[tokio::test]
    async fn maximum_wire_payload_and_empty_frames_keep_boundaries() {
        let destination = Address::Ipv4("192.0.2.1".parse().unwrap(), 53);
        let (session, mut peer) = fixture(200_000, &destination).await;
        let payload = vec![0xab; MAX_UDP_PAYLOAD_LEN];
        session
            .send(Bytes::copy_from_slice(&payload))
            .await
            .unwrap();
        session.send(Bytes::new()).await.unwrap();
        let mut expected = vec![0xff, 0xff];
        expected.extend_from_slice(&payload);
        expected.extend_from_slice(&[0, 0]);
        let mut sent = vec![0; expected.len()];
        peer.read_exact(&mut sent).await.unwrap();
        assert_eq!(sent, expected);
        peer.write_all(&[0, 0]).await.unwrap();
        peer.write_all(&sent).await.unwrap();
        assert_eq!(session.recv().await.unwrap().data.as_ref(), payload);
        assert!(session.recv().await.unwrap().data.is_empty());
    }

    #[tokio::test]
    async fn malformed_or_truncated_response_fails_closed() {
        let destination = Address::Domain("session.test".into(), 53);
        for bad in [
            vec![1],
            vec![],
            vec![0],
            vec![0, 2, 8],
            vec![0, 0, 0],
            vec![0, 0, 0, 3, 1],
        ] {
            let (session, mut peer) = fixture(1024, &destination).await;
            peer.write_all(&bad).await.unwrap();
            drop(peer);
            assert!(session.recv().await.is_err());
            assert!(session.recv().await.is_err());
        }
    }

    #[tokio::test]
    async fn plain_vision_is_rejected_before_any_connection_attempt() {
        use blackwire_app::{context::Context, features::OutboundHandler};
        let outbound = super::super::outbound::VlessOutbound::new(
            "test",
            super::super::outbound::VlessOutboundConfig {
                server: "127.0.0.1:0".parse().unwrap(),
                uuid: [1; 16],
                flow: "xtls-rprx-vision".into(),
            },
        );
        let context = Context::new("test", "127.0.0.1:1".parse().unwrap());
        let result = outbound
            .open_udp_session(&context, &Address::Domain("session.test".into(), 53))
            .await;
        assert!(matches!(result, Err(ProxyError::Protocol(_))));
    }
}
