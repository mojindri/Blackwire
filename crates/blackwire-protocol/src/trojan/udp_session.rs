//! Persistent, destination-bound Trojan UDP association over any boxed stream.

use super::codec::{encode_udp_datagram, try_parse_udp_datagram};
use super::outbound::connect_trojan_on_stream_udp;
use async_trait::async_trait;
use blackwire_app::features::{UdpOutboundResponse, UdpOutboundSession};
use blackwire_common::{Address, BoxedStream, ProxyError};
use bytes::{Bytes, BytesMut};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

struct Reader {
    stream: ReadHalf<BoxedStream>,
    buffered: BytesMut,
    failed: bool,
}
struct Writer {
    stream: WriteHalf<BoxedStream>,
    failed: bool,
}
struct TrojanUdpSession {
    destination: Address,
    reader: Mutex<Reader>,
    writer: Mutex<Writer>,
}

/// Authenticate UDP ASSOCIATE once, then reuse the supplied transport for
/// independent framed sends and receives. No background tasks are created.
pub async fn open_trojan_udp_session(
    stream: BoxedStream,
    token: &str,
    destination: &Address,
) -> Result<Arc<dyn UdpOutboundSession>, ProxyError> {
    encode_udp_datagram(destination, &[])?;
    let initial = Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED, 0);
    let mut stream = connect_trojan_on_stream_udp(stream, token, &initial).await?;
    stream.flush().await?;
    let (reader, writer) = tokio::io::split(stream);
    Ok(Arc::new(TrojanUdpSession {
        destination: destination.clone(),
        reader: Mutex::new(Reader {
            stream: reader,
            buffered: BytesMut::new(),
            failed: false,
        }),
        writer: Mutex::new(Writer {
            stream: writer,
            failed: false,
        }),
    }))
}

#[async_trait]
impl UdpOutboundSession for TrojanUdpSession {
    async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
        let frame = encode_udp_datagram(&self.destination, &payload)?;
        let mut writer = self.writer.lock().await;
        if writer.failed {
            return Err(ProxyError::Transport(
                "Trojan UDP writer closed after incomplete send".into(),
            ));
        }
        // A cancelled partial write cannot be resumed as another frame. Keep
        // the writer failed unless both the write and flush finish successfully.
        writer.failed = true;
        writer.stream.write_all(&frame).await?;
        writer.stream.flush().await?;
        writer.failed = false;
        Ok(())
    }

    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        let mut reader = self.reader.lock().await;
        if reader.failed {
            return Err(ProxyError::Transport("Trojan UDP reader closed".into()));
        }
        loop {
            match try_parse_udp_datagram(&reader.buffered) {
                Ok(Some(parsed)) => {
                    let offset = parsed.consumed - parsed.payload.len();
                    let source = parsed.address;
                    let consumed = parsed.consumed;
                    let frame = reader.buffered.split_to(consumed).freeze();
                    return Ok(UdpOutboundResponse {
                        source,
                        data: frame.slice(offset..),
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    reader.failed = true;
                    return Err(error);
                }
            }
            let mut chunk = [0; 4096];
            // read() is cancellation-safe. Completed bytes are persisted in
            // the session before the next await, including partial frames.
            match reader.stream.read(&mut chunk).await {
                Ok(0) => {
                    reader.failed = true;
                    return Err(ProxyError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "Trojan UDP stream ended",
                    )));
                }
                Ok(n) => reader.buffered.extend_from_slice(&chunk[..n]),
                Err(error) => {
                    reader.failed = true;
                    return Err(error.into());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::codec::{decode_request, CMD_UDP_ASSOCIATE, MAX_UDP_PAYLOAD_LEN};
    use super::*;
    use std::{future::Future, task::Poll};
    use tokio::io::DuplexStream;

    async fn fixture(
        capacity: usize,
        destination: &Address,
    ) -> (Arc<dyn UdpOutboundSession>, DuplexStream) {
        let (client, mut peer) = tokio::io::duplex(capacity);
        let token = super::super::codec::compute_token("session-test");
        let (session, request) = tokio::join!(
            open_trojan_udp_session(Box::new(client), &token, destination),
            decode_request(&mut peer)
        );
        let request = request.unwrap();
        assert_eq!(request.command, CMD_UDP_ASSOCIATE);
        assert_eq!(request.token, token.as_bytes());
        assert_eq!(
            request.dest,
            Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED, 0)
        );
        (session.unwrap(), peer)
    }

    #[tokio::test]
    async fn session_sends_multiple_frames_without_replies_and_handles_coalesced_responses() {
        let destinations = [
            Address::Domain("example.test".into(), 443),
            Address::Ipv4("192.0.2.1".parse().unwrap(), 53),
            Address::Ipv6("2001:db8::1".parse().unwrap(), 123),
        ];
        for dest in destinations {
            let (session, mut peer) = fixture(32768, &dest).await;
            for payload in [b"one".as_slice(), b"two".as_slice(), b"".as_slice()] {
                session.send(Bytes::copy_from_slice(payload)).await.unwrap();
            }
            let expected: Vec<u8> = [b"one".as_slice(), b"two".as_slice(), b"".as_slice()]
                .into_iter()
                .flat_map(|p| encode_udp_datagram(&dest, p).unwrap())
                .collect();
            let mut wire = vec![0; expected.len()];
            peer.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire, expected);
            let responses: Vec<u8> = [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()]
                .into_iter()
                .flat_map(|p| encode_udp_datagram(&dest, p).unwrap())
                .collect();
            peer.write_all(&responses).await.unwrap();
            for payload in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()] {
                let response = session.recv().await.unwrap();
                assert_eq!(response.source, dest);
                assert_eq!(response.data.as_ref(), payload);
            }
            drop(session);
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn cancelled_receive_retains_partial_frame() {
        let dest = Address::Domain("partial.test".into(), 443);
        let (session, mut peer) = fixture(1024, &dest).await;
        let frame = encode_udp_datagram(&dest, b"split payload").unwrap();
        // Exercise cancellation at every boundary (ATYP, name length, port,
        // payload length, CRLF and payload), using the same session each time.
        for split in 1..frame.len() {
            peer.write_all(&frame[..split]).await.unwrap();
            let mut receive = Box::pin(session.recv());
            std::future::poll_fn(|cx| {
                assert!(receive.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(receive);
            peer.write_all(&frame[split..]).await.unwrap();
            let response = session.recv().await.unwrap();
            assert_eq!(response.source, dest);
            assert_eq!(response.data.as_ref(), b"split payload");
        }
    }

    #[tokio::test]
    async fn cancelled_partial_send_poison_writer_and_oversized_send_does_not() {
        let dest = Address::Ipv4("192.0.2.1".parse().unwrap(), 53);
        let (session, mut peer) = fixture(64, &dest).await;
        assert!(session
            .send(Bytes::from(vec![0; MAX_UDP_PAYLOAD_LEN + 1]))
            .await
            .is_err());
        session.send(Bytes::from_static(b"valid")).await.unwrap();
        let mut wire = vec![0; encode_udp_datagram(&dest, b"valid").unwrap().len()];
        peer.read_exact(&mut wire).await.unwrap();
        let mut send = Box::pin(session.send(Bytes::from(vec![1; MAX_UDP_PAYLOAD_LEN])));
        std::future::poll_fn(|cx| {
            assert!(send.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(send);
        assert!(session
            .send(Bytes::from_static(b"must fail"))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn maximum_payload_roundtrips_without_crossing_frame_boundary() {
        let dest = Address::Ipv6("2001:db8::1".parse().unwrap(), 53);
        let (session, mut peer) = fixture(32768, &dest).await;
        let payload = vec![0xab; MAX_UDP_PAYLOAD_LEN];
        session
            .send(Bytes::copy_from_slice(&payload))
            .await
            .unwrap();
        let mut wire = vec![0; encode_udp_datagram(&dest, &payload).unwrap().len()];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(wire, encode_udp_datagram(&dest, &payload).unwrap());
        wire.extend_from_slice(&encode_udp_datagram(&dest, b"next").unwrap());
        peer.write_all(&wire).await.unwrap();
        assert_eq!(
            session.recv().await.unwrap().data.as_ref(),
            payload.as_slice()
        );
        assert_eq!(session.recv().await.unwrap().data.as_ref(), b"next");
    }

    #[tokio::test]
    async fn malformed_and_truncated_responses_fail_closed() {
        let dest = Address::Ipv4("192.0.2.1".parse().unwrap(), 53);
        let mut oversized = encode_udp_datagram(&dest, &[]).unwrap();
        oversized[7..9].copy_from_slice(&((MAX_UDP_PAYLOAD_LEN + 1) as u16).to_be_bytes());
        let mut bad_crlf = encode_udp_datagram(&dest, &[]).unwrap();
        bad_crlf[9] = b'x';
        for bad in [vec![0xff], oversized, bad_crlf, vec![1, 192]] {
            let (session, mut peer) = fixture(1024, &dest).await;
            peer.write_all(&bad).await.unwrap();
            drop(peer);
            assert!(session.recv().await.is_err());
            assert!(session.recv().await.is_err());
        }
    }
}
