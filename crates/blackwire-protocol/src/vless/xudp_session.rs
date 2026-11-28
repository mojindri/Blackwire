//! One fixed-destination XUDP association inside a Vision mux connection.
use super::{
    codec::{encode_request, Command},
    mux::{self, SessionStatus, TargetNetwork},
};
use async_trait::async_trait;
use blackwire_app::features::{UdpOutboundResponse, UdpOutboundSession};
use blackwire_common::{wrap_vision_stream, Address, BoxedStream, ProxyError};
use bytes::{Bytes, BytesMut};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    sync::Mutex,
};

/// Strip the response header lazily below Vision. Reads never overrun it;
/// partial bytes remain here when the caller cancels a receive.
struct ResponseStream {
    inner: BoxedStream,
    header: [u8; 257],
    used: usize,
    needed: usize,
    done: bool,
    failed: bool,
}
impl ResponseStream {
    fn new(inner: BoxedStream) -> Self {
        Self {
            inner,
            header: [0; 257],
            used: 0,
            needed: 2,
            done: false,
            failed: false,
        }
    }
}
impl AsyncRead for ResponseStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS response reader closed",
            )));
        }
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while !me.done {
            let mut buf = ReadBuf::new(&mut me.header[me.used..me.needed]);
            match Pin::new(&mut me.inner).poll_read(cx, &mut buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    me.failed = true;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(())) => {
                    let size = buf.filled().len();
                    if size == 0 {
                        me.failed = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VLESS response header",
                        )));
                    }
                    me.used += size;
                }
            }
            if me.header[0] != 0 {
                me.failed = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected VLESS response version",
                )));
            }
            if me.used >= 2 {
                me.needed = 2 + usize::from(me.header[1]);
            }
            me.done = me.used == me.needed;
        }
        Pin::new(&mut me.inner).poll_read(cx, output)
    }
}
impl AsyncWrite for ResponseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Writer {
    stream: WriteHalf<BoxedStream>,
    first: bool,
    failed: bool,
}
struct Reader {
    stream: ReadHalf<BoxedStream>,
    buffered: BytesMut,
    failed: bool,
}
struct XudpSession {
    destination: Address,
    global_id: [u8; 8],
    writer: Mutex<Writer>,
    reader: Mutex<Reader>,
}

pub(crate) async fn open(
    stream: BoxedStream,
    uuid: &[u8; 16],
    destination: &Address,
) -> Result<Arc<dyn UdpOutboundSession>, ProxyError> {
    let mut stream = stream;
    stream
        .write_all(&encode_request(
            uuid,
            "xtls-rprx-vision",
            Command::Mux,
            &Address::Domain(mux::MUX_DOMAIN.into(), 666),
        )?)
        .await?;
    stream.flush().await?;
    let stream = wrap_vision_stream(Box::new(ResponseStream::new(stream)), *uuid);
    let (reader, writer) = tokio::io::split(stream);
    Ok(Arc::new(XudpSession {
        destination: destination.clone(),
        global_id: rand::random(),
        writer: Mutex::new(Writer {
            stream: writer,
            first: true,
            failed: false,
        }),
        reader: Mutex::new(Reader {
            stream: reader,
            buffered: BytesMut::new(),
            failed: false,
        }),
    }))
}

impl Reader {
    async fn frame(&mut self) -> Result<(mux::FrameMetadata, Option<Vec<u8>>), ProxyError> {
        if self.failed {
            return Err(ProxyError::Transport("XUDP reader closed".into()));
        }
        loop {
            if self.buffered.len() >= 2 {
                let meta_size =
                    usize::from(u16::from_be_bytes([self.buffered[0], self.buffered[1]]));
                if !(4..=mux::MAX_META_LEN).contains(&meta_size) {
                    self.failed = true;
                    return Err(ProxyError::Protocol("XUDP invalid metadata length".into()));
                }
                let mut size = 2 + meta_size;
                if self.buffered.len() >= size {
                    let metadata = match mux::parse_metadata(&self.buffered[2..size]) {
                        Ok(meta) => meta,
                        Err(error) => {
                            self.failed = true;
                            return Err(error);
                        }
                    };
                    if metadata.option & mux::OPT_DATA != 0 {
                        if self.buffered.len() < size + 2 {
                            self.read_more().await?;
                            continue;
                        }
                        size += 2 + usize::from(u16::from_be_bytes([
                            self.buffered[size],
                            self.buffered[size + 1],
                        ]));
                    }
                    if self.buffered.len() >= size {
                        let wire = self.buffered.split_to(size);
                        let (meta, payload, _) = mux::parse_frame(&wire)?;
                        return Ok((meta, payload));
                    }
                }
            }
            self.read_more().await?;
        }
    }
    async fn read_more(&mut self) -> Result<(), ProxyError> {
        let mut chunk = [0; 4096];
        match self.stream.read(&mut chunk).await {
            Ok(0) => {
                self.failed = true;
                Err(ProxyError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "XUDP stream ended or frame truncated",
                )))
            }
            Ok(size) => {
                self.buffered.extend_from_slice(&chunk[..size]);
                Ok(())
            }
            Err(error) => {
                self.failed = true;
                Err(error.into())
            }
        }
    }
}
#[async_trait]
impl UdpOutboundSession for XudpSession {
    async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
        // Reject before changing writer state or partially writing a length.
        if payload.len() > u16::MAX as usize {
            return Err(ProxyError::Protocol(
                "XUDP payload exceeds 65535 bytes".into(),
            ));
        }
        let mut writer = self.writer.lock().await;
        if writer.failed {
            return Err(ProxyError::Transport(
                "XUDP writer closed after incomplete send".into(),
            ));
        }
        let metadata = if writer.first {
            mux::encode_new_metadata_xudp(&self.destination, &self.global_id, mux::OPT_DATA)?
        } else {
            mux::encode_keep_metadata_udp(mux::XUDP_SESSION_ID, &self.destination, mux::OPT_DATA)?
        };
        let wire = mux::encode_frame(&metadata, Some(&payload))?;
        writer.failed = true;
        // Keep each Vision content block below its own 16-bit length limit.
        for chunk in wire.chunks(16 * 1024) {
            writer.stream.write_all(chunk).await?;
        }
        writer.stream.flush().await?;
        writer.first = false;
        writer.failed = false;
        Ok(())
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        let mut reader = self.reader.lock().await;
        loop {
            let (metadata, payload) = reader.frame().await?;
            if metadata.session_id != mux::XUDP_SESSION_ID {
                continue;
            }
            match metadata.status {
                SessionStatus::KeepAlive => continue,
                SessionStatus::End | SessionStatus::New => {
                    reader.failed = true;
                    return Err(ProxyError::Transport("XUDP peer closed association".into()));
                }
                SessionStatus::Keep => {
                    let source = match metadata.target {
                        Some((TargetNetwork::Udp, source)) => source,
                        None => self.destination.clone(),
                        Some((TargetNetwork::Tcp, _)) => {
                            reader.failed = true;
                            return Err(ProxyError::Protocol("XUDP reply has TCP target".into()));
                        }
                    };
                    if let Some(payload) = payload {
                        return Ok(UdpOutboundResponse {
                            source,
                            data: Bytes::from(payload),
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless::{codec::decode_request, vision::wrap_vision_inbound_stream};
    use std::{future::Future, task::Poll};
    use tokio::io::DuplexStream;

    async fn fixture(
        capacity: usize,
        destination: &Address,
    ) -> (Arc<dyn UdpOutboundSession>, DuplexStream) {
        let (client, mut peer) = tokio::io::duplex(capacity);
        let (session, request) = tokio::join!(
            open(Box::new(client), &[0x11; 16], destination),
            decode_request(&mut peer)
        );
        let request = request.unwrap();
        assert_eq!(request.uuid, [0x11; 16]);
        assert_eq!(request.flow, "xtls-rprx-vision");
        assert_eq!(request.command, Command::Mux);
        assert_eq!(request.dest, Address::Domain(mux::MUX_DOMAIN.into(), 0));
        (session.unwrap(), peer)
    }
    fn reply(payload: &[u8], source: &Address) -> Vec<u8> {
        let metadata = mux::encode_keep_metadata_udp(0, source, mux::OPT_DATA).unwrap();
        mux::encode_frame(&metadata, Some(payload)).unwrap()
    }
    fn vision_reply(content: &[u8]) -> Vec<u8> {
        // Independent Vision END framing, not the production writer.
        let mut wire = vec![0, 2, 8, 0]; // unwrapped VLESS response with addons
        wire.extend_from_slice(&[0x11; 16]);
        wire.push(1); // END padding; subsequent bytes remain inside outer TLS
        wire.extend_from_slice(&(content.len() as u16).to_be_bytes());
        wire.extend_from_slice(&[0, 0]);
        wire.extend_from_slice(content);
        wire
    }

    #[tokio::test]
    async fn new_keep_wire_and_extra_empty_source_address_replies() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            for destination in [
                Address::Domain("session.test".into(), 53),
                Address::Ipv4("192.0.2.1".parse().unwrap(), 53),
                Address::Ipv6("2001:db8::1".parse().unwrap(), 53),
            ] {
                let (session, mut peer) = fixture(4096, &destination).await;
                session.send(Bytes::from_static(b"one")).await.unwrap();
                session.send(Bytes::from_static(b"two")).await.unwrap();
                session.send(Bytes::new()).await.unwrap();
                // First Vision chunk must END padding. Subsequent frames are raw mux.
                let mut prefix = [0; 21];
                peer.read_exact(&mut prefix).await.unwrap();
                assert_eq!(&prefix[..16], &[0x11; 16]);
                assert_eq!(prefix[16], 1);
                assert_eq!(&prefix[19..], &[0, 0]);
                let size = usize::from(u16::from_be_bytes([prefix[17], prefix[18]]));
                let mut new_wire = vec![0; size];
                peer.read_exact(&mut new_wire).await.unwrap();
                let (metadata, payload, consumed) = mux::parse_frame(&new_wire).unwrap();
                assert_eq!(consumed, size);
                assert_eq!(metadata.status, SessionStatus::New);
                assert_eq!(metadata.session_id, 0);
                assert_eq!(
                    metadata.target,
                    Some((TargetNetwork::Udp, destination.clone()))
                );
                assert!(metadata.global_id.is_some());
                assert_eq!(payload.unwrap(), b"one");
                // Keep frame bytes are verified without using Vision decoding.
                for payload in [b"two".as_slice(), b"".as_slice()] {
                    let expected = reply(payload, &destination);
                    let mut received = vec![0; expected.len()];
                    peer.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, expected);
                }
                let source = Address::Ipv6("2001:db8::2".parse().unwrap(), 123);
                let frames: Vec<u8> = [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()]
                    .into_iter()
                    .flat_map(|p| reply(p, &source))
                    .collect();
                peer.write_all(&vision_reply(&frames)).await.unwrap();
                for expected in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()] {
                    let response = session.recv().await.unwrap();
                    assert_eq!(response.source, source);
                    assert_eq!(response.data.as_ref(), expected);
                }
                drop(session);
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_preserves_every_response_vision_and_mux_boundary() {
        let destination = Address::Domain("session.test".into(), 53);
        let wire = vision_reply(&reply(b"first", &destination));
        for split in 1..wire.len() {
            let (session, mut peer) = fixture(4096, &destination).await;
            peer.write_all(&wire[..split]).await.unwrap();
            let mut receive = Box::pin(session.recv());
            std::future::poll_fn(|cx| {
                assert!(receive.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(receive);
            peer.write_all(&wire[split..]).await.unwrap();
            assert_eq!(session.recv().await.unwrap().data.as_ref(), b"first");
        }
    }

    #[tokio::test]
    async fn size_limits_and_cancelled_send_cannot_reuse_partial_writer() {
        let destination = Address::Ipv4("192.0.2.1".parse().unwrap(), 53);
        let (session, peer) = fixture(200_000, &destination).await;
        assert!(session.send(Bytes::from(vec![0; 65536])).await.is_err());
        let payload = vec![0xab; 65535];
        session
            .send(Bytes::copy_from_slice(&payload))
            .await
            .unwrap();
        let mut decoded = wrap_vision_inbound_stream(Box::new(peer), [0x11; 16]);
        let metadata = mux::encode_new_metadata_xudp(&destination, &[0; 8], mux::OPT_DATA).unwrap();
        let mut wire = vec![0; 4 + metadata.len() + payload.len()];
        decoded.read_exact(&mut wire).await.unwrap();
        assert_eq!(mux::parse_frame(&wire).unwrap().1.unwrap(), payload);
        drop(session);
        assert_eq!(decoded.read(&mut [0]).await.unwrap(), 0);
        let (session, _peer) = fixture(64, &destination).await;
        let mut send = Box::pin(session.send(Bytes::from(vec![0; 4096])));
        std::future::poll_fn(|cx| {
            assert!(send.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(send);
        assert!(session.send(Bytes::from_static(b"fail")).await.is_err());
    }

    #[tokio::test]
    async fn control_foreign_sessions_and_terminal_errors() {
        let destination = Address::Domain("session.test".into(), 53);
        let (session, mut peer) = fixture(4096, &destination).await;
        let mut content = mux::encode_frame(&[0, 0, 4, 1], Some(b"discard")).unwrap();
        content.extend(mux::encode_frame(&[0, 1, 2, 1], Some(b"foreign")).unwrap());
        content.extend(mux::encode_frame(&[0, 0, 2, 1], Some(b"valid")).unwrap());
        peer.write_all(&vision_reply(&content)).await.unwrap();
        let response = session.recv().await.unwrap();
        assert_eq!(response.source, destination);
        assert_eq!(response.data.as_ref(), b"valid");
        peer.write_all(&mux::encode_frame(&[0, 0, 3, 0], None).unwrap())
            .await
            .unwrap();
        assert!(session.recv().await.is_err());
        assert!(session.recv().await.is_err());
        for bad in [
            vec![1],
            vec![],
            vec![0],
            vec![0, 2, 8],
            vision_reply(&[0, 3, 0, 0, 2]),
            vision_reply(&[0, 4, 0, 0, 5, 0]),
            vision_reply(&[0, 4, 0, 0, 2, 1, 0, 3, 1]),
        ] {
            let (session, mut peer) = fixture(4096, &destination).await;
            peer.write_all(&bad).await.unwrap();
            drop(peer);
            assert!(session.recv().await.is_err());
            assert!(session.recv().await.is_err());
        }
    }

    #[test]
    fn vision_udp443_policy_is_explicit() {
        use crate::vless::udp_session::validate_udp_target;
        let destination = Address::Domain("session.test".into(), 443);
        assert!(validate_udp_target(&[1; 16], "xtls-rprx-vision", &destination).is_err());
        assert!(validate_udp_target(&[1; 16], "xtls-rprx-vision-udp443", &destination).is_ok());
        assert!(validate_udp_target(&[1; 16], "unknown", &destination).is_err());
    }
}
