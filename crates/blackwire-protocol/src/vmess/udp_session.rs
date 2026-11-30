//! Persistent, fixed-destination VMess UDP over one authenticated stream.
use super::{
    auth::generate_auth_id,
    codec::{
        encode_header_with_command, response_body_iv, response_body_key, udp_response_length,
        validate_udp_response, Security, VmessCommand,
    },
    stream::VmessStream,
};
use async_trait::async_trait;
use blackwire_app::features::{UdpOutboundResponse, UdpOutboundSession};
use blackwire_common::{domain_wire_len, Address, BoxedStream, ProxyError};
use bytes::Bytes;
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

/// Xray's 2048-byte packet body buffer minus length field and AES-GCM tag.
pub const MAX_UDP_PAYLOAD_LEN: usize = 2030;
/// Reject destinations or session parameters unsupported by UDP forwarding.
pub fn validate_udp_target(destination: &Address) -> Result<(), ProxyError> {
    if let Address::Domain(domain, _) = destination {
        domain_wire_len(domain)?;
    }
    Ok(())
}

/// Response parsing belongs to the read half; writes can proceed before a peer
/// flushes the response. All partial header bytes remain here across cancellation.
struct ResponseStream {
    inner: BoxedStream,
    key: [u8; 16],
    iv: [u8; 16],
    v: u8,
    header: Vec<u8>,
    target: usize,
    length_done: bool,
    done: bool,
}
impl AsyncRead for ResponseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.done {
            if self.header.len() == self.target {
                if !self.length_done {
                    self.target = match udp_response_length(&self.header, &self.key, &self.iv) {
                        Ok(size) => 18 + size + 16,
                        Err(e) => {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)))
                        }
                    };
                    self.length_done = true;
                } else {
                    if let Err(e) =
                        validate_udp_response(&self.header[18..], self.v, &self.key, &self.iv)
                    {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                    }
                    self.done = true;
                    self.header.clear();
                    break;
                }
            }
            let mut bytes = [0; 293];
            let remaining = self.target - self.header.len();
            let mut buffer = ReadBuf::new(&mut bytes[..remaining]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut buffer) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) if buffer.filled().is_empty() => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated VMess UDP response header",
                    )))
                }
                Poll::Ready(Ok(())) => self.header.extend_from_slice(buffer.filled()),
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, output)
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
struct Reader {
    stream: ReadHalf<VmessStream>,
    failed: bool,
}
struct Writer {
    stream: WriteHalf<VmessStream>,
    failed: bool,
}
struct VmessUdpSession {
    destination: Address,
    reader: Mutex<Reader>,
    writer: Mutex<Writer>,
}

/// Open a persistent VMess UDP session over the supplied stream.
pub async fn open_vmess_udp_session(
    mut stream: BoxedStream,
    cmd_key: &[u8; 16],
    destination: &Address,
) -> Result<Arc<dyn UdpOutboundSession>, ProxyError> {
    validate_udp_target(destination)?;
    let auth = generate_auth_id(cmd_key);
    let (iv, key, v, nonce, length, header) = encode_header_with_command(
        cmd_key,
        &auth,
        VmessCommand::Udp,
        destination,
        Security::Aes128Gcm,
    )?;
    for bytes in [
        auth.as_slice(),
        length.as_slice(),
        nonce.as_slice(),
        header.as_slice(),
    ] {
        stream.write_all(bytes).await?;
    }
    stream.flush().await?;
    let resp_key = response_body_key(&key);
    let resp_iv = response_body_iv(&iv);
    let stream = Box::new(ResponseStream {
        inner: stream,
        key: resp_key,
        iv: resp_iv,
        v,
        header: Vec::with_capacity(38),
        target: 18,
        length_done: false,
        done: false,
    });
    let stream = VmessStream::new_bidir_with_auth_len_base(
        stream,
        &resp_key,
        &resp_iv,
        &key,
        &iv,
        &key,
        &iv,
        Security::Aes128Gcm,
        0,
    )
    .into_datagram_mode();
    let (reader, writer) = tokio::io::split(stream);
    Ok(Arc::new(VmessUdpSession {
        destination: destination.clone(),
        reader: Mutex::new(Reader {
            stream: reader,
            failed: false,
        }),
        writer: Mutex::new(Writer {
            stream: writer,
            failed: false,
        }),
    }))
}
#[async_trait]
impl UdpOutboundSession for VmessUdpSession {
    async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
        if payload.is_empty() || payload.len() > MAX_UDP_PAYLOAD_LEN {
            return Err(ProxyError::Protocol(
                "VMess UDP requires 1..=2030 bytes; empty chunk means EOF".into(),
            ));
        }
        let mut writer = self.writer.lock().await;
        if writer.failed {
            return Err(ProxyError::Transport("VMess UDP writer closed".into()));
        }
        writer.failed = true;
        writer.stream.write_all(&payload).await?;
        writer.stream.flush().await?;
        writer.failed = false;
        Ok(())
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        let mut reader = self.reader.lock().await;
        if reader.failed {
            return Err(ProxyError::Transport("VMess UDP reader closed".into()));
        }
        let mut packet = vec![0; 65535];
        match reader.stream.read(&mut packet).await {
            Ok(n) if n > 0 => {
                packet.truncate(n);
                Ok(UdpOutboundResponse {
                    source: self.destination.clone(),
                    data: Bytes::from(packet),
                })
            }
            Ok(_) => {
                reader.failed = true;
                Err(ProxyError::Transport("VMess UDP stream ended".into()))
            }
            Err(e) => {
                reader.failed = true;
                Err(e.into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        auth::{cmd_key, validate_auth_id, MAX_TIME_DIFF_SECS},
        codec::{decode_header, decrypt_length_field, send_response_header, VmessRequest},
    };
    use super::*;
    use std::{future::Future, task::Poll};
    use tokio::io::DuplexStream;

    async fn fixture(capacity: usize) -> (Arc<dyn UdpOutboundSession>, DuplexStream, VmessRequest) {
        let (client, mut peer) = tokio::io::duplex(capacity);
        let key = cmd_key(&[0x11; 16]);
        let destination = Address::Domain("session.test".into(), 443);
        let read = async {
            let mut auth = [0; 16];
            peer.read_exact(&mut auth).await.unwrap();
            assert!(validate_auth_id(&key, &auth, MAX_TIME_DIFF_SECS));
            let mut length = [0; 18];
            peer.read_exact(&mut length).await.unwrap();
            let mut nonce = [0; 8];
            peer.read_exact(&mut nonce).await.unwrap();
            let size = decrypt_length_field(&key, &auth, &nonce, &length).unwrap();
            decode_header(&mut peer, &key, &auth, &nonce, size)
                .await
                .unwrap()
        };
        let (session, request) = tokio::join!(
            open_vmess_udp_session(Box::new(client), &key, &destination),
            read
        );
        assert_eq!(request.command, VmessCommand::Udp);
        assert_eq!(request.dest, destination);
        assert_eq!(request.security, Security::Aes128Gcm);
        assert_eq!(request.options, 1); // chunk stream enabled, no optional masks.
        (session.unwrap(), peer, request)
    }
    fn body(peer: DuplexStream, request: &VmessRequest) -> VmessStream {
        VmessStream::new_bidir(
            Box::new(peer),
            &request.key,
            &request.iv,
            &response_body_key(&request.key),
            &response_body_iv(&request.iv),
            request.security,
            request.options,
        )
        .into_datagram_mode()
    }
    async fn response(request: &VmessRequest) -> Vec<u8> {
        let mut header = vec![];
        send_response_header(
            &mut header,
            request.v,
            &response_body_key(&request.key),
            &response_body_iv(&request.iv),
        )
        .await
        .unwrap();
        header
    }

    #[tokio::test]
    async fn opens_before_response_sends_distinct_packets_and_preserves_extra_replies() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (session, mut peer, request) = fixture(65536).await;
            session.send(Bytes::from_static(b"one")).await.unwrap();
            session.send(Bytes::from_static(b"two")).await.unwrap();
            peer.write_all(&response(&request).await).await.unwrap();
            let mut peer = body(peer, &request);
            let mut buffer = [0; 65535];
            for expected in [b"one", b"two"] {
                let n = peer.read(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..n], expected);
            }
            for packet in [
                b"first".as_slice(),
                b"extra".as_slice(),
                b"third".as_slice(),
            ] {
                peer.write_all(packet).await.unwrap();
            }
            peer.flush().await.unwrap();
            for packet in [
                b"first".as_slice(),
                b"extra".as_slice(),
                b"third".as_slice(),
            ] {
                let reply = session.recv().await.unwrap();
                assert_eq!(reply.source, request.dest);
                assert_eq!(reply.data.as_ref(), packet);
            }
            drop(session);
            assert_eq!(peer.read(&mut buffer).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }

    async fn encrypted_packet(request: &VmessRequest, payload: &[u8]) -> Vec<u8> {
        // Independent AES-GCM wire fixture: counter 0, then IV bytes 2..12.
        use aes_gcm::{
            aead::{Aead, KeyInit},
            Aes128Gcm, Nonce,
        };
        let key = response_body_key(&request.key);
        let iv = response_body_iv(&request.iv);
        let mut nonce = [0; 12];
        nonce[2..].copy_from_slice(&iv[2..12]);
        let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
        let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), payload).unwrap();
        let mut wire = (ciphertext.len() as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&ciphertext);
        wire
    }
    #[tokio::test]
    async fn cancellation_at_every_response_and_body_byte_preserves_packet() {
        for split in 1..61 {
            // 38-byte AEAD response header + 23-byte body record.
            let (session, mut peer, request) = fixture(1024).await;
            let mut wire = response(&request).await;
            wire.extend_from_slice(&encrypted_packet(&request, b"first").await);
            assert_eq!(wire.len(), 61);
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
    async fn invalid_send_does_not_poison_but_cancelled_write_does() {
        let (session, mut peer, _) = fixture(64).await;
        assert!(session.send(Bytes::new()).await.is_err());
        assert!(session
            .send(Bytes::from(vec![1; MAX_UDP_PAYLOAD_LEN + 1]))
            .await
            .is_err());
        session.send(Bytes::from_static(b"ok")).await.unwrap();
        // Drain the complete valid encrypted record; no response header is needed.
        let mut wire = [0; 20];
        peer.read_exact(&mut wire).await.unwrap();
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
    async fn tampered_header_body_and_truncated_packets_fail_closed() {
        for mode in 0..8 {
            let (session, mut peer, request) = fixture(1024).await;
            let mut wire = response(&request).await;
            wire.extend_from_slice(&encrypted_packet(&request, b"first").await);
            match mode {
                0 => wire[0] ^= 1,
                1 => wire[18] ^= 1,
                2 => *wire.last_mut().unwrap() ^= 1,
                3 => {
                    wire.truncate(20);
                }
                4 => {
                    wire.pop();
                }
                5 => {
                    wire.clear();
                    send_response_header(
                        &mut wire,
                        request.v.wrapping_add(1),
                        &response_body_key(&request.key),
                        &response_body_iv(&request.iv),
                    )
                    .await
                    .unwrap();
                }
                6 => {
                    wire.truncate(38);
                }
                _ => {
                    wire.truncate(38);
                    wire.extend_from_slice(&encrypted_packet(&request, &[]).await);
                }
            }
            peer.write_all(&wire).await.unwrap();
            drop(peer);
            assert!(session.recv().await.is_err());
            assert!(session.recv().await.is_err());
        }
    }
    #[tokio::test]
    async fn maximum_packet_is_one_chunk() {
        let (session, mut peer, request) = fixture(65536).await;
        let payload = Bytes::from(vec![0xab; MAX_UDP_PAYLOAD_LEN]);
        session.send(payload.clone()).await.unwrap();
        peer.write_all(&response(&request).await).await.unwrap();
        let mut peer = body(peer, &request);
        let mut buffer = [0; 65535];
        let n = peer.read(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..n], payload.as_ref());
        peer.write_all(&payload).await.unwrap();
        peer.flush().await.unwrap();
        assert_eq!(session.recv().await.unwrap().data, payload);
    }
}
