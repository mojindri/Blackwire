//! Ordinary VLESS CMD_UDP uses one destination in the request header and
//! `u16_be(payload_len) | payload` per datagram (Xray encoding/addons.go).
//! XUDP/Mux.Cool has its own framing in `mux.rs`.
use blackwire_app::{
    dns::DnsModule, runtime_stats, wait_for_user_write_budget, UserBandwidthDirection,
};
use blackwire_common::{udp_bind, Address, ProxyError};
use bytes::{Bytes, BytesMut};
use std::{net::SocketAddr, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum payload size representable by the VLESS UDP length field.
pub const MAX_UDP_PAYLOAD_LEN: usize = u16::MAX as usize;

/// Encode a UDP payload with its VLESS length prefix.
pub fn encode_udp_packet(payload: &[u8]) -> Result<Vec<u8>, ProxyError> {
    if payload.len() > MAX_UDP_PAYLOAD_LEN {
        return Err(ProxyError::Protocol(
            "VLESS UDP payload exceeds 65535 bytes".into(),
        ));
    }
    let mut frame = Vec::with_capacity(payload.len() + 2);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Stateful cancellation-safe reader. Partial response headers and datagrams
/// stay in this object until complete; EOF is clean only between frames.
pub struct UdpPacketReader<R> {
    stream: R,
    buffered: BytesMut,
    response_header: bool,
    failed: bool,
}
impl<R: AsyncRead + Unpin> UdpPacketReader<R> {
    /// Create a UDP packet reader over a stream without a response header.
    pub fn new(stream: R) -> Self {
        Self {
            stream,
            buffered: BytesMut::new(),
            response_header: false,
            failed: false,
        }
    }
    /// Create a packet reader that consumes the initial VLESS response header.
    pub fn with_response_header(stream: R) -> Self {
        Self {
            response_header: true,
            ..Self::new(stream)
        }
    }
    /// Read the next complete UDP packet, or return None at stream EOF.
    pub async fn read_packet(&mut self) -> Result<Option<Bytes>, ProxyError> {
        if self.failed {
            return Err(ProxyError::Transport("VLESS UDP reader closed".into()));
        }
        loop {
            if self.response_header {
                if self.buffered.first().is_some_and(|version| *version != 0) {
                    self.failed = true;
                    return Err(ProxyError::Protocol(
                        "unexpected VLESS UDP response version".into(),
                    ));
                }
                if self.buffered.len() >= 2 {
                    let size = 2 + usize::from(self.buffered[1]);
                    if self.buffered.len() >= size {
                        let _ = self.buffered.split_to(size);
                        self.response_header = false;
                    }
                }
            }
            if !self.response_header && self.buffered.len() >= 2 {
                let size =
                    2 + usize::from(u16::from_be_bytes([self.buffered[0], self.buffered[1]]));
                if self.buffered.len() >= size {
                    return Ok(Some(self.buffered.split_to(size).freeze().slice(2..)));
                }
            }
            let mut chunk = [0; 4096];
            match self.stream.read(&mut chunk).await {
                Ok(0) if self.buffered.is_empty() && !self.response_header => return Ok(None),
                Ok(0) => {
                    self.failed = true;
                    return Err(ProxyError::Protocol(
                        "truncated VLESS UDP response header or packet".into(),
                    ));
                }
                Ok(n) => self.buffered.extend_from_slice(&chunk[..n]),
                Err(error) => {
                    self.failed = true;
                    return Err(error.into());
                }
            }
        }
    }
}

/// Relay the fixed request destination over one protected connected UDP socket.
/// Sending and receiving run independently, so extra replies are preserved.
pub async fn relay_vless_udp<S: AsyncRead + AsyncWrite + Unpin>(
    client: S,
    destination: Address,
    dns: Option<Arc<DnsModule>>,
    inbound_tag: Arc<str>,
    user: Option<Arc<str>>,
) -> Result<(), ProxyError> {
    let remote = blackwire_app::dns::DestinationResolver::new(dns.as_deref())
        .resolve_one(
            &destination,
            blackwire_app::dns::AddressSelection::PreferIpv4,
        )
        .await?;
    let socket = bind_udp_socket_for(remote).await?;
    socket.connect(remote).await?;
    let (reader, mut writer) = tokio::io::split(client);
    let mut reader = UdpPacketReader::new(reader);
    let upload = async {
        while let Some(payload) = reader.read_packet().await? {
            wait_for_user_write_budget(
                user.as_deref(),
                UserBandwidthDirection::Upload,
                payload.len(),
            )
            .await;
            socket.send(&payload).await?;
            runtime_stats::record_relay_traffic(
                &inbound_tag,
                user.as_deref(),
                payload.len() as u64,
                0,
            );
        }
        Ok::<(), ProxyError>(())
    };
    let download = async {
        let mut buffer = vec![0; MAX_UDP_PAYLOAD_LEN];
        loop {
            let n = socket.recv(&mut buffer).await?;
            wait_for_user_write_budget(user.as_deref(), UserBandwidthDirection::Download, n).await;
            let frame = encode_udp_packet(&buffer[..n])?;
            writer.write_all(&frame).await?;
            writer.flush().await?;
            runtime_stats::record_relay_traffic(&inbound_tag, user.as_deref(), 0, n as u64);
        }
        #[allow(unreachable_code)]
        Ok::<(), ProxyError>(())
    };
    tokio::select! { result = upload => result, result = download => result }
}

/// Relay ordinary VLESS UDP through the dispatcher's pinned outbound session.
/// Upload and download run independently to preserve extra and empty responses.
pub async fn relay_vless_udp_session<S: AsyncRead + AsyncWrite + Unpin>(
    client: S,
    session: Arc<dyn blackwire_app::features::UdpOutboundSession>,
    inbound_tag: Arc<str>,
    user: Option<Arc<str>>,
) -> Result<(), ProxyError> {
    let (reader, mut writer) = tokio::io::split(client);
    let mut reader = UdpPacketReader::new(reader);
    let upload = async {
        while let Some(payload) = reader.read_packet().await? {
            wait_for_user_write_budget(
                user.as_deref(),
                UserBandwidthDirection::Upload,
                payload.len(),
            )
            .await;
            let length = payload.len();
            session.send(payload).await?;
            runtime_stats::record_relay_traffic(&inbound_tag, user.as_deref(), length as u64, 0);
        }
        Ok::<(), ProxyError>(())
    };
    let download = async {
        loop {
            let response = session.recv().await?;
            wait_for_user_write_budget(
                user.as_deref(),
                UserBandwidthDirection::Download,
                response.data.len(),
            )
            .await;
            writer
                .write_all(&encode_udp_packet(&response.data)?)
                .await?;
            writer.flush().await?;
            runtime_stats::record_relay_traffic(
                &inbound_tag,
                user.as_deref(),
                0,
                response.data.len() as u64,
            );
        }
        #[allow(unreachable_code)]
        Ok::<(), ProxyError>(())
    };
    tokio::select! { result = upload => result, result = download => result }
}

pub(crate) async fn bind_udp_socket_for(
    upstream: SocketAddr,
) -> Result<tokio::net::UdpSocket, ProxyError> {
    udp_bind(if upstream.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn relay_reuses_one_socket_and_preserves_independent_extra_replies() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let remote = upstream.local_addr().unwrap();
            let destination = Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, remote.port());
            let (mut peer, stream) = tokio::io::duplex(1024);
            let task = tokio::spawn(relay_vless_udp(
                stream,
                destination,
                None,
                Arc::from("test"),
                None,
            ));
            peer.write_all(b"\x00\x03one\x00\x03two").await.unwrap();
            let mut buffer = [0; 32];
            let (n, first) = upstream.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], b"one");
            let (n, second) = upstream.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], b"two");
            assert_eq!(first, second);
            // All replies arrive after both requests, including an extra and an empty reply.
            for payload in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()] {
                upstream.send_to(payload, first).await.unwrap();
            }
            let mut reader = UdpPacketReader::new(&mut peer);
            for payload in [b"first".as_slice(), b"extra".as_slice(), b"".as_slice()] {
                assert_eq!(
                    reader.read_packet().await.unwrap().unwrap().as_ref(),
                    payload
                );
            }
            drop(reader);
            peer.shutdown().await.unwrap();
            task.await.unwrap().unwrap();
            assert_eq!(peer.read(&mut buffer).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }
}
