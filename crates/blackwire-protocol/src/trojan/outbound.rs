//! Trojan outbound handler — connects to a Trojan server.
//!
//! The client-side flow:
//!
//! 1. Connect to the server (TCP, or TCP + TLS).
//! 2. Send the Trojan header: token + CRLF + address + CRLF.
//! 3. Start bidirectional data relay.
//!
//! # TLS
//!
//! In production, Trojan always runs over TLS. The `connect_on_stream`
//! function can be called with a stream that is already TLS-wrapped —
//! the Trojan protocol layer is agnostic to what is underneath.
//!
//! For testing, we also provide a plain TCP path (no TLS).

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tracing::debug;

use blackwire_app::context::Context;
use blackwire_app::features::{OutboundConnectResult, OutboundHandler, UdpOutboundSession};
use blackwire_common::{tcp_connect, Address, BoxedStream, ProxyError};

use super::codec::{compute_token, encode_request, CMD_CONNECT, CMD_UDP_ASSOCIATE};

/// Configuration for a Trojan outbound connection.
#[derive(Debug, Clone)]
pub struct TrojanOutboundConfig {
    /// The Trojan server address and port.
    pub server: SocketAddr,

    /// The Trojan password. The SHA224 hex token is derived from this.
    pub password: String,
}

/// The Trojan outbound handler (plain TCP, no TLS).
///
/// For TLS-wrapped connections, use `connect_trojan_on_stream` directly.
pub struct TrojanOutbound {
    /// The unique tag for this outbound.
    tag: String,

    /// The pre-computed 56-char hex token derived from the password.
    token: String,

    /// The Trojan server address.
    server: SocketAddr,
}

impl TrojanOutbound {
    /// Create a new Trojan outbound handler.
    pub fn new(tag: impl Into<String>, config: TrojanOutboundConfig) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            token: compute_token(&config.password),
            server: config.server,
        })
    }
}

#[async_trait]
impl OutboundHandler for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect(&self, _ctx: &Context, dest: &Address) -> Result<BoxedStream, ProxyError> {
        debug!(
            server = %self.server,
            dest = %dest,
            "Trojan outbound connecting"
        );

        let stream = tcp_connect(self.server).await?;

        connect_trojan_on_stream(Box::new(stream), &self.token, dest).await
    }

    async fn open_udp_session(
        &self,
        _ctx: &Context,
        dest: &Address,
    ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        // Reject unencodable targets before dialing the remote server.
        super::codec::encode_udp_datagram(dest, &[])?;
        let stream = tcp_connect(self.server).await?;
        super::udp_session::open_trojan_udp_session(Box::new(stream), &self.token, dest)
            .await
            .map(Some)
    }

    async fn connect_with_early_payload(
        &self,
        _ctx: &Context,
        dest: &Address,
        early_payload: Option<&[u8]>,
    ) -> Result<OutboundConnectResult, ProxyError> {
        debug!(
            server = %self.server,
            dest = %dest,
            "Trojan outbound connecting with early payload"
        );

        let stream = tcp_connect(self.server).await?;
        connect_trojan_on_stream_with_early_payload(
            Box::new(stream),
            &self.token,
            dest,
            early_payload,
        )
        .await
    }
}

/// Send a Trojan TCP CONNECT header over an already-established stream.
pub async fn connect_trojan_on_stream(
    mut stream: BoxedStream,
    token: &str,
    dest: &Address,
) -> Result<BoxedStream, ProxyError> {
    let header = encode_request(token, CMD_CONNECT, dest)?;
    stream.write_all(&header).await?;
    Ok(stream)
}

/// Send a Trojan TCP CONNECT header and optional first payload.
pub async fn connect_trojan_on_stream_with_early_payload(
    mut stream: BoxedStream,
    token: &str,
    dest: &Address,
    early_payload: Option<&[u8]>,
) -> Result<OutboundConnectResult, ProxyError> {
    let header = encode_request(token, CMD_CONNECT, dest)?;
    stream.write_all(&header).await?;
    let wrote_early_payload = if let Some(payload) = early_payload {
        if !payload.is_empty() {
            stream.write_all(payload).await?;
            true
        } else {
            false
        }
    } else {
        false
    };
    Ok(OutboundConnectResult {
        stream,
        wrote_early_payload,
        returned_early_response: None,
    })
}

/// Send a Trojan UDP ASSOCIATE header over an already-established stream.
///
/// After the header, the caller writes datagram frames using `encode_udp_datagram()`
/// and reads replies using `parse_udp_datagram()`. The destination is conventionally
/// `0.0.0.0:0` per Xray — actual per-packet destinations are in each frame header.
pub async fn connect_trojan_on_stream_udp(
    mut stream: BoxedStream,
    token: &str,
    initial_dest: &Address,
) -> Result<BoxedStream, ProxyError> {
    let header = encode_request(token, CMD_UDP_ASSOCIATE, initial_dest)?;
    stream.write_all(&header).await?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    use crate::trojan::codec as trojan_codec;

    #[tokio::test]
    async fn plain_outbound_preserves_header_payload_and_response() {
        for early in [false, true] {
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let dest = Address::Domain("example.com".into(), 443);
                let token = trojan_codec::compute_token("test-password");
                let outbound = TrojanOutbound::new(
                    "test",
                    TrojanOutboundConfig {
                        server: listener.local_addr().unwrap(),
                        password: "test-password".into(),
                    },
                );
                let expected_dest = dest.clone();
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let req = trojan_codec::decode_request(&mut stream).await.unwrap();
                    assert_eq!(req.token, token.as_bytes());
                    assert_eq!(req.dest, expected_dest);
                    let mut payload = [0; 4];
                    stream.read_exact(&mut payload).await.unwrap();
                    assert_eq!(&payload, b"ping");
                    stream.write_all(b"reply").await.unwrap();
                });
                let ctx = Context::default();
                let mut stream = if early {
                    let result = outbound
                        .connect_with_early_payload(&ctx, &dest, Some(b"ping"))
                        .await
                        .unwrap();
                    assert!(result.wrote_early_payload);
                    result.stream
                } else {
                    let mut stream = outbound.connect(&ctx, &dest).await.unwrap();
                    stream.write_all(b"ping").await.unwrap();
                    stream
                };
                let mut reply = [0; 5];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"reply");
                server.await.unwrap();
            })
            .await
            .expect("Trojan handler roundtrip should complete");
        }
    }

    /// Client writes the Trojan header; server decodes it correctly.
    #[tokio::test]
    async fn connect_on_stream_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let password = "roundtrip-test";
        let expected_token = trojan_codec::compute_token(password);
        let dest = Address::Domain("example.com".into(), 443);

        // Server: decode the header and check the destination.
        let expected_dest = dest.clone();
        let expected_tok = expected_token.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream: BoxedStream = Box::new(tcp);
            let req = trojan_codec::decode_request(&mut stream).await.unwrap();
            assert_eq!(req.token, expected_tok.as_bytes());
            assert_eq!(req.dest, expected_dest);
        });

        // Client: connect and send the header.
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let _stream = connect_trojan_on_stream(Box::new(tcp), &expected_token, &dest)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn connect_on_stream_with_early_payload_preserves_first_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let password = "early-payload-test";
        let expected_token = trojan_codec::compute_token(password);
        let dest = Address::Domain("example.com".into(), 443);
        let early_payload = b"GET / HTTP/1.1\r\n\r\n".to_vec();

        let expected_dest = dest.clone();
        let expected_tok = expected_token.clone();
        let expected_payload = early_payload.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream: BoxedStream = Box::new(tcp);
            let req = trojan_codec::decode_request(&mut stream).await.unwrap();
            assert_eq!(req.token, expected_tok.as_bytes());
            assert_eq!(req.dest, expected_dest);

            let mut payload = vec![0u8; expected_payload.len()];
            stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(payload, expected_payload);
        });

        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let result = connect_trojan_on_stream_with_early_payload(
            Box::new(tcp),
            &expected_token,
            &dest,
            Some(&early_payload),
        )
        .await
        .unwrap();

        assert!(result.wrote_early_payload);
        assert!(result.returned_early_response.is_none());
    }
}
