//! VLESS inbound handler — accepts VLESS connections from clients.
//!
//! This is the server-side half of the VLESS protocol. When a client connects,
//! this handler:
//!
//!   1. Reads and decodes the VLESS request header from the stream.
//!   2. Looks up the UUID in the user registry.
//!   3. If the UUID is valid: sends the VLESS response header, then hands
//!      the stream to the dispatcher to relay to the destination.
//!   4. If the UUID is NOT valid: forwards the entire connection (including
//!      already-read bytes) to the fallback backend when one is configured;
//!      otherwise drops the connection.
//!
//! # The fallback is critical for security
//!
//! If we closed the connection on auth failure, a censor could run a script
//! that connects to our port and observes: "the server closes the connection
//! immediately for random data — it must be a proxy." When a fallback is
//! configured, forwarding to a real web server instead makes the server harder
//! to distinguish from a normal HTTPS endpoint.
//!
//! The fallback address is typically "127.0.0.1:80" where Nginx is serving
//! a real website; probes then see whatever that backend returns.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncWriteExt, BufReader};
use tracing::{debug, warn};

use blackwire_app::context::Context;
use blackwire_app::dispatcher::Dispatcher;
use blackwire_app::dns::DnsModule;
use blackwire_app::features::InboundHandler;
use blackwire_app::user_limits::UserConnectionLimiter;
use blackwire_common::{
    copy_bidirectional_with_idle, tcp_connect, with_handshake_timeout, BoxedStream, Network,
    PrependedStream, ProxyError, CONNECTION_IDLE_TIMEOUT,
};

use super::codec::{decode_request, encode_response, Command};
use super::mux::{is_mux_request, relay_mux_cool_with_dns};
use super::registry::VlessUserRegistry;
use super::udp::relay_vless_udp_session;
use super::vision::wrap_vision_inbound_stream;

/// The VLESS inbound handler.
pub struct VlessInbound {
    /// The unique tag for this inbound (from the active database revision).
    tag: Arc<str>,

    /// The user registry: UUID → user info.
    registry: Arc<VlessUserRegistry>,

    /// Where to forward connections when authentication fails.
    /// Typically "127.0.0.1:80" (a local Nginx serving a real website).
    /// If `None`, failed connections are silently dropped (not recommended for production).
    fallback: Option<SocketAddr>,
    /// Optional limit for reading the VLESS request header (Xray `Handshake`).
    handshake_timeout: Option<Duration>,
    /// DNS module for UDP relay domain resolution. When present, UDP DNS
    /// queries route through the configured resolver instead of the OS resolver.
    dns: Option<Arc<DnsModule>>,
    /// Optional authenticated per-user connection limiter.
    user_limiter: Option<Arc<UserConnectionLimiter>>,
}

impl VlessInbound {
    /// Create a new VLESS inbound handler.
    ///
    /// # Arguments
    /// * `tag`      — the inbound's unique name from the active revision
    /// * `registry` — the user UUID registry
    /// * `fallback` — optional fallback backend address for failed auth
    /// * `dns`      — optional DNS module for UDP relay resolution
    pub fn new(
        tag: impl Into<Arc<str>>,
        registry: Arc<VlessUserRegistry>,
        fallback: Option<SocketAddr>,
        handshake_timeout: Option<Duration>,
        dns: Option<Arc<DnsModule>>,
        user_limiter: Option<Arc<UserConnectionLimiter>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            registry,
            fallback,
            handshake_timeout,
            dns,
            user_limiter,
        })
    }
}

#[async_trait]
impl InboundHandler for VlessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn networks(&self) -> &[Network] {
        &[Network::Tcp]
    }

    async fn handle(
        &self,
        mut stream: BoxedStream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> Result<(), ProxyError> {
        // We need to capture the header bytes in case auth fails and we
        // need to forward them to the fallback backend. We do this by
        // wrapping the stream in a "tee" first — but the simpler approach
        // is to decode the header, then if auth fails, reconstruct the
        // bytes and prepend them to the stream.

        // When a fallback backend is configured we must replay the header bytes
        // to the fallback on auth failure, so we wrap the stream in a recording
        // reader.  In the common case (no fallback) we skip the allocation and
        // the per-byte copy overhead entirely.
        let t_parse = std::time::Instant::now();
        let (request, header_buf) = if self.fallback.is_some() {
            let mut buf = Vec::with_capacity(64);
            let req = {
                let mut recorder = RecordingReader::new(&mut stream, &mut buf);
                with_handshake_timeout(self.handshake_timeout, decode_request(&mut recorder)).await
            };
            (req, buf)
        } else {
            // Buffer the header reads to avoid one syscall per field (~6-10 recvfrom
            // calls per connection without this). A 64-byte buffer is large enough to
            // hold the entire VLESS request header in one kernel round-trip.
            // Any payload bytes read ahead into the buffer are recovered and prepended
            // back onto the stream via PrependedStream before the relay starts.
            let mut buf_reader = BufReader::with_capacity(64, &mut stream);
            let req =
                with_handshake_timeout(self.handshake_timeout, decode_request(&mut buf_reader))
                    .await;
            let leftover = buf_reader.buffer().to_vec();
            drop(buf_reader);
            if !leftover.is_empty() {
                stream = Box::new(PrependedStream::new(stream, leftover));
            }
            (req, Vec::new())
        };
        metrics::histogram!("proxy_inbound_parse_seconds", "inbound" => self.tag.to_string())
            .record(t_parse.elapsed().as_secs_f64());

        match request {
            Ok(req) => {
                // Check if the UUID is in the registry.
                match self.registry.validate(&req.uuid) {
                    Some(user) => {
                        if !req.flow.is_empty() && req.flow != user.flow {
                            warn!(
                                source = %source,
                                requested_flow = %req.flow,
                                user_flow = %user.flow,
                                "VLESS flow mismatch — rejecting"
                            );
                            return self.reject_or_fallback(stream, header_buf).await;
                        }

                        debug!(
                            source = %source,
                            dest = %req.dest,
                            user = %user.email,
                            flow = %req.flow,
                            "VLESS authenticated"
                        );

                        let _user_permit = if let Some(limiter) = &self.user_limiter {
                            match limiter.try_acquire(Some(&user.email)) {
                                Some(permit) => Some(permit),
                                None => {
                                    warn!(
                                        source = %source,
                                        inbound = %self.tag,
                                        user = %user.email,
                                        max = limiter.max_connections_per_user(),
                                        "per-user connection limit reached; dropping VLESS connection"
                                    );
                                    return Ok(());
                                }
                            }
                        } else {
                            None
                        };

                        if req.command == Command::Udp && !req.flow.is_empty() {
                            return Err(ProxyError::Protocol(
                                "ordinary VLESS UDP requires empty flow".into(),
                            ));
                        }

                        // Send the VLESS response header to the client.
                        let resp = encode_response();
                        stream.write_all(&resp).await?;
                        stream.flush().await?;

                        if req.command == Command::Udp {
                            let ctx = Context::new(self.tag.clone(), source)
                                .with_user(user.email.clone());
                            let route = dispatcher
                                .prepare_udp_route(ctx, req.dest.clone())
                                .await?
                                .ok_or_else(|| {
                                    ProxyError::Protocol(
                                        "VLESS UDP dispatcher does not support session routing"
                                            .into(),
                                    )
                                })?;
                            let session = route.open_session().await?.ok_or_else(|| {
                                ProxyError::Protocol(
                                    "selected outbound does not support VLESS UDP".into(),
                                )
                            })?;
                            return relay_vless_udp_session(
                                stream,
                                session,
                                self.tag.clone(),
                                Some(user.email.clone()),
                            )
                            .await;
                        }

                        let mut relay_stream = stream;
                        if req.flow == "xtls-rprx-vision" {
                            debug!(
                                user = %user.email,
                                "XTLS Vision flow — unpadding reader (Xray-compatible passthrough)"
                            );
                            relay_stream = wrap_vision_inbound_stream(relay_stream, req.uuid);
                        }

                        let ctx = Context::new(self.tag.clone(), source)
                            .with_user(user.email.clone())
                            .with_vision(req.flow == "xtls-rprx-vision");

                        if is_mux_request(req.command, &req.dest) {
                            debug!(
                                source = %source,
                                "VLESS Mux.Cool — demux sub-connections"
                            );
                            return relay_mux_cool_with_dns(
                                relay_stream,
                                ctx,
                                dispatcher,
                                self.dns.clone(),
                            )
                            .await;
                        }

                        dispatcher.dispatch(ctx, req.dest, relay_stream).await
                    }
                    None => {
                        warn!(source = %source, "VLESS auth failed");
                        self.reject_or_fallback(stream, header_buf).await
                    }
                }
            }
            Err(e) => {
                // Could not parse the header — also forward to fallback.
                // This handles the case where a probe sends HTTP or TLS traffic
                // to our VLESS port.
                debug!(source = %source, error = %e, "VLESS header parse failed — forwarding to fallback");
                self.do_fallback(stream, header_buf).await
            }
        }
    }
}

impl VlessInbound {
    async fn reject_or_fallback(
        &self,
        stream: BoxedStream,
        header_bytes: Vec<u8>,
    ) -> Result<(), ProxyError> {
        if let Some(fallback_addr) = self.fallback {
            warn!(fallback = %fallback_addr, "forwarding to fallback");
            self.do_fallback(stream, header_bytes).await
        } else {
            // Fail closed when no fallback is configured.
            Ok(())
        }
    }

    /// Forward a connection to the fallback backend.
    ///
    /// We prepend the already-read header bytes to the stream so the fallback
    /// backend sees the full original request (including the bytes we read
    /// during the VLESS header attempt).
    async fn do_fallback(
        &self,
        stream: BoxedStream,
        header_bytes: Vec<u8>,
    ) -> Result<(), ProxyError> {
        let fallback_addr = match self.fallback {
            Some(addr) => addr,
            None => {
                // No fallback configured — silently discard.
                return Ok(());
            }
        };

        // Connect to the fallback backend.
        let mut fallback = tcp_connect(fallback_addr)
            .await
            .map_err(|e| ProxyError::Transport(format!("fallback connect failed: {e}")))?;

        // Prepend the already-read header bytes to the inbound stream.
        // The fallback backend will see the complete original request.
        let prepended: BoxedStream = Box::new(PrependedStream::new(stream, header_bytes));

        // Relay with Xray default connection idle timeout (300s).
        copy_bidirectional_with_idle(&mut { prepended }, &mut fallback, CONNECTION_IDLE_TIMEOUT)
            .await;

        Ok(())
    }
}

// ── Recording reader ──────────────────────────────────────────────────────────

/// A reader that records every byte read from the inner reader into a buffer.
///
/// Used to capture the VLESS header bytes while reading them, so that if
/// authentication fails, we can prepend them back to the stream for the
/// fallback backend.
struct RecordingReader<'a> {
    inner: &'a mut BoxedStream,
    record: &'a mut Vec<u8>,
}

impl<'a> RecordingReader<'a> {
    fn new(inner: &'a mut BoxedStream, record: &'a mut Vec<u8>) -> Self {
        Self { inner, record }
    }
}

impl<'a> tokio::io::AsyncRead for RecordingReader<'a> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(self.inner.as_mut()).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            // Record the newly read bytes.
            let after = buf.filled().len();
            self.record.extend_from_slice(&buf.filled()[before..after]);
        }
        result
    }
}

impl<'a> tokio::io::AsyncWrite for RecordingReader<'a> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(self.inner.as_mut()).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}
