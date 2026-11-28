//! The universal byte-stream abstraction used across the whole proxy.
//!
//! # The core idea
//!
//! Every protocol (VLESS, VMess, Trojan, Shadowsocks, SOCKS5…) needs to read
//! and write bytes to a connection. Every transport (TCP, WebSocket, gRPC,
//! QUIC…) provides a connection that can be read from and written to.
//!
//! Rather than having each protocol know about every transport, we define a
//! single trait — `AsyncReadWrite` — that every transport implements. Protocols
//! only ever talk to a `BoxedStream`, which is a heap-allocated trait object.
//! The protocol code cannot tell whether the bytes are coming over a raw TCP
//! socket, a WebSocket frame, or a gRPC stream — and it does not need to.
//!
//! # The orthogonality invariant
//!
//! Protocol code MUST NOT downcast `BoxedStream` to learn the concrete transport
//! type. If you find yourself writing `stream.downcast::<TcpStream>()`, you are
//! breaking the abstraction. The whole point is that protocols are oblivious to
//! transports and vice versa.
//!
//! The only exception is infrastructure code that owns the relay implementation.
//! On Linux, the relay can optimize raw TCP sockets with `splice(2)`, so this
//! module exposes a small Linux-only helper for that specific case. Protocols
//! should still treat `BoxedStream` as completely opaque.
//!
//! # `Link` — splitting a stream into reader + writer
//!
//! Some parts of the dispatcher need separate read and write halves so they can
//! pump bytes in both directions independently (bidirectional relay). `Link`
//! holds those two halves.

use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;

/// A trait that combines both `AsyncRead` and `AsyncWrite`.
///
/// Every transport produces a type that implements this trait.
/// Every protocol consumes a `BoxedStream`, which is a `Box<dyn AsyncReadWrite>`.
///
/// You do not need to implement this yourself — the blanket impl below
/// automatically implements it for anything that is already both `AsyncRead`
/// and `AsyncWrite`.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Any {
    /// Return this stream as `Any` for infrastructure-level type recovery.
    ///
    /// `Any` is Rust's safe runtime type check. We use it only to ask a narrow
    /// question in the relay layer: "is this boxed stream still a raw TCP
    /// socket?" If the answer is no, normal async copying is used.
    fn as_any(&self) -> &dyn Any;

    /// Convert this boxed stream into `Any` for infrastructure-level downcast.
    ///
    /// This consumes the box. That matters because recovering a `TcpStream`
    /// means we need ownership of the socket, not just a borrowed reference.
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send>;
}

// Blanket implementation: anything that is already AsyncRead + AsyncWrite
// automatically becomes AsyncReadWrite. This means TlsStream, WebSocketStream,
// TcpStream, and any adapter types all just work without extra boilerplate.
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncReadWrite for T {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }
}

/// A heap-allocated, type-erased byte stream.
///
/// This is what every transport hands to every protocol. The protocol reads
/// and writes bytes through this, without knowing what is underneath.
///
/// The `Box<dyn ...>` means there is one level of heap indirection per
/// connection, but that cost is negligible compared to the cost of actually
/// reading/writing network data.
pub type BoxedStream = Box<dyn AsyncReadWrite + Send + Unpin + 'static>;

/// A framed stream that can expose its underlying transport at an
/// authenticated direct-copy boundary.
///
/// XTLS Vision uses this after its `direct` command: subsequent bytes are raw
/// destination TLS records rather than records protected by the outer TLS
/// layer. Keeping the hook here avoids coupling the relay to a TLS backend.
pub trait DirectCopyUnwrap: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// Whether removing the wrapper cannot lose a partial write or framed read.
    fn direct_copy_ready(&self) -> bool;

    /// Remove the wrapper and return already-decoded bytes that precede the
    /// underlying transport's unread bytes.
    fn try_unwrap_direct(
        self: Box<Self>,
    ) -> Result<(BoxedStream, Vec<u8>), Box<dyn DirectCopyUnwrap>>;
}

/// Type-erased adapter for a stream implementing [`DirectCopyUnwrap`].
pub struct DirectCopyStream {
    inner: Box<dyn DirectCopyUnwrap>,
}

impl DirectCopyStream {
    /// Wrap a framing stream that supports a protocol-directed handoff.
    pub fn new<T>(inner: T) -> Self
    where
        T: DirectCopyUnwrap,
    {
        Self {
            inner: Box::new(inner),
        }
    }

    #[cfg(target_os = "linux")]
    fn is_ready(&self) -> bool {
        self.inner.direct_copy_ready()
    }

    fn try_unwrap(self) -> Result<(BoxedStream, Vec<u8>), Self> {
        match self.inner.try_unwrap_direct() {
            Ok(parts) => Ok(parts),
            Err(inner) => Err(Self { inner }),
        }
    }
}

impl AsyncRead for DirectCopyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for DirectCopyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// High-level stream capability used by relay decision metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayCapability {
    /// Plain TCP socket — eligible for splice(2) on Linux.
    RawTcp,
    /// Generic wrapped byte stream (TLS, WebSocket, etc.).
    WrappedByteStream,
    /// WebSocket-framed byte stream.
    WebSocketFrames,
    /// HTTP/2 DATA frames carrying proxy payload.
    Http2Data,
    /// QUIC DATAGRAM (unreliable, unordered).
    QuicDatagram,
    /// Raw packet mode (UDP-like encapsulation).
    Packet,
}

/// Relay implementation selected for a stream pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPath {
    /// Standard tokio async copy.
    Copy,
    /// Async copy with growable ring buffer (v2 relay).
    CopyV2,
    /// Linux splice(2) zero-copy relay.
    Splice,
    /// Async copy with XTLS Vision unwrapping.
    VisionCopy,
    /// Ring-buffered async copy with Vision unwrapping.
    VisionCopyV2,
    /// splice(2) relay after Vision direct-copy handoff.
    VisionSplice,
}

/// Relay profile used for metrics and future tuning decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayProfile {
    /// Low-latency interactive flow (e.g. SSH, gaming).
    Interactive,
    /// Mixed latency/throughput (default for most proxy flows).
    Balanced,
    /// High-throughput bulk transfer (large file downloads).
    Bulk,
}

/// Relay decision emitted by lowering-aware dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayDecision {
    /// The relay implementation to use.
    pub path: RelayPath,
    /// Throughput/latency profile for this connection.
    pub profile: RelayProfile,
    /// True if Linux splice(2) is eligible for this pair.
    pub splice_eligible: bool,
    /// True if MSG_ZEROCOPY is eligible for this pair.
    pub zero_copy_eligible: bool,
}

/// Whether a wrapped stream can be lowered into a cheaper transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LowerState {
    /// This stream can never be lowered.
    Never,
    /// Lowering is not yet possible — handshake still in progress.
    NotYet,
    /// Stream is ready to lower after the next handshake boundary.
    AfterHandshake,
    /// Stream can be lowered immediately.
    Now,
}

/// Result of lowering a boxed stream.
#[cfg(target_os = "linux")]
pub enum LoweredStream {
    /// Stream was fully lowered to a raw TCP socket.
    RawTcp(TcpStream),
    /// Stream lowered to TCP but has unread bytes that must be drained first.
    TcpWithPrefix {
        /// The underlying raw TCP socket.
        stream: TcpStream,
        /// Buffered bytes that precede the raw TCP data.
        prefix: Vec<u8>,
    },
    /// Stream could not be lowered; returned as the original boxed stream.
    Wrapped(BoxedStream),
}

/// Common lowering hook for stream wrappers that can exit expensive processing.
pub trait LowerableStream {
    /// Returns the current lowering readiness of this stream.
    fn lower_state(&self) -> LowerState;

    /// Attempt to lower this stream into a cheaper representation.
    ///
    /// Returns `Ok(LoweredStream)` on success, or `Err(self)` if lowering is not yet possible.
    #[cfg(target_os = "linux")]
    fn try_lower(self: Box<Self>) -> Result<LoweredStream, Box<Self>>;
}

const VISION_INITIAL: i32 = -1;
const VISION_COMMAND_PADDING_CONTINUE: i32 = 0;
const VISION_COMMAND_PADDING_END: i32 = 1;
const VISION_COMMAND_PADDING_DIRECT: i32 = 2;
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];

/// Per-direction XTLS Vision unpadding state.
#[derive(Debug, Clone, Default)]
struct VisionUnpaddingState {
    remaining_command: i32,
    remaining_content: i32,
    remaining_padding: i32,
    current_command: i32,
    pending_initial: Vec<u8>,
    finished: bool,
}

impl VisionUnpaddingState {
    fn new() -> Self {
        Self {
            remaining_command: VISION_INITIAL,
            remaining_content: VISION_INITIAL,
            remaining_padding: VISION_INITIAL,
            ..Default::default()
        }
    }

    /// Feed bytes into `out`; returns `true` when the stream should switch to direct copy.
    fn feed(&mut self, uuid: &[u8; 16], input: &[u8], out: &mut Vec<u8>) -> bool {
        if self.finished {
            out.extend_from_slice(input);
            return false;
        }

        let mut switch_to_direct = false;
        let mut pos = 0usize;
        while pos < input.len() {
            if self.remaining_command == VISION_INITIAL
                && self.remaining_content == VISION_INITIAL
                && self.remaining_padding == VISION_INITIAL
            {
                if self.pending_initial.is_empty() && input.len().saturating_sub(pos) >= 21 {
                    if input[pos..pos + 16] == uuid[..] {
                        pos += 16;
                        self.remaining_command = 5;
                    } else {
                        self.finished = true;
                        out.extend_from_slice(&input[pos..]);
                        return switch_to_direct;
                    }
                } else {
                    self.pending_initial.extend_from_slice(&input[pos..]);
                    if self.pending_initial.len() < 21 {
                        return switch_to_direct;
                    }

                    if self.pending_initial[..16] == uuid[..] {
                        self.remaining_command = 5;
                        let pending = std::mem::take(&mut self.pending_initial);
                        switch_to_direct = self.feed(uuid, &pending[16..], out);
                        return switch_to_direct;
                    }

                    self.finished = true;
                    out.extend_from_slice(&self.pending_initial);
                    self.pending_initial.clear();
                    return switch_to_direct;
                }
            }

            if self.remaining_command > 0 {
                let byte = input[pos];
                pos += 1;
                match self.remaining_command {
                    5 => self.current_command = i32::from(byte),
                    4 => self.remaining_content = i32::from(byte) << 8,
                    3 => self.remaining_content |= i32::from(byte),
                    2 => self.remaining_padding = i32::from(byte) << 8,
                    1 => self.remaining_padding |= i32::from(byte),
                    _ => {}
                }
                self.remaining_command -= 1;
            } else if self.remaining_content > 0 {
                let take = (self.remaining_content as usize).min(input.len() - pos);
                out.extend_from_slice(&input[pos..pos + take]);
                pos += take;
                self.remaining_content -= take as i32;
            } else if self.remaining_padding > 0 {
                let skip = (self.remaining_padding as usize).min(input.len() - pos);
                pos += skip;
                self.remaining_padding -= skip as i32;
            }

            if self.remaining_command <= 0
                && self.remaining_content <= 0
                && self.remaining_padding <= 0
            {
                if self.current_command == VISION_COMMAND_PADDING_CONTINUE {
                    self.remaining_command = 5;
                } else {
                    switch_to_direct = self.current_command == VISION_COMMAND_PADDING_DIRECT;
                    self.finished = true;
                    self.remaining_command = VISION_INITIAL;
                    self.remaining_content = VISION_INITIAL;
                    self.remaining_padding = VISION_INITIAL;
                    if pos < input.len() {
                        out.extend_from_slice(&input[pos..]);
                    }
                    break;
                }
            }
        }
        switch_to_direct
    }
}

/// XTLS Vision stream wrapper.
///
/// Protocol handlers use it as an opaque stream adapter. The Linux relay may
/// recover `VisionStream<BoxedStream>` after both directions have reached
/// Vision direct-copy mode and continue through the raw TCP splice path.
pub struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    read_state: VisionUnpaddingState,
    read_buf: BytesMut,
    feed_scratch: Vec<u8>,
    read_direct_copy: bool,
    write_uuid_once: bool,
    write_direct_copy: bool,
    write_padding_ended: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_pending_consumed: usize,
    write_pending_direct: bool,
    write_pending_end: bool,
    server_inbound: bool,
}

impl<S> VisionStream<S> {
    /// Wrap `inner` with XTLS Vision padding/unpadding for the given VLESS UUID.
    pub fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            read_state: VisionUnpaddingState::new(),
            read_buf: BytesMut::new(),
            feed_scratch: Vec::new(),
            read_direct_copy: false,
            write_uuid_once: true,
            write_direct_copy: false,
            write_padding_ended: false,
            write_buf: Vec::new(),
            write_pos: 0,
            write_pending_consumed: 0,
            write_pending_direct: false,
            write_pending_end: false,
            server_inbound: false,
        }
    }

    /// Wrap a server-side inbound Vision stream.
    ///
    /// Server downlink must remain Vision-framed until both peers authenticate
    /// the direct-copy transition. Destination handshake bytes use `continue`;
    /// after the client's uplink `direct` command, the server sends its own
    /// `direct` command before either direction leaves outer REALITY TLS.
    pub fn new_server_inbound(inner: S, uuid: [u8; 16]) -> Self {
        let mut stream = Self::new(inner, uuid);
        stream.server_inbound = true;
        stream
    }

    /// Unwrap the underlying stream after Vision processing.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Restore plaintext that an outer peeking adapter already consumed.
    ///
    /// Sniffing runs above Vision and therefore sees bytes after Vision
    /// unpadding.  When relay infrastructure removes that outer adapter, the
    /// bytes must be queued here instead of being inserted below Vision and
    /// parsed as padding a second time.
    fn prepend_plaintext(&mut self, prefix: Vec<u8>) {
        if prefix.is_empty() {
            return;
        }

        if self.read_buf.is_empty() {
            self.read_buf = BytesMut::from(prefix.as_slice());
            return;
        }

        let mut combined = BytesMut::with_capacity(prefix.len() + self.read_buf.len());
        combined.extend_from_slice(&prefix);
        combined.extend_from_slice(&self.read_buf);
        self.read_buf = combined;
    }

    /// Whether Vision has switched both directions to direct copy and has no buffered plaintext.
    pub fn is_direct_copy_ready(&self) -> bool {
        self.read_direct_copy
            && self.write_direct_copy
            && self.read_buf.is_empty()
            && self.write_buf.is_empty()
    }

    /// Current lowering state for XTLS Vision.
    pub fn lower_state(&self) -> LowerState {
        if self.is_direct_copy_ready() {
            LowerState::Now
        } else if self.read_direct_copy || self.write_direct_copy {
            LowerState::AfterHandshake
        } else {
            LowerState::NotYet
        }
    }

    /// Whether the server owes the client its authenticated downlink handoff.
    pub fn needs_server_direct_handoff(&self) -> bool {
        self.server_inbound && self.read_direct_copy && !self.write_direct_copy
    }
}

impl VisionStream<BoxedStream> {
    /// True when the wrapped stream is ready for an authenticated direct-copy
    /// unwrap, including through an exhausted prepended-byte adapter.
    pub fn inner_can_unwrap_direct(&self) -> bool {
        boxed_stream_can_unwrap_direct(&self.inner)
    }

    /// True when the wrapped erased stream can still be recovered as raw TCP.
    #[cfg(target_os = "linux")]
    pub fn inner_is_tcp_like(&self) -> bool {
        boxed_stream_is_tcp_like(&self.inner)
    }
}

fn boxed_stream_can_unwrap_direct(stream: &BoxedStream) -> bool {
    if let Some(direct) = AsyncReadWrite::as_any(&**stream).downcast_ref::<DirectCopyStream>() {
        return direct.inner.direct_copy_ready();
    }
    if let Some(prepended) =
        AsyncReadWrite::as_any(&**stream).downcast_ref::<PrependedStream<BoxedStream>>()
    {
        return prepended.prefix_pos >= prepended.prefix.len()
            && boxed_stream_can_unwrap_direct(&prepended.inner);
    }
    false
}

impl LowerableStream for VisionStream<BoxedStream> {
    fn lower_state(&self) -> LowerState {
        VisionStream::lower_state(self)
    }

    #[cfg(target_os = "linux")]
    fn try_lower(self: Box<Self>) -> Result<LoweredStream, Box<Self>> {
        if !self.is_direct_copy_ready() {
            return Err(self);
        }

        let inner = (*self).into_inner();
        match try_into_tcp_stream_with_prefix(inner) {
            Ok((stream, prefix)) if prefix.is_empty() => Ok(LoweredStream::RawTcp(stream)),
            Ok((stream, prefix)) => Ok(LoweredStream::TcpWithPrefix { stream, prefix }),
            Err(inner) => Ok(LoweredStream::Wrapped(inner)),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                if n >= self.read_buf.len() {
                    self.read_buf = BytesMut::new();
                } else {
                    self.read_buf.advance(n);
                }
                return Poll::Ready(Ok(()));
            }

            // The authenticated direct command can share a decoded Vision
            // frame with more plaintext than the caller's buffer can accept.
            // Drain that plaintext before bypassing Vision and reading the raw
            // transport; otherwise raw destination TLS is sent back through
            // the outer REALITY record decoder while `read_buf` remains stuck.
            if self.read_direct_copy {
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }

            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let uuid = self.uuid;
                    let mut scratch = std::mem::take(&mut self.feed_scratch);
                    scratch.clear();
                    let switch_to_direct = self.read_state.feed(&uuid, rb.filled(), &mut scratch);
                    self.feed_scratch = scratch;
                    if switch_to_direct {
                        tracing::debug!(
                            plaintext_bytes = self.feed_scratch.len(),
                            "XTLS Vision authenticated direct-copy command received"
                        );
                        self.read_direct_copy = true;
                    }
                    if self.feed_scratch.is_empty() {
                        continue;
                    }
                    let n = buf.remaining().min(self.feed_scratch.len());
                    buf.put_slice(&self.feed_scratch[..n]);
                    if n < self.feed_scratch.len() {
                        // Disjoint field borrow: get_mut() splits read_buf and feed_scratch.
                        let me = self.as_mut().get_mut();
                        me.read_buf.extend_from_slice(&me.feed_scratch[n..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> VisionStream<S> {
    /// Send an empty Vision `direct` command through outer TLS, then permit raw
    /// downlink. This avoids reading client raw bytes through outer TLS while
    /// waiting for the destination to produce its next response record.
    pub async fn complete_server_direct_handoff(&mut self) -> io::Result<()> {
        if !self.needs_server_direct_handoff() {
            return Ok(());
        }

        tokio::io::AsyncWriteExt::flush(self).await?;
        let include_uuid = self.write_uuid_once;
        self.write_uuid_once = false;
        let mut frame = Vec::with_capacity(if include_uuid { 21 } else { 5 });
        fill_vision_chunk(
            &mut frame,
            &self.uuid,
            &[],
            VISION_COMMAND_PADDING_DIRECT as u8,
            include_uuid,
        );
        tokio::io::AsyncWriteExt::write_all(&mut self.inner, &frame).await?;
        tokio::io::AsyncWriteExt::flush(&mut self.inner).await?;
        self.write_direct_copy = true;
        tracing::debug!("XTLS Vision authenticated downlink direct-copy command sent");
        Ok(())
    }

    fn poll_drain_write_buf(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.as_mut().get_mut();
        while me.write_pos < me.write_buf.len() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf[me.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write Vision frame",
                    )));
                }
                Poll::Ready(Ok(n)) => me.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        me.write_buf.clear();
        me.write_pos = 0;
        if me.write_pending_end {
            me.write_padding_ended = true;
            me.write_pending_end = false;
        }
        if me.write_pending_direct {
            me.write_direct_copy = true;
            me.write_pending_direct = false;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.write_buf.is_empty() {
            match self.as_mut().poll_drain_write_buf(cx) {
                Poll::Ready(Ok(())) => {
                    if self.write_pending_consumed > 0 {
                        let consumed = self.write_pending_consumed;
                        self.write_pending_consumed = 0;
                        return Poll::Ready(Ok(consumed));
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if self.write_direct_copy || self.write_padding_ended {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        // Vision content lengths are 16-bit; report only the bytes framed.
        let buf = &buf[..buf.len().min(u16::MAX as usize)];
        let include_uuid = self.write_uuid_once;
        if include_uuid {
            self.write_uuid_once = false;
        }
        let command = if self.server_inbound {
            if self.read_direct_copy {
                VISION_COMMAND_PADDING_DIRECT as u8
            } else {
                VISION_COMMAND_PADDING_CONTINUE as u8
            }
        } else if looks_like_tls_application_data(buf) && is_complete_tls_record(buf) {
            VISION_COMMAND_PADDING_DIRECT as u8
        } else {
            VISION_COMMAND_PADDING_END as u8
        };
        let uuid = self.uuid;
        fill_vision_chunk(&mut self.write_buf, &uuid, buf, command, include_uuid);
        self.write_pos = 0;
        self.write_pending_consumed = buf.len();
        self.write_pending_direct = command == VISION_COMMAND_PADDING_DIRECT as u8;
        self.write_pending_end = command == VISION_COMMAND_PADDING_END as u8;

        match self.as_mut().poll_drain_write_buf(cx) {
            Poll::Ready(Ok(())) => {
                self.write_pending_consumed = 0;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_drain_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_drain_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Wrap a boxed stream for Vision flow.
pub fn wrap_vision_stream(stream: BoxedStream, uuid: [u8; 16]) -> BoxedStream {
    Box::new(VisionStream::new(stream, uuid))
}

/// Wrap a server-side inbound boxed stream for Vision flow.
pub fn wrap_vision_inbound_stream(stream: BoxedStream, uuid: [u8; 16]) -> BoxedStream {
    Box::new(VisionStream::new_server_inbound(stream, uuid))
}

/// Fill `out` with a Vision padding chunk, reusing its existing capacity.
/// Clears `out` first so repeated calls amortize the allocation across writes.
fn fill_vision_chunk(
    out: &mut Vec<u8>,
    uuid: &[u8; 16],
    content: &[u8],
    command: u8,
    include_uuid: bool,
) {
    let header_len = if include_uuid { 21 } else { 5 };
    out.clear();
    out.reserve(header_len + content.len());
    if include_uuid {
        out.extend_from_slice(uuid);
    }
    let cl = content.len();
    out.push(command);
    out.push((cl >> 8) as u8);
    out.push((cl & 0xff) as u8);
    out.push(0);
    out.push(0);
    out.extend_from_slice(content);
}

fn looks_like_tls_application_data(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[..3] == TLS_APPLICATION_DATA_START
}

fn is_complete_tls_record(buf: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < buf.len() {
        if buf.len() - pos < 5 {
            return false;
        }
        if buf[pos..pos + 3] != TLS_APPLICATION_DATA_START {
            return false;
        }
        let record_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        pos += 5;
        if buf.len() - pos < record_len {
            return false;
        }
        pos += record_len;
    }
    true
}

/// Marks a stream that came from an optimistic preconnect pool.
///
/// The dispatcher can use this narrow marker to apply a first-use guard
/// without exposing pool internals through the outbound trait.
pub struct PooledStream<S> {
    inner: S,
    pool_tag: Option<String>,
    peer_addr: Option<SocketAddr>,
}

impl<S> PooledStream<S> {
    /// Wrap a stream with no pool metadata.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            pool_tag: None,
            peer_addr: None,
        }
    }

    /// Wrap a stream with a pool tag for first-use tracking.
    pub fn with_pool_tag(inner: S, pool_tag: impl Into<String>) -> Self {
        Self {
            inner,
            pool_tag: Some(pool_tag.into()),
            peer_addr: None,
        }
    }

    /// Return the pool tag if this stream came from a pool.
    pub fn pool_tag(&self) -> Option<&str> {
        self.pool_tag.as_deref()
    }

    /// Wrap a stream with both a pool tag and the peer address.
    pub fn with_pool_metadata(
        inner: S,
        pool_tag: impl Into<String>,
        peer_addr: SocketAddr,
    ) -> Self {
        Self {
            inner,
            pool_tag: Some(pool_tag.into()),
            peer_addr: Some(peer_addr),
        }
    }

    /// Return the peer address if known.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    /// Unwrap to the inner stream, discarding metadata.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Unwrap to `(inner, pool_tag)`.
    pub fn into_parts(self) -> (S, Option<String>) {
        (self.inner, self.pool_tag)
    }

    /// Unwrap to `(inner, pool_tag, peer_addr)`.
    pub fn into_metadata_parts(self) -> (S, Option<String>, Option<SocketAddr>) {
        (self.inner, self.pool_tag, self.peer_addr)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PooledStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PooledStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Recover a raw TCP stream from a boxed stream when the transport is still TCP.
///
/// This is intentionally Linux-only because the only current caller is the
/// Linux `splice(2)` relay path. Protocol code should continue to treat
/// `BoxedStream` as opaque.
#[cfg(target_os = "linux")]
pub fn try_into_tcp_stream(stream: BoxedStream) -> Result<TcpStream, BoxedStream> {
    match try_into_tcp_stream_with_prefix(stream) {
        Ok((tcp, prefix)) if prefix.is_empty() => Ok(tcp),
        Ok((tcp, prefix)) => Err(Box::new(PrependedStream::new(tcp, prefix))),
        Err(stream) => Err(stream),
    }
}

/// Recover a raw TCP stream plus unread prefix bytes from a boxed stream.
///
/// Some protocol handlers buffer a few bytes past the handshake boundary using
/// `PrependedStream`. The relay can still optimize those connections by
/// draining the unread prefix first, then switching to splice on the recovered
/// raw sockets.
///
/// # Type detection note
///
/// We call `AsyncReadWrite::as_any(&**stream)` explicitly to force vtable
/// dispatch. The blanket impl also makes `Box<dyn AsyncReadWrite>` implement
/// `AsyncReadWrite`, so ordinary method syntax can inspect the erased box
/// instead of the concrete adapter on some targets.
#[cfg(target_os = "linux")]
pub fn try_into_tcp_stream_with_prefix(
    stream: BoxedStream,
) -> Result<(TcpStream, Vec<u8>), BoxedStream> {
    // Check the concrete type via vtable dispatch (`*stream` not `stream`).
    if AsyncReadWrite::as_any(&*stream).is::<TcpStream>() {
        let any = stream.into_any();
        let tcp = any
            .downcast::<TcpStream>()
            .expect("stream type checked as TcpStream before downcast");
        return Ok((*tcp, Vec::new()));
    }

    if AsyncReadWrite::as_any(&*stream).is::<PrependedStream<TcpStream>>() {
        let any = stream.into_any();
        let prepended = any
            .downcast::<PrependedStream<TcpStream>>()
            .expect("stream type checked as PrependedStream<TcpStream> before downcast");
        let (tcp, prefix) = prepended.into_parts();
        return Ok((tcp, prefix));
    }

    if AsyncReadWrite::as_any(&*stream).is::<PooledStream<TcpStream>>() {
        let any = stream.into_any();
        let pooled = any
            .downcast::<PooledStream<TcpStream>>()
            .expect("stream type checked as PooledStream<TcpStream> before downcast");
        let (tcp, _, _) = pooled.into_metadata_parts();
        return Ok((tcp, Vec::new()));
    }

    if AsyncReadWrite::as_any(&*stream).is::<PrependedStream<BoxedStream>>() {
        let any = stream.into_any();
        let prepended = any
            .downcast::<PrependedStream<BoxedStream>>()
            .expect("stream type checked as PrependedStream<BoxedStream> before downcast");
        let (inner, mut prefix) = prepended.into_parts();

        return match try_into_tcp_stream_with_prefix(inner) {
            Ok((tcp, mut inner_prefix)) => {
                if prefix.is_empty() {
                    Ok((tcp, inner_prefix))
                } else if inner_prefix.is_empty() {
                    Ok((tcp, prefix))
                } else {
                    prefix.append(&mut inner_prefix);
                    Ok((tcp, prefix))
                }
            }
            Err(inner) => Err(Box::new(PrependedStream::new(inner, prefix))),
        };
    }

    // Not raw TCP: hand the original stream back to the caller so it can
    // use the portable fallback path without losing any data.
    Err(stream)
}

/// Explicitly remove a direct-copy-capable framing layer and preserve any
/// plaintext already buffered above its underlying transport.
///
/// Unlike the generic `try_into_tcp_stream_with_prefix` recovery path, this is never used by the
/// generic raw-TCP optimizer. The caller must first authenticate a protocol
/// transition such as XTLS Vision's `direct` command.
pub fn try_unwrap_direct_copy_stream_with_prefix(
    stream: BoxedStream,
) -> Result<(BoxedStream, Vec<u8>), BoxedStream> {
    if AsyncReadWrite::as_any(&*stream).is::<DirectCopyStream>() {
        let any = stream.into_any();
        let direct = any
            .downcast::<DirectCopyStream>()
            .expect("stream type checked as DirectCopyStream before downcast");
        return direct
            .try_unwrap()
            .map_err(|direct| Box::new(direct) as BoxedStream);
    }

    if AsyncReadWrite::as_any(&*stream).is::<PrependedStream<BoxedStream>>() {
        let any = stream.into_any();
        let prepended = any
            .downcast::<PrependedStream<BoxedStream>>()
            .expect("stream type checked as PrependedStream<BoxedStream> before downcast");
        let (inner, mut prefix) = prepended.into_parts();
        return match try_unwrap_direct_copy_stream_with_prefix(inner) {
            Ok((inner, mut inner_prefix)) => {
                prefix.append(&mut inner_prefix);
                Ok((inner, prefix))
            }
            Err(inner) => Err(Box::new(PrependedStream::new(inner, prefix))),
        };
    }

    Err(stream)
}

/// Perform an authenticated direct-copy unwrap and then recover raw TCP.
#[cfg(target_os = "linux")]
pub fn try_into_direct_copy_tcp_stream_with_prefix(
    stream: BoxedStream,
) -> Result<(TcpStream, Vec<u8>), BoxedStream> {
    match try_unwrap_direct_copy_stream_with_prefix(stream) {
        Ok((inner, mut prefix)) => match try_into_tcp_stream_with_prefix(inner) {
            Ok((tcp, mut inner_prefix)) => {
                prefix.append(&mut inner_prefix);
                Ok((tcp, prefix))
            }
            Err(inner) => Err(Box::new(PrependedStream::new(inner, prefix))),
        },
        // A raw-TCP Vision stream has no outer framing to remove; the explicit
        // Vision call site is still allowed to recover it directly.
        Err(stream) => try_into_tcp_stream_with_prefix(stream),
    }
}

#[cfg(target_os = "linux")]
fn boxed_stream_is_tcp_like(stream: &BoxedStream) -> bool {
    AsyncReadWrite::as_any(&**stream).is::<TcpStream>()
        || AsyncReadWrite::as_any(&**stream).is::<PrependedStream<TcpStream>>()
        || AsyncReadWrite::as_any(&**stream).is::<PooledStream<TcpStream>>()
        || AsyncReadWrite::as_any(&**stream).is::<PrependedStream<BoxedStream>>()
        || AsyncReadWrite::as_any(&**stream)
            .downcast_ref::<DirectCopyStream>()
            .is_some_and(DirectCopyStream::is_ready)
}

/// Recover a Vision wrapper from a boxed stream for relay infrastructure.
pub fn try_into_vision_stream(
    stream: BoxedStream,
) -> Result<VisionStream<BoxedStream>, BoxedStream> {
    if AsyncReadWrite::as_any(&*stream).is::<VisionStream<BoxedStream>>() {
        let any = stream.into_any();
        let vision = any
            .downcast::<VisionStream<BoxedStream>>()
            .expect("stream type checked as VisionStream<BoxedStream> before downcast");
        return Ok(*vision);
    }

    if AsyncReadWrite::as_any(&*stream).is::<PrependedStream<BoxedStream>>() {
        let any = stream.into_any();
        let prepended = any
            .downcast::<PrependedStream<BoxedStream>>()
            .expect("stream type checked as PrependedStream<BoxedStream> before downcast");
        let (inner, prefix) = prepended.into_parts();
        return match try_into_vision_stream(inner) {
            Ok(mut vision) => {
                vision.prepend_plaintext(prefix);
                Ok(vision)
            }
            Err(inner) => Err(Box::new(PrependedStream::new(inner, prefix))),
        };
    }

    Err(stream)
}

/// A bidirectional link: separate read and write halves of a stream.
///
/// Used by the dispatcher when it needs to relay bytes between two connections
/// simultaneously. For example: read from the inbound connection, write to the
/// outbound connection — and at the same time read from the outbound connection
/// and write to the inbound connection.
///
/// # Why not just use `BoxedStream` directly?
///
/// Some relay and adapter paths need independent read and write handles for
/// the same stream. Creating a `Link` by splitting a stream is the clean way
/// to get those two handles.
pub struct Link {
    /// The reading half: bytes coming from the remote end.
    pub reader: Box<dyn AsyncRead + Send + Unpin + 'static>,
    /// The writing half: bytes going to the remote end.
    pub writer: Box<dyn AsyncWrite + Send + Unpin + 'static>,
}

impl Link {
    /// Split a `BoxedStream` into its read and write halves.
    ///
    /// After calling this, you can pass `reader` and `writer` to separate
    /// async tasks. The underlying stream is shared safely via tokio's split
    /// mechanism.
    pub fn from_stream(stream: BoxedStream) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: Box::new(r),
            writer: Box::new(w),
        }
    }
}

/// A stream that prepends a fixed buffer before passing through to the inner stream.
///
/// # Why is this needed?
///
/// REALITY (and similar protocols) need to peek at the first bytes of a
/// connection to decide whether the client is authentic. They read the TLS
/// record header and ClientHello from the TCP socket — but then need to hand
/// the *entire* stream (including those already-read bytes) to rustls or a
/// fallback backend.
///
/// `PrependedStream` solves this by holding the already-read bytes in a buffer.
/// When `AsyncRead` is polled, it returns bytes from the buffer first, then
/// falls through to the underlying stream once the buffer is exhausted.
pub struct PrependedStream<S> {
    /// Bytes that were already read and need to be re-served before the inner stream.
    prefix: Vec<u8>,
    /// How many bytes of the prefix have already been returned to the caller.
    prefix_pos: usize,
    /// The underlying stream. Once `prefix` is exhausted, reads go here.
    inner: S,
}

impl<S> PrependedStream<S> {
    /// Create a new `PrependedStream` that will yield `prefix` bytes first,
    /// followed by everything from `inner`.
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            prefix_pos: 0,
            inner,
        }
    }

    /// Consume the stream and return the unread prefix bytes plus the inner stream.
    pub fn into_parts(self) -> (S, Vec<u8>) {
        let unread = if self.prefix_pos >= self.prefix.len() {
            Vec::new()
        } else {
            self.prefix[self.prefix_pos..].to_vec()
        };
        (self.inner, unread)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrependedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // If there are still prefix bytes to return, copy them into buf first.
        if self.prefix_pos < self.prefix.len() {
            let remaining = &self.prefix[self.prefix_pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.prefix_pos += n;
            if self.prefix_pos >= self.prefix.len() {
                // Free the prefix allocation; it is no longer needed.
                self.prefix = Vec::new();
                self.prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        // Prefix exhausted — delegate to the inner stream.
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrependedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Writes always go directly to the inner stream — the prefix only
        // affects reading.
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Combines separate read and write halves into a single bidirectional stream.
///
/// QUIC gives separate `RecvStream` and `SendStream` halves. This adapter
/// merges them so they satisfy `AsyncRead + AsyncWrite` together — the
/// interface every protocol and outbound handler expects.
///
/// # Usage
///
/// ```rust
/// use blackwire_common::{BoxedStream, ReunionStream};
/// use tokio::io::{duplex, split};
///
/// let (stream_a, _stream_b) = duplex(1024);
/// let (recv, send) = split(stream_a);
/// let stream: BoxedStream = Box::new(ReunionStream::new(recv, send));
/// drop(stream);
/// ```
pub struct ReunionStream<R, W> {
    /// The reading half of the stream (bytes from the remote end).
    read: R,
    /// The writing half of the stream (bytes going to the remote end).
    write: W,
}

impl<R, W> ReunionStream<R, W> {
    /// Create a new `ReunionStream` from separate read and write halves.
    pub fn new(read: R, write: W) -> Self {
        Self { read, write }
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncRead for ReunionStream<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncWrite for ReunionStream<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct ReadyDirectStream {
        inner: std::io::Cursor<Vec<u8>>,
        prefix: Vec<u8>,
    }

    impl AsyncRead for ReadyDirectStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ReadyDirectStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl DirectCopyUnwrap for ReadyDirectStream {
        fn direct_copy_ready(&self) -> bool {
            true
        }

        fn try_unwrap_direct(
            self: Box<Self>,
        ) -> Result<(BoxedStream, Vec<u8>), Box<dyn DirectCopyUnwrap>> {
            let this = *self;
            Ok((Box::new(this.inner), this.prefix))
        }
    }

    struct PartialPendingWriter {
        calls: usize,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for PartialPendingWriter {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for PartialPendingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.calls += 1;
            if self.calls == 1 {
                self.written.lock().unwrap().push(buf[0]);
                Poll::Ready(Ok(1))
            } else if self.calls == 2 {
                Poll::Pending
            } else {
                self.written.lock().unwrap().extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    // Checks that PrependedStream returns the prefix bytes first, then the
    // bytes from the inner stream.
    #[tokio::test]
    async fn prepended_stream_prefix_then_inner() {
        // We use a cursor as a simple in-memory reader instead:
        let inner = std::io::Cursor::new(b"world".to_vec());
        let mut stream = PrependedStream::new(inner, b"hello ".to_vec());

        let mut out = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut out)
            .await
            .unwrap();

        assert_eq!(out, b"hello world");
    }

    // Checks that PrependedStream with an empty prefix behaves like the
    // inner stream directly.
    #[tokio::test]
    async fn prepended_stream_empty_prefix() {
        let inner = std::io::Cursor::new(b"data".to_vec());
        let mut stream = PrependedStream::new(inner, vec![]);

        let mut out = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut out)
            .await
            .unwrap();

        assert_eq!(out, b"data");
    }

    #[tokio::test]
    async fn explicit_direct_unwrap_preserves_nested_prefix_order() {
        let direct = DirectCopyStream::new(ReadyDirectStream {
            inner: std::io::Cursor::new(b"raw".to_vec()),
            prefix: b"inner-".to_vec(),
        });
        let stream = Box::new(PrependedStream::new(
            Box::new(direct) as BoxedStream,
            b"outer-".to_vec(),
        )) as BoxedStream;

        let (mut inner, prefix) = match try_unwrap_direct_copy_stream_with_prefix(stream) {
            Ok(parts) => parts,
            Err(_) => panic!("explicit direct-copy unwrap should succeed"),
        };
        assert_eq!(prefix, b"outer-inner-");
        let mut raw = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut inner, &mut raw)
            .await
            .unwrap();
        assert_eq!(raw, b"raw");
    }

    #[tokio::test]
    async fn vision_recovery_preserves_sniffed_plaintext_and_direct_transition() {
        let uuid = [0x2au8; 16];
        let (mut peer, transport) = tokio::io::duplex(4096);
        let transport = Box::new(transport) as BoxedStream;
        let vision = VisionStream::new_server_inbound(transport, uuid);
        let stream = Box::new(PrependedStream::new(
            Box::new(vision) as BoxedStream,
            b"sniffed".to_vec(),
        )) as BoxedStream;

        let mut vision = match try_into_vision_stream(stream) {
            Ok(vision) => vision,
            Err(_) => panic!("Vision stream should be recoverable through sniff replay"),
        };

        let mut replay = [0u8; 7];
        vision.read_exact(&mut replay).await.unwrap();
        assert_eq!(&replay, b"sniffed");

        let mut direct_frame = uuid.to_vec();
        direct_frame.extend_from_slice(&[
            VISION_COMMAND_PADDING_DIRECT as u8,
            0,
            3,
            0,
            0,
            b'r',
            b'a',
            b'w',
        ]);
        peer.write_all(&direct_frame).await.unwrap();

        let mut content = [0u8; 3];
        vision.read_exact(&mut content).await.unwrap();
        assert_eq!(&content, b"raw");
        assert!(vision.needs_server_direct_handoff());
        vision.complete_server_direct_handoff().await.unwrap();
        let mut downlink_direct = [0u8; 21];
        peer.read_exact(&mut downlink_direct).await.unwrap();
        assert_eq!(&downlink_direct[..16], &uuid);
        assert_eq!(downlink_direct[16], VISION_COMMAND_PADDING_DIRECT as u8);
        assert_eq!(&downlink_direct[17..], &[0, 0, 0, 0]);
        assert!(vision.is_direct_copy_ready());
    }

    #[tokio::test]
    async fn vision_drains_transition_plaintext_before_raw_direct_bytes() {
        let uuid = [0x3bu8; 16];
        let (mut peer, transport) = tokio::io::duplex(4096);
        let mut vision = VisionStream::new_server_inbound(transport, uuid);

        let mut direct_frame = uuid.to_vec();
        direct_frame.extend_from_slice(&[
            VISION_COMMAND_PADDING_DIRECT as u8,
            0,
            6,
            0,
            0,
            b'c',
            b'a',
            b'c',
            b'h',
            b'e',
            b'd',
        ]);
        peer.write_all(&direct_frame).await.unwrap();

        let mut first = [0u8; 2];
        vision.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"ca");

        // These raw bytes arrive after the direct transition. Cached frame
        // plaintext must still be returned before them.
        peer.write_all(b"raw").await.unwrap();
        let mut remainder = [0u8; 4];
        vision.read_exact(&mut remainder).await.unwrap();
        assert_eq!(&remainder, b"ched");
        assert!(vision.needs_server_direct_handoff());
        vision.complete_server_direct_handoff().await.unwrap();
        assert!(vision.is_direct_copy_ready());

        let mut raw = [0u8; 3];
        vision.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn generic_tcp_recovery_never_triggers_direct_unwrap() {
        let stream = Box::new(DirectCopyStream::new(ReadyDirectStream {
            inner: std::io::Cursor::new(b"raw".to_vec()),
            prefix: Vec::new(),
        })) as BoxedStream;

        let returned = match try_into_tcp_stream_with_prefix(stream) {
            Ok(_) => panic!("generic recovery must not unwrap protocol framing"),
            Err(stream) => stream,
        };
        assert!(AsyncReadWrite::as_any(&*returned).is::<DirectCopyStream>());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn boxed_prepended_stream_is_tcp_like() {
        let direct = DirectCopyStream::new(ReadyDirectStream {
            inner: std::io::Cursor::new(b"raw".to_vec()),
            prefix: Vec::new(),
        });
        let stream = Box::new(PrependedStream::new(
            Box::new(direct) as BoxedStream,
            Vec::new(),
        )) as BoxedStream;

        assert!(boxed_stream_is_tcp_like(&stream));
    }

    #[test]
    fn vision_passthrough_without_header() {
        let mut st = VisionUnpaddingState::new();
        let uuid = [0u8; 16];
        let mut out = Vec::new();
        let direct = st.feed(&uuid, b"hello world, this is raw", &mut out);
        assert_eq!(out, b"hello world, this is raw");
        assert!(!direct);
    }

    #[test]
    fn vision_switches_to_direct_copy_after_direct_command() {
        let uuid = [7u8; 16];
        let mut frame = uuid.to_vec();
        frame.extend_from_slice(&[
            VISION_COMMAND_PADDING_DIRECT as u8,
            0,
            3,
            0,
            0,
            b'a',
            b'b',
            b'c',
        ]);
        frame.extend_from_slice(b"tail");

        let mut st = VisionUnpaddingState::new();
        let mut out = Vec::new();
        let direct = st.feed(&uuid, &frame, &mut out);
        assert_eq!(out, b"abctail");
        assert!(direct);
    }

    #[test]
    fn vision_buffers_fragmented_initial_frame() {
        let uuid = [4u8; 16];
        let mut frame = uuid.to_vec();
        frame.extend_from_slice(&[
            VISION_COMMAND_PADDING_END as u8,
            0,
            3,
            0,
            0,
            b'a',
            b'b',
            b'c',
        ]);

        let mut st = VisionUnpaddingState::new();
        let mut out = Vec::new();
        let direct = st.feed(&uuid, &frame[..10], &mut out);
        assert!(out.is_empty());
        assert!(!direct);

        let direct = st.feed(&uuid, &frame[10..], &mut out);
        assert_eq!(out, b"abc");
        assert!(!direct);
    }

    #[test]
    fn vision_end_command_leaves_following_bytes_raw() {
        let uuid = [5u8; 16];
        let mut frame = uuid.to_vec();
        frame.extend_from_slice(&[
            VISION_COMMAND_PADDING_END as u8,
            0,
            3,
            0,
            0,
            b'a',
            b'b',
            b'c',
        ]);

        let mut st = VisionUnpaddingState::new();
        let mut out = Vec::new();
        let direct = st.feed(&uuid, &frame, &mut out);
        assert_eq!(out, b"abc");
        assert!(!direct);

        let direct = st.feed(&uuid, b"raw", &mut out);
        assert_eq!(out, b"abcraw");
        assert!(!direct);
    }

    #[test]
    fn vision_pending_write_does_not_duplicate_frame() {
        let uuid = [6u8; 16];
        let written = Arc::new(Mutex::new(Vec::new()));
        let inner = PartialPendingWriter {
            calls: 0,
            written: Arc::clone(&written),
        };
        let mut stream = VisionStream::new(inner, uuid);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        let first = Pin::new(&mut stream).poll_write(&mut cx, b"abc");
        assert!(matches!(first, Poll::Pending));

        let second = Pin::new(&mut stream).poll_write(&mut cx, b"abc");
        assert!(matches!(second, Poll::Ready(Ok(3))));

        let bytes = written.lock().unwrap();
        assert_eq!(&bytes[..16], &uuid);
        assert_eq!(&bytes[21..], b"abc");
        assert_eq!(bytes.len(), 24);
    }

    #[test]
    fn vision_lower_state_tracks_direct_copy_readiness() {
        let uuid = [9u8; 16];
        let stream = VisionStream::new(std::io::Cursor::new(Vec::<u8>::new()), uuid);
        assert_eq!(stream.lower_state(), LowerState::NotYet);
    }

    #[test]
    fn vision_detects_complete_tls_records() {
        let tls_record = [
            0x17, 0x03, 0x03, 0x00, 0x03, b'a', b'b', b'c', 0x17, 0x03, 0x03, 0x00, 0x01, b'z',
        ];
        assert!(looks_like_tls_application_data(&tls_record));
        assert!(is_complete_tls_record(&tls_record));
        assert!(!is_complete_tls_record(&tls_record[..tls_record.len() - 1]));
    }
}
