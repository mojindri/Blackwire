//! VMess data channel stream — VMess chunked body framing.
//!
//! Chunk wire format (each direction independently):
//! ```text
//! size(2) | encrypted_or_plain_payload(size)
//! ```
//! Size is either plain big-endian or SHAKE-masked when ChunkMasking is set.
//! AEAD payload nonces use `counter_be_u16 || iv[2..12]` and increment once
//! per payload, matching Xray's VMess body reader/writer.
//!
//! # How it works
//!
//! Each write call becomes one framed chunk: a 2-byte size plus encrypted body.
//! Each read call buffers raw bytes, peels full chunks, decrypts them, and gives
//! plain payload bytes to callers.
//!
//! # Why
//!
//! VMess body framing keeps packet boundaries explicit and supports optional
//! size masking and global padding to reduce metadata leakage.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, BytesMut};
use md5::{Digest as Md5Digest, Md5};
use rand::RngExt;
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use blackwire_common::aead::{AeadAlgorithm, AeadKey, TAG_LEN};
use blackwire_common::{BoxedStream, BufferPool};

use super::codec::Security;
use super::kdf::kdf;

const MAX_CHUNK_SIZE: usize = 16 * 1024;
const READ_CHUNK_SIZE: usize = 64 * 1024;
/// VMess request option bit that enables SHAKE-based chunk size masking.
pub const REQUEST_OPTION_CHUNK_MASKING: u8 = 0x04;
/// VMess request option bit that enables random global padding bytes per chunk.
pub const REQUEST_OPTION_GLOBAL_PADDING: u8 = 0x08;
/// VMess request option bit that AEAD-authenticates body chunk lengths.
pub const REQUEST_OPTION_AUTHENTICATED_LENGTH: u8 = 0x10;

fn vmess_buffer_pool() -> &'static Arc<BufferPool> {
    static POOL: OnceLock<Arc<BufferPool>> = OnceLock::new();
    POOL.get_or_init(BufferPool::new)
}

fn chunk_nonce(counter: u16, iv: &[u8; 16]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..2].copy_from_slice(&counter.to_be_bytes());
    nonce[2..12].copy_from_slice(&iv[2..12]);
    nonce
}

enum BodyCipher {
    Aead(AeadKey),
    None,
}

impl BodyCipher {
    fn new(security: Security, key: &[u8; 16]) -> Self {
        match security {
            Security::Aes128Gcm => Self::Aead(
                AeadKey::new(AeadAlgorithm::Aes128Gcm, key).expect("16-byte AES-128 key"),
            ),
            Security::ChaCha20Poly1305 => Self::Aead(
                AeadKey::new(AeadAlgorithm::ChaCha20Poly1305, &chacha_key(key))
                    .expect("32-byte ChaCha20 key"),
            ),
            Security::None => Self::None,
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::Aead(_) => TAG_LEN,
            Self::None => 0,
        }
    }

    fn encrypt_append(&self, nonce: &[u8; 12], dst: &mut BytesMut, data: &[u8]) -> Result<(), ()> {
        match self {
            Self::Aead(cipher) => {
                let start = dst.len();
                dst.extend_from_slice(data);
                let tag = cipher.seal_detached(nonce, &[], &mut dst[start..]);
                dst.extend_from_slice(&tag);
                Ok(())
            }
            Self::None => {
                dst.extend_from_slice(data);
                Ok(())
            }
        }
    }

    /// Decrypt ciphertext in place (buffer holds ciphertext || tag on input).
    fn decrypt_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> Result<(), ()> {
        match self {
            Self::Aead(cipher) => {
                let plain_len = cipher.open_combined(nonce, &[], buf).map_err(|_| ())?;
                buf.truncate(plain_len);
                Ok(())
            }
            Self::None => Ok(()),
        }
    }

    /// Decrypt ciphertext in place and return the plaintext length.
    fn decrypt_combined(&self, nonce: &[u8; 12], buf: &mut [u8]) -> Result<usize, ()> {
        match self {
            Self::Aead(cipher) => cipher.open_combined(nonce, &[], buf).map_err(|_| ()),
            Self::None => Ok(buf.len()),
        }
    }
}

fn chacha_key(key: &[u8; 16]) -> [u8; 32] {
    let first = Md5::digest(key);
    let second = Md5::digest(first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

struct SizeMask {
    reader: Box<dyn XofReader + Send + Sync>,
}

impl SizeMask {
    fn new(iv: &[u8; 16]) -> Self {
        let mut shake = Shake128::default();
        shake.update(iv);
        Self {
            reader: Box::new(shake.finalize_xof()),
        }
    }

    fn next(&mut self) -> u16 {
        let mut buf = [0u8; 2];
        self.reader.read(&mut buf);
        u16::from_be_bytes(buf)
    }
}

/// VMess AEAD chunk stream with independent read and write ciphers.
///
/// - `new()`: same key/iv both directions (blackwire ↔ blackwire)
/// - `new_bidir()`: separate keys — use this when one peer is xray/sing-box
pub struct VmessStream {
    inner: BoxedStream,
    datagram_mode: bool,
    read_datagrams: u32,
    write_datagrams: u32,

    read_cipher: BodyCipher,
    read_iv: [u8; 16],
    read_counter: u16,
    read_size_cipher: Option<BodyCipher>,
    read_size_iv: [u8; 16],
    read_size_counter: u16,
    read_size_mask: Option<SizeMask>,
    read_global_padding: bool,
    read_raw_buf: BytesMut,
    /// Reused AEAD decrypt buffer. After a successful chunk decrypt it holds the
    /// plaintext, drained out to callers via `read_scratch_pos` — no per-chunk Vec.
    decrypt_scratch: Vec<u8>,
    /// Read cursor into `decrypt_scratch`: bytes before it have been delivered.
    read_scratch_pos: usize,
    /// Decoded (size, padding_len) from a previous partial read of the chunk header.
    /// Prevents re-advancing the SizeMask when the chunk body has not yet arrived.
    read_pending: Option<(usize, usize)>,

    write_cipher: BodyCipher,
    write_iv: [u8; 16],
    write_counter: u16,
    write_size_cipher: Option<BodyCipher>,
    write_size_iv: [u8; 16],
    write_size_counter: u16,
    write_size_mask: Option<SizeMask>,
    write_global_padding: bool,
    write_buf: BytesMut,
}

impl VmessStream {
    /// Same key/iv for both directions (internal blackwire use).
    pub fn new(inner: BoxedStream, key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self::new_bidir(inner, key, iv, key, iv, Security::Aes128Gcm, 0)
    }

    /// Separate keys for each direction.
    ///
    /// - Server inbound: `read_key = request_key`, `write_key = response_key`
    /// - Client outbound: `read_key = response_key`, `write_key = request_key`
    pub fn new_bidir(
        inner: BoxedStream,
        read_key: &[u8; 16],
        read_iv: &[u8; 16],
        write_key: &[u8; 16],
        write_iv: &[u8; 16],
        security: Security,
        options: u8,
    ) -> Self {
        Self::new_bidir_with_auth_len_base(
            inner, read_key, read_iv, write_key, write_iv, read_key, read_iv, security, options,
        )
    }

    /// Separate keys with an explicit authenticated-length base.
    ///
    /// VMess authenticated length always derives from the request body key/IV,
    /// even for response chunks. Server inbound callers pass the read key/IV;
    /// client outbound callers pass the write key/IV.
    #[allow(clippy::too_many_arguments)]
    pub fn new_bidir_with_auth_len_base(
        inner: BoxedStream,
        read_key: &[u8; 16],
        read_iv: &[u8; 16],
        write_key: &[u8; 16],
        write_iv: &[u8; 16],
        auth_len_key_base: &[u8; 16],
        auth_len_iv_base: &[u8; 16],
        security: Security,
        options: u8,
    ) -> Self {
        let chunk_masking = options & REQUEST_OPTION_CHUNK_MASKING != 0;
        let authenticated_length = options & REQUEST_OPTION_AUTHENTICATED_LENGTH != 0;
        let auth_len_key = kdf(auth_len_key_base, &[b"auth_len"]);
        let size_cipher = || {
            (authenticated_length && security != Security::None)
                .then(|| BodyCipher::new(security, &auth_len_key))
        };
        Self {
            inner,
            datagram_mode: false,
            read_datagrams: 0,
            write_datagrams: 0,
            read_cipher: BodyCipher::new(security, read_key),
            read_iv: *read_iv,
            read_counter: 0,
            read_size_cipher: size_cipher(),
            read_size_iv: *auth_len_iv_base,
            read_size_counter: 0,
            read_size_mask: chunk_masking.then(|| SizeMask::new(read_iv)),
            read_global_padding: options & REQUEST_OPTION_GLOBAL_PADDING != 0,
            read_raw_buf: vmess_buffer_pool().acquire(MAX_CHUNK_SIZE + 256),
            decrypt_scratch: Vec::with_capacity(MAX_CHUNK_SIZE + 32),
            read_scratch_pos: 0,
            read_pending: None,
            write_cipher: BodyCipher::new(security, write_key),
            write_iv: *write_iv,
            write_counter: 0,
            write_size_cipher: size_cipher(),
            write_size_iv: *auth_len_iv_base,
            write_size_counter: 0,
            write_size_mask: chunk_masking.then(|| SizeMask::new(write_iv)),
            write_global_padding: options & REQUEST_OPTION_GLOBAL_PADDING != 0,
            write_buf: vmess_buffer_pool().acquire(MAX_CHUNK_SIZE + 256),
        }
    }

    /// Preserve complete UDP chunks and detect truncated records. Never mix this
    /// mode with reads using small byte-stream buffers.
    pub fn into_datagram_mode(mut self) -> Self {
        self.datagram_mode = true;
        self
    }

    /// Keep each packet within Xray's 2048-byte body buffer, including framing.
    pub fn max_datagram_payload(&self) -> usize {
        2048 - 2
            - self.write_cipher.overhead()
            - self.write_size_cipher.as_ref().map_or(0, |c| c.overhead())
            - if self.write_global_padding { 63 } else { 0 }
    }

    fn next_read_padding_len(&mut self) -> usize {
        if !self.read_global_padding {
            return 0;
        }
        self.read_size_mask
            .as_mut()
            .map(|mask| (mask.next() % 64) as usize)
            .unwrap_or(0)
    }

    fn next_write_padding_len(&mut self) -> usize {
        if !self.write_global_padding {
            return 0;
        }
        self.write_size_mask
            .as_mut()
            .map(|mask| (mask.next() % 64) as usize)
            .unwrap_or(0)
    }

    fn size_field_len(&self) -> usize {
        self.read_size_cipher
            .as_ref()
            .map(|cipher| 2 + cipher.overhead())
            .unwrap_or(2)
    }

    fn decode_size(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(cipher) = &self.read_size_cipher {
            let nonce = chunk_nonce(self.read_size_counter, &self.read_size_iv);
            let mut buf = [0u8; 2 + TAG_LEN];
            if bytes.len() > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess: authenticated length field too large",
                ));
            }
            buf[..bytes.len()].copy_from_slice(bytes);
            let plain_len = cipher
                .decrypt_combined(&nonce, &mut buf[..bytes.len()])
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess: authenticated length decryption failed",
                    )
                })?;
            if plain_len != 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess: authenticated length plaintext has invalid size",
                ));
            }
            self.read_size_counter = self.read_size_counter.wrapping_add(1);
            return Ok(u16::from_be_bytes([buf[0], buf[1]]) as usize + cipher.overhead());
        }

        let encoded = u16::from_be_bytes([bytes[0], bytes[1]]);
        let decoded = match &mut self.read_size_mask {
            Some(mask) => encoded ^ mask.next(),
            None => encoded,
        };
        Ok(decoded as usize)
    }

    fn append_size(&mut self, dst: &mut BytesMut, size: usize) -> io::Result<()> {
        let size = u16::try_from(size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess: body chunk too large for u16 length",
            )
        })?;
        if let Some(cipher) = &self.write_size_cipher {
            let overhead = u16::try_from(cipher.overhead()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess: authenticated length overhead too large",
                )
            })?;
            let plain_size = size.checked_sub(overhead).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess: authenticated body chunk too small",
                )
            })?;
            let plain = plain_size.to_be_bytes();
            let nonce = chunk_nonce(self.write_size_counter, &self.write_size_iv);
            cipher.encrypt_append(&nonce, dst, &plain).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess: authenticated length encrypt failed",
                )
            })?;
            self.write_size_counter = self.write_size_counter.wrapping_add(1);
            return Ok(());
        }

        let mut encoded = size;
        if let Some(mask) = &mut self.write_size_mask {
            encoded ^= mask.next();
        }
        dst.put_slice(&encoded.to_be_bytes());
        Ok(())
    }

    /// Decrypt one full chunk from `src` into `decrypt_scratch`, resetting the read
    /// cursor. Returns `Some(Ok(()))` when a chunk was decoded (plaintext in
    /// `decrypt_scratch`, possibly empty to signal EOF), `None` when more bytes are
    /// needed, or `Some(Err(..))` on a protocol/crypto error.
    fn try_decrypt_chunk(&mut self, src: &mut BytesMut) -> Option<Result<(), io::Error>> {
        // Re-use a previously decoded header if the chunk body was incomplete last call.
        // This prevents the SizeMask from being advanced a second time for the same chunk,
        // matching Xray's ShakeSizeParser caching approach (body.go sizeParser interface).
        let (size, padding_len) = if let Some(pending) = self.read_pending.take() {
            pending
        } else {
            let size_field_len = self.size_field_len();
            if src.len() < size_field_len {
                return None;
            }
            let padding_len = self.next_read_padding_len();
            let size = match self.decode_size(&src[..size_field_len]) {
                Ok(size) => size,
                Err(e) => return Some(Err(e)),
            };
            (size, padding_len)
        };

        if self.datagram_mode && self.read_datagrams >= 65536 {
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess UDP nonce exhausted",
            )));
        }
        let overhead = self.read_cipher.overhead();

        if size < overhead + padding_len {
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess: body chunk size smaller than authentication tag",
            )));
        }

        let size_field_len = self.size_field_len();
        let total = size_field_len + size;
        if src.len() < total {
            // Body has not arrived yet. Cache the decoded header so the mask is
            // not re-advanced on the next poll. Return None to wait for more data.
            self.read_pending = Some((size, padding_len));
            return None;
        }

        let _ = src.split_to(size_field_len);
        let data_ct = src.split_to(size - padding_len);
        if padding_len > 0 {
            let _ = src.split_to(padding_len);
        }
        let data_nonce = chunk_nonce(self.read_counter, &self.read_iv);

        self.decrypt_scratch.clear();
        self.decrypt_scratch.extend_from_slice(&data_ct);
        if self
            .read_cipher
            .decrypt_in_place(&data_nonce, &mut self.decrypt_scratch)
            .is_err()
        {
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess: data chunk decryption failed",
            )));
        }
        self.read_counter = self.read_counter.wrapping_add(1);
        if self.datagram_mode {
            self.read_datagrams += 1;
        }

        // Plaintext now lives in decrypt_scratch; reset the read cursor. An empty
        // plaintext signals EOF (matches Xray body reader) and is surfaced by the
        // caller checking whether the scratch is empty.
        self.read_scratch_pos = 0;
        Some(Ok(()))
    }

    fn append_encrypted_chunk(&mut self, dst: &mut BytesMut, data: &[u8]) -> io::Result<()> {
        if self.datagram_mode
            && (data.is_empty()
                || data.len() > self.max_datagram_payload()
                || self.write_datagrams >= 65536)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess UDP empty/oversized packet or exhausted nonce",
            ));
        }
        let nonce_arr = chunk_nonce(self.write_counter, &self.write_iv);
        let padding_len = self.next_write_padding_len();
        let size = data.len() + self.write_cipher.overhead() + padding_len;
        dst.reserve(
            2 + self
                .write_size_cipher
                .as_ref()
                .map(|cipher| cipher.overhead())
                .unwrap_or(0)
                + data.len()
                + self.write_cipher.overhead()
                + padding_len,
        );
        self.append_size(dst, size)?;
        self.write_cipher
            .encrypt_append(&nonce_arr, dst, data)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess: body chunk encrypt failed",
                )
            })?;
        self.write_counter = self.write_counter.wrapping_add(1);
        if self.datagram_mode {
            self.write_datagrams += 1;
        }
        if padding_len > 0 {
            let start = dst.len();
            dst.resize(start + padding_len, 0);
            rand::rng().fill(&mut dst[start..]);
        }
        Ok(())
    }
}

impl Drop for VmessStream {
    fn drop(&mut self) {
        vmess_buffer_pool().release(std::mem::take(&mut self.read_raw_buf));
        vmess_buffer_pool().release(std::mem::take(&mut self.write_buf));
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // Deliver any not-yet-consumed plaintext from the decrypt scratch.
            if self.read_scratch_pos < self.decrypt_scratch.len() {
                let me = self.as_mut().get_mut();
                let avail = &me.decrypt_scratch[me.read_scratch_pos..];
                if me.datagram_mode && avail.len() > buf.remaining() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "VMess UDP receive buffer too small",
                    )));
                }
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                me.read_scratch_pos += n;
                return Poll::Ready(Ok(()));
            }

            // Consume any fully-buffered ciphertext before polling the socket.
            let mut raw = std::mem::take(&mut self.read_raw_buf);
            match self.try_decrypt_chunk(&mut raw) {
                Some(Ok(())) => {
                    self.read_raw_buf = raw;
                    if self.decrypt_scratch.is_empty() {
                        return Poll::Ready(Ok(())); // empty plaintext = EOF
                    }
                    continue; // loop back to deliver the decoded plaintext
                }
                Some(Err(e)) => {
                    self.read_raw_buf = raw;
                    return Poll::Ready(Err(e));
                }
                None => {
                    self.read_raw_buf = raw;
                }
            }

            // Read more ciphertext directly into read_raw_buf's spare capacity,
            // avoiding a large temporary buffer on the async poll stack.
            let me = self.as_mut().get_mut();
            me.read_raw_buf.reserve(READ_CHUNK_SIZE);
            let filled = {
                let dst = me.read_raw_buf.spare_capacity_mut();
                let mut tmp_buf = ReadBuf::uninit(dst);
                match Pin::new(me.inner.as_mut()).poll_read(cx, &mut tmp_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => tmp_buf.filled().len(),
                }
            };
            if filled == 0 {
                if me.datagram_mode && (!me.read_raw_buf.is_empty() || me.read_pending.is_some()) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated VMess UDP chunk",
                    )));
                }
                return Poll::Ready(Ok(()));
            }
            // SAFETY: poll_read initialized `filled` bytes in the spare capacity.
            unsafe { me.read_raw_buf.advance_mut(filled) };

            let mut raw = std::mem::take(&mut self.read_raw_buf);
            match self.try_decrypt_chunk(&mut raw) {
                Some(Ok(())) => {
                    self.read_raw_buf = raw;
                    if self.decrypt_scratch.is_empty() {
                        return Poll::Ready(Ok(())); // empty plaintext = EOF
                    }
                    // Loop back to deliver. Any remaining ciphertext stays buffered.
                }
                Some(Err(e)) => {
                    self.read_raw_buf = raw;
                    return Poll::Ready(Err(e));
                }
                None => {
                    self.read_raw_buf = raw;
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // If previous ciphertext is still queued, drain it before accepting more
        // plaintext so we propagate backpressure to callers.
        while !self.write_buf.is_empty() {
            let this = self.as_mut().get_mut();
            match Pin::new(this.inner.as_mut()).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess: inner write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }

        let chunk = &buf[..buf.len().min(MAX_CHUNK_SIZE)];
        let mut staged = std::mem::take(&mut self.write_buf);
        let result = self.append_encrypted_chunk(&mut staged, chunk);
        self.write_buf = staged;
        if let Err(e) = result {
            return Poll::Ready(Err(e));
        }

        // Opportunistically drain newly-buffered ciphertext too.
        while !self.write_buf.is_empty() {
            let this = self.as_mut().get_mut();
            match Pin::new(this.inner.as_mut()).poll_write(cx, &this.write_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess: inner write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Split field borrows: borrow `inner` mutably and `write_buf` immutably at the
        // same time. Using get_mut() is safe because VmessStream: Unpin.
        while !self.write_buf.is_empty() {
            let this = self.as_mut().get_mut();
            match Pin::new(this.inner.as_mut()).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess: inner write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn udp_stops_before_reusing_body_nonce() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, mut peer) = tokio::io::duplex(1024);
        let key = [0x11; 16];
        let iv = [0x22; 16];
        let mut stream = super::VmessStream::new(Box::new(client), &key, &iv).into_datagram_mode();
        stream.write_counter = u16::MAX;
        stream.write_datagrams = 65535;
        stream.write_all(b"last").await.unwrap();
        stream.flush().await.unwrap();
        let mut wire = [0; 22];
        peer.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire[..2], &[0, 20]);
        let cipher = super::BodyCipher::new(super::Security::Aes128Gcm, &key);
        let mut payload = wire[2..].to_vec();
        cipher
            .decrypt_in_place(&super::chunk_nonce(u16::MAX, &iv), &mut payload)
            .unwrap();
        assert_eq!(payload, b"last");
        assert!(stream.write_all(b"must fail").await.is_err());
        stream.read_counter = u16::MAX;
        stream.read_datagrams = 65535;
        peer.write_all(&wire).await.unwrap();
        let mut packet = [0; 65535];
        assert_eq!(stream.read(&mut packet).await.unwrap(), 4);
        peer.write_all(&wire).await.unwrap();
        assert!(stream.read(&mut packet).await.is_err());
    }

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_key_iv() -> ([u8; 16], [u8; 16]) {
        ([0x42u8; 16], [0x24u8; 16])
    }

    #[tokio::test]
    async fn encrypt_decrypt_roundtrip() {
        let (key, iv) = test_key_iv();
        let payload = b"hello vmess stream";
        let (client_half, server_half) = tokio::io::duplex(65536);
        let handle = tokio::spawn(async move {
            let mut writer = VmessStream::new(Box::new(client_half), &key, &iv);
            writer.write_all(payload).await.unwrap();
            writer.flush().await.unwrap();
        });
        let mut reader = VmessStream::new(Box::new(server_half), &key, &iv);
        let mut out = vec![0u8; payload.len()];
        reader.read_exact(&mut out).await.unwrap();
        handle.await.unwrap();
        assert_eq!(out, payload);
    }

    #[tokio::test]
    async fn bidir_roundtrip() {
        let req_key = [0x11u8; 16];
        let req_iv = [0x22u8; 16];
        let resp_key = super::super::codec::response_body_key(&req_key);
        let resp_iv = super::super::codec::response_body_iv(&req_iv);
        let payload = b"bidir test payload";

        let (client_half, server_half) = tokio::io::duplex(65536);

        // Client writes with req_key, reads with resp_key
        let handle = tokio::spawn(async move {
            let mut client = VmessStream::new_bidir(
                Box::new(client_half),
                &resp_key,
                &resp_iv,
                &req_key,
                &req_iv,
                Security::Aes128Gcm,
                0,
            );
            client.write_all(payload).await.unwrap();
            client.flush().await.unwrap();
        });

        // Server reads with req_key
        let mut server = VmessStream::new_bidir(
            Box::new(server_half),
            &req_key,
            &req_iv,
            &resp_key,
            &resp_iv,
            Security::Aes128Gcm,
            0,
        );
        let mut out = vec![0u8; payload.len()];
        server.read_exact(&mut out).await.unwrap();
        handle.await.unwrap();
        assert_eq!(out, payload);
    }

    #[tokio::test]
    async fn authenticated_length_roundtrip_uses_request_key_for_both_directions() {
        let req_key = [0x11u8; 16];
        let req_iv = [0x22u8; 16];
        let resp_key = super::super::codec::response_body_key(&req_key);
        let resp_iv = super::super::codec::response_body_iv(&req_iv);
        let options = REQUEST_OPTION_AUTHENTICATED_LENGTH;
        let (client_half, server_half) = tokio::io::duplex(65536);

        let mut client = VmessStream::new_bidir_with_auth_len_base(
            Box::new(client_half),
            &resp_key,
            &resp_iv,
            &req_key,
            &req_iv,
            &req_key,
            &req_iv,
            Security::Aes128Gcm,
            options,
        );
        let mut server = VmessStream::new_bidir_with_auth_len_base(
            Box::new(server_half),
            &req_key,
            &req_iv,
            &resp_key,
            &resp_iv,
            &req_key,
            &req_iv,
            Security::Aes128Gcm,
            options,
        );

        client.write_all(b"query").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0u8; 16];
        let n = server.read(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"query");

        server.write_all(b"answer").await.unwrap();
        server.flush().await.unwrap();
        let n = client.read(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"answer");
    }

    #[test]
    fn authenticated_length_encodes_plain_payload_plus_padding_size() {
        let req_key = [0x11u8; 16];
        let req_iv = [0x22u8; 16];
        let resp_key = super::super::codec::response_body_key(&req_key);
        let resp_iv = super::super::codec::response_body_iv(&req_iv);
        let options = REQUEST_OPTION_AUTHENTICATED_LENGTH;
        let (_client_half, server_half) = tokio::io::duplex(1024);
        let mut stream = VmessStream::new_bidir_with_auth_len_base(
            Box::new(server_half),
            &req_key,
            &req_iv,
            &resp_key,
            &resp_iv,
            &req_key,
            &req_iv,
            Security::Aes128Gcm,
            options,
        );
        let mut encoded = BytesMut::new();

        stream.append_size(&mut encoded, TAG_LEN + 5).unwrap();

        let auth_len_key = kdf(&req_key, &[b"auth_len"]);
        let cipher = BodyCipher::new(Security::Aes128Gcm, &auth_len_key);
        let mut raw = encoded.to_vec();
        cipher
            .decrypt_in_place(&chunk_nonce(0, &req_iv), &mut raw)
            .unwrap();
        assert_eq!(u16::from_be_bytes([raw[0], raw[1]]), 5);

        let mut decoder = VmessStream::new_bidir_with_auth_len_base(
            Box::new(tokio::io::duplex(1024).1),
            &req_key,
            &req_iv,
            &resp_key,
            &resp_iv,
            &req_key,
            &req_iv,
            Security::Aes128Gcm,
            options,
        );
        assert_eq!(decoder.decode_size(&encoded).unwrap(), TAG_LEN + 5);
    }

    #[test]
    fn chunk_nonce_uniqueness() {
        let iv = [0x55u8; 16];
        assert_ne!(chunk_nonce(0, &iv), chunk_nonce(1, &iv));
        assert_eq!(chunk_nonce(42, &iv).len(), 12);
    }
}
