//! SIP022 UDP relay — Shadowsocks-2022 UDP (`2022-blake3-aes-256-gcm`).
//!
//! Wire layout matches [sing-shadowsocks `shadowaead_2022`](https://github.com/SagerNet/sing-shadowsocks):
//! ```text
//! AES-ECB(PSK, session_id_u64be || packet_id_u64be) | AEAD-256-GCM(body)
//! ```
//! Session AEAD key = `blake3::derive_key("shadowsocks 2022 session subkey", psk || session_id[0..8])`.
//! AEAD nonce = decrypted separate header bytes `[4..16]`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::Aes256;
use aes_gcm::{
    aead::{generic_array::GenericArray, Aead, AeadInPlace, Payload},
    Aes256Gcm, KeyInit,
};
use cipher::{BlockDecrypt, BlockEncrypt};
use parking_lot::Mutex;
use rand::RngExt;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

use crate::udp_relay::{routed_worker, Flow, UdpReplySink, FLOW_IDLE, FLOW_QUEUE, MAX_FLOWS};
use blackwire_app::runtime_stats;
use blackwire_app::{context::Context, dispatcher::Dispatcher};
use blackwire_app::{wait_for_user_write_budget, UserBandwidthDirection};
use blackwire_common::{decode_socks5_address, write_socks5_address, Address, ProxyError};
use bytes::Bytes;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

use super::inbound::Ss2022AuthStore;
use super::udp_replay::ReplayWindow;

const TYPE_CLIENT: u8 = 0x00;
const TYPE_SERVER: u8 = 0x01;
const MAX_TIME_DIFF: u64 = 30;
/// Idle lifetime for a per-session upstream socket before it is torn down.
const UDP_SESSION_IDLE: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 4096;
const AEAD_TAG_LEN: usize = 16;
const SEPARATE_HEADER_LEN: usize = 16;

/// Number of packets to receive in one `recvmmsg(2)` call (Linux only).
#[cfg(target_os = "linux")]
const RECV_BATCH: usize = 32;

/// Derive a 32-byte session AEAD key (8-byte session id salt — SIP022 UDP).
fn derive_session_key(psk: &[u8; 32], session_id: &[u8; 8]) -> [u8; 32] {
    let mut material = [0u8; 40];
    material[..32].copy_from_slice(psk);
    material[32..].copy_from_slice(session_id);
    blake3::derive_key("shadowsocks 2022 session subkey", &material)
}

fn block_cipher(psk: &[u8; 32]) -> Aes256 {
    Aes256::new(GenericArray::from_slice(psk))
}

fn decrypt_separate_header(
    psk: &[u8; 32],
    wire: &[u8],
) -> Result<[u8; SEPARATE_HEADER_LEN], ProxyError> {
    if wire.len() < SEPARATE_HEADER_LEN {
        return Err(ProxyError::Protocol("SS2022 UDP packet too short".into()));
    }
    let mut block = GenericArray::clone_from_slice(&wire[..SEPARATE_HEADER_LEN]);
    block_cipher(psk).decrypt_block(&mut block);
    Ok(block.into())
}

fn encrypt_separate_header(
    psk: &[u8; 32],
    plain: &[u8; SEPARATE_HEADER_LEN],
) -> [u8; SEPARATE_HEADER_LEN] {
    let mut block = GenericArray::clone_from_slice(plain);
    block_cipher(psk).encrypt_block(&mut block);
    block.into()
}

fn aead_nonce(header: &[u8; SEPARATE_HEADER_LEN]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n.copy_from_slice(&header[4..16]);
    n
}

fn session_cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new(GenericArray::from_slice(key))
}

struct ServerUdpSession {
    server_session_id: u64,
    client_session_id: u64,
    session_key: [u8; 32],
}

impl ServerUdpSession {
    fn new(psk: &[u8; 32], client_session_id: u64) -> Self {
        let mut rng = rand::rng();
        let mut server_session_id: u64 = rng.random();
        while server_session_id == client_session_id {
            server_session_id = rng.random();
        }
        let mut sid_bytes = [0u8; 8];
        sid_bytes.copy_from_slice(&server_session_id.to_be_bytes());
        let session_key = derive_session_key(psk, &sid_bytes);
        Self {
            server_session_id,
            client_session_id,
            session_key,
        }
    }

    fn cipher(&self) -> Aes256Gcm {
        session_cipher(&self.session_key)
    }
}

/// Replay records survive independently of routed association retirement.
struct SessionEntry {
    client_addr: Arc<Mutex<SocketAddr>>,
    last_used: Arc<Mutex<Instant>>,
    identity: Arc<Mutex<RoutingIdentity>>,
    replay: ReplayWindow,
    flows: HashMap<Address, Flow>,
    replies: Arc<ReplySink>,
}
impl SessionEntry {
    fn new(
        socket: Arc<UdpSocket>,
        psk: [u8; 32],
        id: u64,
        client: SocketAddr,
        user: Option<Arc<str>>,
    ) -> Self {
        let client_addr = Arc::new(Mutex::new(client));
        let last_used = Arc::new(Mutex::new(Instant::now()));
        let identity = Arc::new(Mutex::new(RoutingIdentity {
            source: client,
            user,
        }));
        let replies = Arc::new(ReplySink {
            socket,
            psk,
            session: ServerUdpSession::new(&psk, id),
            next_packet: Mutex::new(Some(0)),
            client_addr: client_addr.clone(),
            activity: last_used.clone(),
            identity: identity.clone(),
        });
        Self {
            client_addr,
            last_used,
            identity,
            replay: ReplayWindow::default(),
            flows: HashMap::new(),
            replies,
        }
    }
    fn expire_flows(&mut self) {
        self.flows.retain(|_, flow| {
            !flow.task.is_finished() && flow.activity.lock().unwrap().elapsed() < FLOW_IDLE
        });
    }
}
type SessionKey = ([u8; 32], u64);
const MAX_ROUTED_FLOWS: usize = MAX_SESSIONS;
const PENDING_BYTES: usize = 2 * 1024 * 1024;
struct SessionTable {
    entries: HashMap<SessionKey, SessionEntry>,
    flow_slots: Arc<Semaphore>,
    pending_bytes: Arc<Semaphore>,
}
impl Default for SessionTable {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            flow_slots: Arc::new(Semaphore::new(MAX_ROUTED_FLOWS)),
            pending_bytes: Arc::new(Semaphore::new(PENDING_BYTES)),
        }
    }
}
impl SessionTable {
    fn expire(&mut self, now: Instant) {
        self.entries
            .retain(|_, session| now.duration_since(*session.last_used.lock()) < UDP_SESSION_IDLE);
        for session in self.entries.values_mut() {
            session.expire_flows();
        }
    }
}

// Bytes owns the reservation through queueing, dispatch and any handler clones.
struct ReservedPayload {
    payload: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for ReservedPayload {
    fn as_ref(&self) -> &[u8] {
        &self.payload
    }
}

struct RoutingIdentity {
    source: SocketAddr,
    user: Option<Arc<str>>,
}

struct ReplySink {
    socket: Arc<UdpSocket>,
    psk: [u8; 32],
    session: ServerUdpSession,
    next_packet: Mutex<Option<u64>>,
    client_addr: Arc<Mutex<SocketAddr>>,
    activity: Arc<Mutex<Instant>>,
    identity: Arc<Mutex<RoutingIdentity>>,
}

/// The reservation follows both the worker and its owned response reader until
/// cancellation has actually dropped their futures, rather than only queued abort.
struct FlowReplySink {
    inner: Arc<ReplySink>,
    _slot: OwnedSemaphorePermit,
}
#[async_trait::async_trait]
impl UdpReplySink for FlowReplySink {
    fn routing_context(&self, context: &Context) -> Context {
        self.inner.routing_context(context)
    }
    async fn send(
        &self,
        context: &Context,
        source: &Address,
        payload: Bytes,
    ) -> Result<(), ProxyError> {
        self.inner.send(context, source, payload).await
    }
}
#[async_trait::async_trait]
impl UdpReplySink for ReplySink {
    fn routing_context(&self, base: &Context) -> Context {
        let mut context = base.clone();
        let identity = self.identity.lock();
        context.source = Some(identity.source);
        context.user = identity.user.clone();
        context
    }
    async fn send(
        &self,
        context: &Context,
        source: &Address,
        payload: Bytes,
    ) -> Result<(), ProxyError> {
        // The server header contains eight more bytes than a client header.
        if payload.len() > max_client_payload(source)?.saturating_sub(8) {
            return Ok(());
        }
        *self.activity.lock() = Instant::now();
        wait_for_user_write_budget(
            context.user.as_deref(),
            UserBandwidthDirection::Download,
            payload.len(),
        )
        .await;
        let packet = {
            let mut next = self.next_packet.lock();
            let packet = next.ok_or_else(|| {
                ProxyError::Protocol("SS2022 UDP reply packet ID exhausted".into())
            })?;
            *next = packet.checked_add(1);
            packet
        };
        let mut scratch = Vec::new();
        let mut wire = Vec::new();
        encode_server_packet_into(
            &self.psk,
            &self.session,
            packet,
            source,
            &payload,
            &mut scratch,
            &mut wire,
        )?;
        // Resolve roaming only after every budget wait, never from replayed packets.
        let client = *self.client_addr.lock();
        self.socket.send_to(&wire, client).await?;
        *self.activity.lock() = Instant::now();
        runtime_stats::record_relay_traffic(
            &context.inbound_tag,
            context.user.as_deref(),
            0,
            payload.len() as u64,
        );
        Ok(())
    }
}

/// Decode one SS2022 UDP client packet (SIP022 / sing-box compatible).
pub fn decode_client_packet(
    buf: &[u8],
    psk: &[u8; 32],
) -> Result<(u64, u64, Address, Vec<u8>), ProxyError> {
    let header = decrypt_separate_header(psk, buf)?;
    let client_session_id = u64::from_be_bytes(header[..8].try_into().unwrap());
    let packet_id = u64::from_be_bytes(header[8..16].try_into().unwrap());
    if buf.len() < SEPARATE_HEADER_LEN + AEAD_TAG_LEN + 1 {
        return Err(ProxyError::Protocol(
            "SS2022 UDP ciphertext too short".into(),
        ));
    }
    let ciphertext = &buf[SEPARATE_HEADER_LEN..];

    let session_key = derive_session_key(psk, header[..8].try_into().unwrap());
    let cipher = session_cipher(&session_key);
    let mut plaintext = cipher
        .decrypt(GenericArray::from_slice(&aead_nonce(&header)), ciphertext)
        .map_err(|_| ProxyError::Protocol("SS2022 UDP decrypt failed".into()))?;

    if plaintext.is_empty() || plaintext[0] != TYPE_CLIENT {
        return Err(ProxyError::Protocol(format!(
            "SS2022 UDP unexpected type {:#x}",
            plaintext.first().copied().unwrap_or(0xff)
        )));
    }
    if plaintext.len() < 11 {
        return Err(ProxyError::Protocol(
            "SS2022 UDP plaintext too short".into(),
        ));
    }
    let ts = u64::from_be_bytes(plaintext[1..9].try_into().unwrap());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if ts.abs_diff(now) > MAX_TIME_DIFF {
        return Err(ProxyError::AuthFailed);
    }
    let pad_len = u16::from_be_bytes([plaintext[9], plaintext[10]]) as usize;
    let mut pos = 11 + pad_len;
    if pos >= plaintext.len() {
        return Err(ProxyError::Protocol(
            "SS2022 UDP truncated after padding".into(),
        ));
    }
    let atyp = plaintext[pos];
    pos += 1;
    let (dest, consumed) = decode_socks5_address(&plaintext[pos..], atyp, "SS2022 UDP")?;
    pos += consumed;
    // Reuse the decrypted buffer: drop the consumed header prefix in place rather
    // than allocating a second Vec for the payload tail.
    plaintext.drain(..pos);
    Ok((client_session_id, packet_id, dest, plaintext))
}

/// Encode a SIP022 server → client UDP packet (allocating convenience wrapper).
#[cfg(test)]
fn encode_server_packet(
    psk: &[u8; 32],
    session: &ServerUdpSession,
    server_packet_id: u64,
    dest: &Address,
    payload: &[u8],
) -> Result<Vec<u8>, ProxyError> {
    let mut scratch = Vec::new();
    let mut out = Vec::new();
    encode_server_packet_into(
        psk,
        session,
        server_packet_id,
        dest,
        payload,
        &mut scratch,
        &mut out,
    )?;
    Ok(out)
}

/// Zero-allocation variant: writes the encrypted packet into `out`, using `scratch` as
/// a reusable plaintext/ciphertext buffer. Both buffers are cleared before use.
fn encode_server_packet_into(
    psk: &[u8; 32],
    session: &ServerUdpSession,
    server_packet_id: u64,
    dest: &Address,
    payload: &[u8],
    scratch: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Build plaintext directly into the scratch buffer (no intermediate Vec).
    scratch.clear();
    scratch.push(TYPE_SERVER);
    scratch.extend_from_slice(&ts.to_be_bytes());
    scratch.extend_from_slice(&session.client_session_id.to_be_bytes());
    scratch.extend_from_slice(&0u16.to_be_bytes());
    write_socks5_address(scratch, dest)?; // Vec<u8> implements BufMut
    scratch.extend_from_slice(payload);

    let mut sep_plain = [0u8; SEPARATE_HEADER_LEN];
    sep_plain[..8].copy_from_slice(&session.server_session_id.to_be_bytes());
    sep_plain[8..].copy_from_slice(&server_packet_id.to_be_bytes());

    // Encrypt in-place: appends the AEAD tag — no separate ciphertext Vec.
    session
        .cipher()
        .encrypt_in_place(
            GenericArray::from_slice(&aead_nonce(&sep_plain)),
            &[],
            scratch,
        )
        .map_err(|_| ProxyError::Protocol("SS2022 UDP server encrypt failed".into()))?;

    // Assemble output: encrypted separate header || ciphertext+tag.
    out.clear();
    out.extend_from_slice(&encrypt_separate_header(psk, &sep_plain));
    out.extend_from_slice(scratch);
    Ok(())
}

/// Decode a server → client UDP packet body (returns AEAD plaintext).
pub fn decode_server_packet(buf: &[u8], psk: &[u8; 32]) -> Result<Vec<u8>, ProxyError> {
    let header = decrypt_separate_header(psk, buf)?;
    if buf.len() < SEPARATE_HEADER_LEN + AEAD_TAG_LEN {
        return Err(ProxyError::Protocol(
            "SS2022 UDP server packet too short".into(),
        ));
    }
    let server_session_id = &header[..8];
    let session_key = derive_session_key(psk, server_session_id.try_into().unwrap());
    let cipher = session_cipher(&session_key);
    cipher
        .decrypt(
            GenericArray::from_slice(&aead_nonce(&header)),
            &buf[SEPARATE_HEADER_LEN..],
        )
        .map_err(|_| ProxyError::Protocol("SS2022 UDP server decrypt failed".into()))
}

/// Fully authenticated server packet metadata for outbound replay checks.
pub(crate) struct ServerPacket {
    pub server_session_id: u64,
    pub packet_id: u64,
    pub client_session_id: u64,
    pub source: Address,
    pub payload: Vec<u8>,
}

pub(crate) fn decode_server_response(
    buf: &[u8],
    psk: &[u8; 32],
) -> Result<ServerPacket, ProxyError> {
    let header = decrypt_separate_header(psk, buf)?;
    let mut plain = decode_server_packet(buf, psk)?;
    if plain.len() < 20 || plain[0] != TYPE_SERVER {
        return Err(ProxyError::Protocol(
            "SS2022 UDP invalid server header".into(),
        ));
    }
    let timestamp = u64::from_be_bytes(plain[1..9].try_into().unwrap());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if timestamp.abs_diff(now) > MAX_TIME_DIFF {
        return Err(ProxyError::AuthFailed);
    }
    let client_session_id = u64::from_be_bytes(plain[9..17].try_into().unwrap());
    let position = 19 + usize::from(u16::from_be_bytes([plain[17], plain[18]]));
    let atyp = *plain
        .get(position)
        .ok_or_else(|| ProxyError::Protocol("SS2022 UDP truncated padding".into()))?;
    let (source, consumed) =
        decode_socks5_address(&plain[position + 1..], atyp, "SS2022 UDP server")?;
    plain.drain(..position + 1 + consumed);
    Ok(ServerPacket {
        server_session_id: u64::from_be_bytes(header[..8].try_into().unwrap()),
        packet_id: u64::from_be_bytes(header[8..].try_into().unwrap()),
        client_session_id,
        source,
        payload: plain,
    })
}

/// Conservative UDP wire limit usable on both IPv4 and IPv6 sockets.
pub const MAX_UDP_WIRE_LEN: usize = 65507;
/// Return the largest client payload that fits an encoded Shadowsocks 2022 UDP packet.
pub fn max_client_payload(destination: &Address) -> Result<usize, ProxyError> {
    let mut address = bytes::BytesMut::new();
    write_socks5_address(&mut address, destination)?;
    Ok(MAX_UDP_WIRE_LEN - SEPARATE_HEADER_LEN - AEAD_TAG_LEN - 11 - address.len())
}

/// Build a client → server packet (used by in-process e2e).
pub fn encode_client_packet(
    psk: &[u8; 32],
    client_session_id: u64,
    packet_id: u64,
    dest: &Address,
    payload: &[u8],
) -> Result<Vec<u8>, ProxyError> {
    if payload.len() > max_client_payload(dest)? {
        return Err(ProxyError::Protocol(
            "SS2022 UDP payload exceeds encrypted datagram limit".into(),
        ));
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut plain = Vec::with_capacity(64 + payload.len());
    plain.push(TYPE_CLIENT);
    plain.extend_from_slice(&ts.to_be_bytes());
    plain.extend_from_slice(&0u16.to_be_bytes());
    let mut addr_buf = bytes::BytesMut::new();
    write_socks5_address(&mut addr_buf, dest)?;
    plain.extend_from_slice(&addr_buf);
    plain.extend_from_slice(payload);

    let mut sep_plain = [0u8; SEPARATE_HEADER_LEN];
    sep_plain[..8].copy_from_slice(&client_session_id.to_be_bytes());
    sep_plain[8..].copy_from_slice(&packet_id.to_be_bytes());

    let session_key = derive_session_key(psk, sep_plain[..8].try_into().unwrap());
    let cipher = session_cipher(&session_key);
    let ciphertext = cipher
        .encrypt(
            GenericArray::from_slice(&aead_nonce(&sep_plain)),
            Payload {
                msg: &plain,
                aad: &[],
            },
        )
        .map_err(|_| ProxyError::Protocol("SS2022 UDP client encrypt failed".into()))?;

    let mut pkt = Vec::with_capacity(SEPARATE_HEADER_LEN + ciphertext.len());
    pkt.extend_from_slice(&encrypt_separate_header(psk, &sep_plain));
    pkt.extend_from_slice(&ciphertext);
    Ok(pkt)
}

/// Relay SS2022 UDP sessions on the given bound UDP socket.
///
/// Authenticated sessions retain replay state separately from bounded routed
/// destination flows. Replies share one server session and synchronized packet ID.
/// No failure path opens an unselected direct socket.
///
/// On Linux the inbound socket uses `recvmmsg(2)` to receive up to
/// `RECV_BATCH` packets in a single syscall, reducing per-packet syscall
/// overhead at high UDP PPS.
pub async fn relay_ss2022_udp(
    socket: Arc<UdpSocket>,
    auth: Arc<Ss2022AuthStore>,
    dispatcher: Arc<dyn Dispatcher>,
    inbound_tag: Arc<str>,
) {
    let mut sessions = SessionTable::default();

    #[cfg(target_os = "linux")]
    {
        relay_ss2022_udp_batch(socket, auth, dispatcher, inbound_tag, &mut sessions).await;
    }
    #[cfg(not(target_os = "linux"))]
    {
        relay_ss2022_udp_simple(socket, auth, dispatcher, inbound_tag, &mut sessions).await;
    }
}

/// Fallback single-recv path (non-Linux).
#[cfg(not(target_os = "linux"))]
async fn relay_ss2022_udp_simple(
    socket: Arc<UdpSocket>,
    auth: Arc<Ss2022AuthStore>,
    dispatcher: Arc<dyn Dispatcher>,
    inbound_tag: Arc<str>,
    sessions: &mut SessionTable,
) {
    let mut buf = vec![0u8; 65535];
    let mut reap = tokio::time::interval(Duration::from_secs(1));
    reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let received = tokio::select! {
            packet = socket.recv_from(&mut buf) => packet,
            _ = reap.tick() => { sessions.expire(Instant::now()); continue; }
        };
        let (n, client_addr) = match received {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "SS2022 UDP recv error");
                continue;
            }
        };
        process_ss2022_packet(
            &socket,
            &auth,
            sessions,
            &buf[..n],
            client_addr,
            &dispatcher,
            inbound_tag.as_ref(),
        )
        .await;
    }
}

/// Linux fast path: drain up to `RECV_BATCH` datagrams per `recvmmsg(2)` call.
#[cfg(target_os = "linux")]
async fn relay_ss2022_udp_batch(
    socket: Arc<UdpSocket>,
    auth: Arc<Ss2022AuthStore>,
    dispatcher: Arc<dyn Dispatcher>,
    inbound_tag: Arc<str>,
    sessions: &mut SessionTable,
) {
    use std::os::unix::io::AsRawFd;

    // Pre-allocate RECV_BATCH × 65535 byte buffers once; reuse every iteration.
    let mut data: Vec<Vec<u8>> = (0..RECV_BATCH).map(|_| vec![0u8; 65535]).collect();
    let mut addrs: Vec<libc::sockaddr_storage> = vec![unsafe { std::mem::zeroed() }; RECV_BATCH];
    let mut addr_lens: Vec<libc::socklen_t> =
        vec![std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t; RECV_BATCH];

    // Hoisted results buffer: (received_len, peer_addr) per slot.
    // Vec<(usize, SocketAddr)> is Send so it can cross the .readable().await point.
    // iovecs/mmsghdr (non-Send, contain raw ptrs) stay inside the sync try_io closure.
    let mut results: Vec<(usize, SocketAddr)> = Vec::with_capacity(RECV_BATCH);

    let mut reap = tokio::time::interval(Duration::from_secs(1));
    reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // Wait for packet readiness or periodic state/task expiry.
        let ready = tokio::select! {
            ready = socket.readable() => ready,
            _ = reap.tick() => { sessions.expire(Instant::now()); continue; }
        };
        if ready.is_err() {
            break;
        }

        // Attempt to drain as many packets as the kernel has queued.
        // iovecs and msgs are rebuilt each call — they're !Send so cannot cross
        // the await above. Allocation cost is small relative to the syscall.
        results.clear();
        socket
            .try_io(tokio::io::Interest::READABLE, || {
                let mut iovecs: Vec<libc::iovec> = data
                    .iter_mut()
                    .map(|b| libc::iovec {
                        iov_base: b.as_mut_ptr() as *mut libc::c_void,
                        iov_len: b.len(),
                    })
                    .collect();
                let mut msgs: Vec<libc::mmsghdr> = (0..RECV_BATCH)
                    .map(|i| libc::mmsghdr {
                        msg_hdr: libc::msghdr {
                            msg_name: &mut addrs[i] as *mut _ as *mut libc::c_void,
                            msg_namelen: addr_lens[i],
                            msg_iov: &mut iovecs[i],
                            msg_iovlen: 1,
                            msg_control: std::ptr::null_mut(),
                            msg_controllen: 0,
                            msg_flags: 0,
                        },
                        msg_len: 0,
                    })
                    .collect();

                let ret = unsafe {
                    libc::recvmmsg(
                        socket.as_raw_fd(),
                        msgs.as_mut_ptr(),
                        RECV_BATCH as libc::c_uint,
                        libc::MSG_DONTWAIT,
                        std::ptr::null_mut(),
                    )
                };
                if ret < 0 {
                    return Err(std::io::Error::last_os_error());
                }

                // Fill hoisted results buffer — no allocation outside the sync block.
                let count = ret as usize;
                for i in 0..count {
                    let n = msgs[i].msg_len as usize;
                    let addr = sockaddr_to_socketaddr(&addrs[i], addr_lens[i]);
                    results.push((n, addr));
                }
                Ok(())
            })
            .ok();

        // Reset addr_lens for next batch (recvmmsg may have shrunk them).
        addr_lens.fill(std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t);

        for (i, (n, client_addr)) in results.iter().enumerate() {
            if *n == 0 {
                continue;
            }
            process_ss2022_packet(
                &socket,
                &auth,
                sessions,
                &data[i][..*n],
                *client_addr,
                &dispatcher,
                inbound_tag.as_ref(),
            )
            .await;
        }
    }
}

/// Convert a raw `sockaddr_storage` to `SocketAddr`.
#[cfg(target_os = "linux")]
fn sockaddr_to_socketaddr(storage: &libc::sockaddr_storage, _len: libc::socklen_t) -> SocketAddr {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            SocketAddr::new(ip.into(), port)
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            SocketAddr::new(ip.into(), port)
        }
        _ => "0.0.0.0:0".parse().unwrap(),
    }
}

/// Process one decoded SS2022 client datagram: update/create session, forward to upstream.
#[allow(clippy::too_many_arguments)]
async fn process_ss2022_packet(
    socket: &Arc<UdpSocket>,
    auth: &Arc<Ss2022AuthStore>,
    sessions: &mut SessionTable,
    buf: &[u8],
    client_addr: SocketAddr,
    dispatcher: &Arc<dyn Dispatcher>,
    inbound_tag: &str,
) {
    let Some(auth_state) = auth.load() else {
        warn!("SS2022 UDP auth store is empty");
        return;
    };
    let (client_session_id, packet_id, dest, payload) =
        match decode_client_packet(buf, &auth_state.psk) {
            Ok(packet) => packet,
            Err(error) => {
                debug!(source = %client_addr, %error, "SS2022 UDP decode failed");
                return;
            }
        };
    let key = (auth_state.psk, client_session_id);
    sessions.expire(Instant::now());
    if !sessions.entries.contains_key(&key) {
        if sessions.entries.len() >= MAX_SESSIONS {
            return;
        }
        sessions.entries.insert(
            key,
            SessionEntry::new(
                socket.clone(),
                auth_state.psk,
                client_session_id,
                client_addr,
                auth_state.user.clone(),
            ),
        );
    }
    let entry = sessions.entries.get_mut(&key).unwrap();
    // Mark before admission/routing failures. Replay must never roam or refresh.
    if !entry.replay.accept(packet_id) {
        return;
    }
    *entry.client_addr.lock() = client_addr;
    *entry.last_used.lock() = Instant::now();
    *entry.identity.lock() = RoutingIdentity {
        source: client_addr,
        user: auth_state.user.clone(),
    };
    entry.expire_flows();
    let Ok(reservation) = sessions
        .pending_bytes
        .clone()
        .try_acquire_many_owned(payload.len().max(1) as u32)
    else {
        return;
    };
    if !entry.flows.contains_key(&dest) {
        if entry.flows.len() >= MAX_FLOWS {
            return;
        }
        let Ok(slot) = sessions.flow_slots.clone().try_acquire_owned() else {
            return;
        };
        let (tx, rx) = mpsc::channel(FLOW_QUEUE);
        let activity = Arc::new(std::sync::Mutex::new(tokio::time::Instant::now()));
        let context = Context {
            source: Some(client_addr),
            inbound_tag: Arc::from(inbound_tag),
            user: auth_state.user.clone(),
            ..Context::default()
        };
        let dispatcher = dispatcher.clone();
        let destination = dest.clone();
        let sink: Arc<dyn UdpReplySink> = Arc::new(FlowReplySink {
            inner: entry.replies.clone(),
            _slot: slot,
        });
        let worker_activity = activity.clone();
        let task = tokio::spawn(async move {
            routed_worker(dispatcher, context, destination, sink, rx, worker_activity).await;
        });
        entry.flows.insert(
            dest.clone(),
            Flow {
                packets: tx,
                task,
                activity,
            },
        );
    }
    let flow = entry.flows.get(&dest).unwrap();
    let payload = Bytes::from_owner(ReservedPayload {
        payload,
        _permit: reservation,
    });
    if flow.packets.try_send(payload).is_ok() {
        *flow.activity.lock().unwrap() = tokio::time::Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    fn direct_dispatcher() -> Arc<dyn Dispatcher> {
        use blackwire_app::{
            dispatcher::DefaultDispatcher,
            router::{Route, Router, RoutingContext},
        };
        struct Direct;
        impl Router for Direct {
            fn pick_route_match(&self, _: &RoutingContext<'_>) -> (Route, bool) {
                (
                    Route {
                        outbound_tag: Arc::from("direct"),
                    },
                    true,
                )
            }
        }
        static DISPATCHER: std::sync::OnceLock<Arc<dyn Dispatcher>> = std::sync::OnceLock::new();
        DISPATCHER
            .get_or_init(|| {
                DefaultDispatcher::new(
                    Arc::new(Direct),
                    [(
                        "direct".into(),
                        crate::freedom::FreedomOutbound::new("direct")
                            as Arc<dyn blackwire_app::features::OutboundHandler>,
                    )]
                    .into_iter()
                    .collect(),
                )
            })
            .clone()
    }

    fn test_psk() -> [u8; 32] {
        *blake3::hash(b"test-password").as_bytes()
    }

    #[test]
    fn client_server_roundtrip() {
        let psk = test_psk();
        let dest = Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8), 53);
        let payload = b"hello-ss2022-udp";
        let client_session_id = 0x0123_4567_89ab_cdef_u64;
        let client_packet_id = 1u64;

        let pkt = encode_client_packet(&psk, client_session_id, client_packet_id, &dest, payload)
            .unwrap();

        let (sid, pid, d, p) = decode_client_packet(&pkt, &psk).unwrap();
        assert_eq!(sid, client_session_id);
        assert_eq!(pid, client_packet_id);
        assert_eq!(d, dest);
        assert_eq!(p, payload);

        let session = ServerUdpSession::new(&psk, client_session_id);
        let reply = encode_server_packet(&psk, &session, 0, &dest, b"pong").unwrap();
        assert!(reply.len() > SEPARATE_HEADER_LEN + AEAD_TAG_LEN);
        let header = decrypt_separate_header(&psk, &reply).unwrap();
        let server_session_id = u64::from_be_bytes(header[..8].try_into().unwrap());
        assert_eq!(server_session_id, session.server_session_id);
        assert_ne!(server_session_id, client_session_id);
    }
    async fn local_socket() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }

    fn auth_store() -> Arc<Ss2022AuthStore> {
        let auth = Ss2022AuthStore::new();
        auth.replace_password("test-password", None::<Arc<str>>);
        auth
    }

    async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buf = vec![0; 65535];
        let (size, peer) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf.truncate(size);
        (buf, peer)
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_request(
        listener: &Arc<UdpSocket>,
        auth: &Arc<Ss2022AuthStore>,
        table: &mut SessionTable,
        client: &UdpSocket,
        session: u64,
        packet: u64,
        destination: SocketAddr,
        payload: &[u8],
    ) {
        let address = match destination {
            SocketAddr::V4(a) => Address::Ipv4(*a.ip(), a.port()),
            SocketAddr::V6(a) => Address::Ipv6(*a.ip(), a.port()),
        };
        let wire = encode_client_packet(
            &auth.load().unwrap().psk,
            session,
            packet,
            &address,
            payload,
        )
        .unwrap();
        process_ss2022_packet(
            listener,
            auth,
            table,
            &wire,
            client.local_addr().unwrap(),
            &direct_dispatcher(),
            "test",
        )
        .await;
    }

    #[tokio::test]
    async fn inbound_replay_roaming_empty_and_cleanup() {
        let listener = Arc::new(local_socket().await);
        let auth = auth_store();
        let psk = auth.load().unwrap().psk;
        let mut table = SessionTable::default();
        let upstream = local_socket().await;
        let client_a = local_socket().await;
        let client_b = local_socket().await;
        let destination = upstream.local_addr().unwrap();
        for (packet, client, payload) in [
            (0, &client_a, &b"first"[..]),
            (2, &client_a, &b"second"[..]),
            (1, &client_b, &b""[..]),
        ] {
            send_request(
                &listener,
                &auth,
                &mut table,
                client,
                42,
                packet,
                destination,
                payload,
            )
            .await;
            let (received, peer) = receive(&upstream).await;
            assert_eq!(received, payload);
            if packet == 0 {
                upstream.send_to(b"reply", peer).await.unwrap();
                let (wire, _) = receive(&client_a).await;
                assert_eq!(
                    decode_server_response(&wire, &psk).unwrap().payload,
                    b"reply"
                );
            } else if packet == 1 {
                upstream.send_to(b"", peer).await.unwrap();
                let (wire, _) = receive(&client_b).await;
                let reply = decode_server_response(&wire, &psk).unwrap();
                assert!(reply.payload.is_empty());
                assert_eq!(reply.packet_id, 1);
                assert_eq!(reply.client_session_id, 42);
            }
        }
        let key = (psk, 42);
        let previous_activity = *table.entries[&key].last_used.lock();
        send_request(
            &listener,
            &auth,
            &mut table,
            &client_a,
            42,
            1,
            destination,
            b"replay",
        )
        .await;
        assert_eq!(
            *table.entries[&key].client_addr.lock(),
            client_b.local_addr().unwrap()
        );
        assert_eq!(*table.entries[&key].last_used.lock(), previous_activity);
        let mut buf = [0; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(30), upstream.recv_from(&mut buf))
                .await
                .is_err()
        );
        let slots = table.flow_slots.clone();
        assert_eq!(slots.available_permits(), MAX_ROUTED_FLOWS - 1);
        let now = Instant::now();
        *table.entries[&key].last_used.lock() = now - Duration::from_secs(59);
        table.expire(now);
        assert_eq!(table.entries.len(), 1);
        *table.entries[&key].last_used.lock() = now - Duration::from_secs(60);
        table.expire(now);
        assert!(table.entries.is_empty());
        tokio::time::timeout(Duration::from_secs(2), async {
            while slots.available_permits() != MAX_ROUTED_FLOWS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn inbound_mixed_ipv4_ipv6_share_server_session_and_unique_reply_ids() {
        let listener = Arc::new(local_socket().await);
        let auth = auth_store();
        let psk = auth.load().unwrap().psk;
        let client = local_socket().await;
        let upstream4 = local_socket().await;
        let upstream6 = UdpSocket::bind("[::1]:0").await.unwrap();
        let mut table = SessionTable::default();
        let mut server_session = None;
        for (packet, upstream) in [(0, &upstream4), (1, &upstream6)] {
            let destination = upstream.local_addr().unwrap();
            send_request(
                &listener,
                &auth,
                &mut table,
                &client,
                43,
                packet,
                destination,
                b"mixed",
            )
            .await;
            let (request, peer) = receive(upstream).await;
            assert_eq!(request, b"mixed");
            upstream.send_to(b"response", peer).await.unwrap();
            let (wire, _) = receive(&client).await;
            let reply = decode_server_response(&wire, &psk).unwrap();
            let expected = match destination {
                SocketAddr::V4(a) => Address::Ipv4(*a.ip(), a.port()),
                SocketAddr::V6(a) => Address::Ipv6(*a.ip(), a.port()),
            };
            assert_eq!(reply.source, expected);
            assert_eq!(reply.packet_id, packet);
            assert_eq!(
                *server_session.get_or_insert(reply.server_session_id),
                reply.server_session_id
            );
        }
        assert_eq!(table.entries.len(), 1);
    }

    #[tokio::test]
    async fn invalid_inbound_packets_do_not_consume_replay_state() {
        let listener = Arc::new(local_socket().await);
        let auth = auth_store();
        let psk = auth.load().unwrap().psk;
        let client = local_socket().await;
        let upstream = local_socket().await;
        let destination = upstream.local_addr().unwrap();
        let address = Address::Ipv4(Ipv4Addr::LOCALHOST, destination.port());
        let valid = encode_client_packet(&psk, 44, 0, &address, b"valid").unwrap();
        let header = decrypt_separate_header(&psk, &valid).unwrap();
        let cipher = session_cipher(&derive_session_key(&psk, &44u64.to_be_bytes()));
        let plaintext = cipher
            .decrypt(GenericArray::from_slice(&aead_nonce(&header)), &valid[16..])
            .unwrap();
        let mut table = SessionTable::default();
        for kind in 0..5 {
            let mut body = plaintext.clone();
            match kind {
                0 => body[0] = TYPE_SERVER,
                1 => body[1..9].fill(0),
                2 => body[9..11].fill(255),
                3 => body[11] = 0xff,
                _ => {}
            }
            let mut wire = valid[..16].to_vec();
            wire.extend(
                cipher
                    .encrypt(
                        GenericArray::from_slice(&aead_nonce(&header)),
                        body.as_slice(),
                    )
                    .unwrap(),
            );
            if kind == 4 {
                *wire.last_mut().unwrap() ^= 1;
            }
            process_ss2022_packet(
                &listener,
                &auth,
                &mut table,
                &wire,
                client.local_addr().unwrap(),
                &direct_dispatcher(),
                "test",
            )
            .await;
            assert!(table.entries.is_empty());
        }
        process_ss2022_packet(
            &listener,
            &auth,
            &mut table,
            &valid,
            client.local_addr().unwrap(),
            &direct_dispatcher(),
            "test",
        )
        .await;
        assert_eq!(receive(&upstream).await.0, b"valid");
    }

    #[tokio::test]
    async fn capacity_preserves_recent_replay_state_and_expired_slots_reopen() {
        let listener = Arc::new(local_socket().await);
        let auth = auth_store();
        let psk = auth.load().unwrap().psk;
        let client = local_socket().await;
        let upstream = local_socket().await;
        let mut table = SessionTable::default();
        for id in 0..MAX_SESSIONS as u64 {
            table.entries.insert(
                (psk, id),
                SessionEntry::new(
                    listener.clone(),
                    psk,
                    id,
                    client.local_addr().unwrap(),
                    None,
                ),
            );
        }
        let new_id = MAX_SESSIONS as u64;
        let destination = upstream.local_addr().unwrap();
        send_request(
            &listener,
            &auth,
            &mut table,
            &client,
            new_id,
            0,
            destination,
            b"blocked",
        )
        .await;
        assert_eq!(table.entries.len(), MAX_SESSIONS);
        assert!(!table.entries.contains_key(&(psk, new_id)));
        send_request(
            &listener,
            &auth,
            &mut table,
            &client,
            0,
            0,
            destination,
            b"existing",
        )
        .await;
        assert_eq!(receive(&upstream).await.0, b"existing");
        *table.entries[&(psk, 1)].last_used.lock() = Instant::now() - Duration::from_secs(60);
        send_request(
            &listener,
            &auth,
            &mut table,
            &client,
            new_id,
            0,
            destination,
            b"admitted",
        )
        .await;
        assert_eq!(receive(&upstream).await.0, b"admitted");
        assert_eq!(table.entries.len(), MAX_SESSIONS);
        assert!(!table.entries.contains_key(&(psk, 1)));
        assert!(table.entries.contains_key(&(psk, new_id)));
    }

    #[tokio::test]
    async fn relay_cancellation_aborts_owned_reply_tasks() {
        let listener = Arc::new(local_socket().await);
        let listener_address = listener.local_addr().unwrap();
        let weak_listener = Arc::downgrade(&listener);
        let auth = auth_store();
        let psk = auth.load().unwrap().psk;
        let relay = tokio::spawn(relay_ss2022_udp(
            listener,
            auth,
            direct_dispatcher(),
            Arc::from("test"),
        ));
        let client = local_socket().await;
        let upstream = local_socket().await;
        let wire = encode_client_packet(
            &psk,
            45,
            0,
            &Address::Ipv4(Ipv4Addr::LOCALHOST, upstream.local_addr().unwrap().port()),
            b"start",
        )
        .unwrap();
        client.send_to(&wire, listener_address).await.unwrap();
        assert_eq!(receive(&upstream).await.0, b"start");
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(2), async {
            while weak_listener.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // No detached worker keeps the listener bound after cancellation.
        UdpSocket::bind(listener_address).await.unwrap();
    }
}

#[cfg(test)]
#[path = "udp_routing_tests.rs"]
mod routing_tests;
