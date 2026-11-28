//! TUIC v5 transport implementation.
//!
//! Implements the TUIC v5 command stream over QUIC for TCP proxying and native
//! QUIC DATAGRAM UDP relay. The wire format follows the TUIC Protocol SPEC.md
//! version `0x05`.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicU16, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result};
use arc_swap::ArcSwap;
use blackwire_app::{
    context::Context,
    dispatcher::Dispatcher,
    features::{OutboundHandler, UdpOutboundResponse, UdpOutboundSession},
    runtime_stats,
    user_limits::UserConnectionLimiter,
    wait_for_user_write_budget, UserBandwidthDirection,
};
use blackwire_common::{Address, BoxedStream, ProxyError, ReunionStream};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
#[cfg(test)]
use tokio::net::UdpSocket;
use tokio::{
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::quic::{
    build_client_endpoint_with_alpn_and_socket, build_server_endpoint_with_alpn_and_socket,
    QuicSocketConfig,
};

const TUIC_VERSION: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

const ADDR_DOMAIN: u8 = 0x00;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;
const ADDR_NONE: u8 = 0xff;

const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_SESSION_IDLE: Duration = Duration::from_secs(60);
const MAX_CONNECTIONS: usize = 1024;
const MAX_CLIENT_SESSIONS: usize = 8;
const MAX_UDP_SESSIONS_PER_CONN: usize = 512;
const MAX_UDP_WORKERS_PER_CONN: usize = 256;

mod udp_pool;
mod udp_relay;

const TUIC_UDP_RX: &str = "rx";
const TUIC_UDP_TX: &str = "tx";
const TUIC_UDP_REPLY_RX: &str = "reply_rx";
const TUIC_UDP_DECODE_FAILED: &str = "decode_failed";
const TUIC_UDP_WORKER_LIMIT_DROP: &str = "worker_limit_drop";
const TUIC_UDP_SESSIONS_EVICTED: &str = "sessions_evicted";
const TUIC_UDP_SESSION_CREATED: &str = "session_created";
const TUIC_UDP_SESSION_REUSED: &str = "session_reused";
const TUIC_UDP_REPLY_SEND_FAILED: &str = "reply_send_failed";
const TUIC_UDP_REPLY_ENCODE_FAILED: &str = "reply_encode_failed";
const TUIC_UDP_READ_CLOSED: &str = "read_closed";

/// TUIC v5 user credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuicUser {
    /// User UUID used by the TUIC v5 authentication command.
    pub uuid: Uuid,
    /// Shared password paired with [`TuicUser::uuid`] for authentication.
    pub password: String,
    /// Optional label used for per-user traffic statistics.
    pub label: Option<String>,
}

#[derive(Debug, Clone)]
struct TuicAuthUser {
    password: String,
    label: Option<Arc<str>>,
}

/// Reloadable TUIC v5 user credential store.
#[derive(Debug, Default)]
pub struct TuicAuthStore {
    users: ArcSwap<Vec<TuicUser>>,
}

impl TuicAuthStore {
    /// Creates an empty shared TUIC authentication store.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Atomically replaces the accepted TUIC users.
    pub fn replace_users(&self, users: Vec<TuicUser>) {
        self.users.store(Arc::new(users));
    }

    /// Returns the current TUIC user snapshot.
    pub fn snapshot(&self) -> Arc<Vec<TuicUser>> {
        self.users.load_full()
    }
}

/// Configuration for a TUIC v5 inbound server.
#[derive(Debug, Clone)]
pub struct TuicServerConfig {
    /// Logical inbound tag used for logging and routing metadata.
    pub tag: String,
    /// UDP socket address the QUIC listener binds to.
    pub addr: SocketAddr,
    /// Accepted TUIC users refreshed in place on config reload.
    pub auth: Arc<TuicAuthStore>,
    /// PEM-encoded TLS certificate chain served by the QUIC endpoint.
    pub cert_pem: String,
    /// PEM-encoded private key for [`TuicServerConfig::cert_pem`].
    pub key_pem: String,
    /// Optional server name advertised by the TLS configuration.
    pub server_name: Option<String>,
    /// Optional maximum number of concurrent QUIC connections.
    pub max_connections: Option<usize>,
    /// Optional process-wide limiter shared with other inbound listeners.
    pub shared_limiter: Option<Arc<Semaphore>>,
    /// Optional authenticated per-user QUIC session limiter.
    pub user_limiter: Option<Arc<UserConnectionLimiter>>,
    /// Maximum time to wait for the initial TUIC authenticate command.
    pub auth_timeout: Duration,
    /// QUIC socket fan-out and reuse settings.
    pub socket: QuicSocketConfig,
    /// Whether native TUIC UDP datagrams are accepted and relayed.
    pub enable_udp: bool,
}

/// Configuration for a TUIC v5 outbound client.
#[derive(Debug, Clone)]
pub struct TuicClientConfig {
    /// Remote TUIC server UDP socket address.
    pub server: SocketAddr,
    /// TLS SNI used when connecting to [`TuicClientConfig::server`].
    pub server_name: String,
    /// Client UUID sent in the TUIC authenticate command.
    pub uuid: Uuid,
    /// Client password used with [`TuicClientConfig::uuid`] for authentication.
    pub password: String,
    /// Whether TLS certificate verification is disabled for lab/self-signed deployments.
    pub skip_cert_verify: bool,
    /// Number of local QUIC endpoints to shard outbound TCP streams across.
    pub endpoint_shards: usize,
    /// QUIC socket fan-out and reuse settings.
    pub socket: QuicSocketConfig,
    /// Whether native TUIC UDP datagrams are enabled for this client.
    pub enable_udp: bool,
}

/// A TUIC v5 inbound server.
pub struct TuicServer {
    config: TuicServerConfig,
}

impl TuicServer {
    /// Create a TUIC v5 server from validated configuration.
    pub fn new(config: TuicServerConfig) -> Self {
        Self { config }
    }

    /// Serve QUIC connections and relay accepted TUIC TCP/UDP sessions through `dispatcher`.
    pub async fn serve(&self, dispatcher: Arc<dyn Dispatcher>) -> Result<()> {
        let endpoints = self.server_endpoints()?;
        info!(addr = %self.config.addr, endpoints = endpoints.len(), "TUIC v5 server listening");

        let cap = self.config.max_connections.unwrap_or(MAX_CONNECTIONS);
        let limiter = Arc::new(Semaphore::new(cap));
        let shared_limiter = self.config.shared_limiter.as_ref().map(Arc::clone);
        let mut tasks = tokio::task::JoinSet::new();

        for endpoint in endpoints {
            let config = self.config.clone();
            let dispatcher = Arc::clone(&dispatcher);
            let limiter = Arc::clone(&limiter);
            let shared_limiter = shared_limiter.as_ref().map(Arc::clone);
            tasks.spawn(async move {
                while let Some(incoming) = endpoint.accept().await {
                    let shared_permit = if let Some(shared_limiter) = &shared_limiter {
                        match Arc::clone(shared_limiter).try_acquire_owned() {
                            Ok(permit) => Some(permit),
                            Err(_) => {
                                warn!(
                                    "global connection limit reached; dropping incoming TUIC v5 QUIC connection"
                                );
                                continue;
                            }
                        }
                    } else {
                        None
                    };

                    let permit = match Arc::clone(&limiter).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            warn!("TUIC v5 connection limit reached; dropping incoming QUIC connection");
                            continue;
                        }
                    };
                    let permits: (Option<OwnedSemaphorePermit>, OwnedSemaphorePermit) =
                        (shared_permit, permit);

                    let conn = match incoming.await {
                        Ok(conn) => conn,
                        Err(e) => {
                            debug!("TUIC v5 QUIC handshake failed: {e}");
                            continue;
                        }
                    };
                    let config = config.clone();
                    let dispatcher = Arc::clone(&dispatcher);
                    tokio::spawn(async move {
                        let _permits = permits;
                        if let Err(e) = serve_connection(conn, config, dispatcher).await {
                            debug!("TUIC v5 connection closed: {e}");
                        }
                    });
                }
            });
        }

        while let Some(result) = tasks.join_next().await {
            if let Err(e) = result {
                if !e.is_cancelled() {
                    warn!("TUIC v5 endpoint accept task failed: {e}");
                }
            }
        }
        Ok(())
    }

    fn server_endpoints(&self) -> Result<Vec<Endpoint>> {
        let requested = self.config.socket.endpoint_count.max(1);
        let count = if self.config.socket.reuse_port {
            requested
        } else {
            1
        };
        let alpn = self.alpn();
        let mut endpoints = Vec::with_capacity(count);
        for idx in 0..count {
            let mut socket = self.config.socket;
            socket.endpoint_count = count;
            match build_server_endpoint_with_alpn_and_socket(
                self.config.addr,
                &self.config.cert_pem,
                &self.config.key_pem,
                &alpn,
                socket,
            ) {
                Ok(endpoint) => endpoints.push(endpoint),
                Err(e) if idx > 0 => {
                    warn!(endpoint = idx, error = %e, "TUIC v5 extra endpoint bind failed; continuing with fewer shards");
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(endpoints)
    }

    fn alpn(&self) -> Vec<Vec<u8>> {
        // TUIC v5 commonly runs with h3 ALPN in sing-box/mihomo deployments.
        vec![b"h3".to_vec()]
    }
}

async fn serve_connection(
    conn: Connection,
    config: TuicServerConfig,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<()> {
    let auth_users = config.auth.snapshot();
    let users = Arc::new(
        auth_users
            .iter()
            .map(|u| {
                (
                    u.uuid,
                    TuicAuthUser {
                        password: u.password.clone(),
                        label: u.label.as_deref().map(Arc::from),
                    },
                )
            })
            .collect::<HashMap<_, _>>(),
    );
    let uuid = accept_authentication(conn.clone(), Arc::clone(&users), config.auth_timeout).await?;
    let user = users.get(&uuid).and_then(|entry| entry.label.clone());
    let _user_permit = if let (Some(limiter), Some(user)) = (&config.user_limiter, &user) {
        match limiter.try_acquire(Some(user)) {
            Some(permit) => Some(permit),
            None => {
                anyhow::bail!(
                    "per-user TUIC connection limit reached for '{user}' (max {})",
                    limiter.max_connections_per_user()
                );
            }
        }
    } else {
        None
    };

    let _udp_owner = if config.enable_udp {
        let udp_conn = conn.clone();
        let udp_tag = Arc::<str>::from(config.tag.clone());
        let udp_user = user.clone();
        let udp_dispatcher = dispatcher.clone();
        Some(udp_relay::ServiceOwner(tokio::spawn(async move {
            udp_relay::serve(udp_conn, udp_user, udp_tag, udp_dispatcher).await
        })))
    } else {
        None
    };

    loop {
        let (mut send, mut recv) = conn.accept_bi().await.context("accept TUIC stream")?;
        let dispatcher = Arc::clone(&dispatcher);
        let tag = config.tag.clone();
        let user = user.clone();
        tokio::spawn(async move {
            let dest = match read_connect_command(&mut recv).await {
                Ok(dest) => dest,
                Err(e) => {
                    warn!("TUIC v5 bad connect command: {e}");
                    let _ = send.finish();
                    return;
                }
            };
            let stream: BoxedStream = Box::new(ReunionStream::new(recv, send));
            let ctx = Context {
                sniffed_domain: None,
                source: None,
                inbound_tag: tag.into(),
                user,
                sniffed_protocol: None,
                vision_flow: false,
                ..Context::default()
            };
            if let Err(e) = dispatcher.dispatch(ctx, dest, stream).await {
                warn!("TUIC v5 dispatch error: {e}");
            }
        });
    }
}

async fn accept_authentication(
    conn: Connection,
    users: Arc<HashMap<Uuid, TuicAuthUser>>,
    auth_timeout: Duration,
) -> Result<Uuid> {
    let started = Instant::now();
    loop {
        let remaining = auth_timeout
            .checked_sub(started.elapsed())
            .unwrap_or(Duration::ZERO);
        if remaining.is_zero() {
            anyhow::bail!("authentication timed out");
        }
        let mut stream = timeout(remaining, conn.accept_uni())
            .await
            .context("accept TUIC authentication stream timed out")?
            .context("accept TUIC authentication stream")?;
        match read_authenticate_command(&conn, &users, &mut stream).await {
            Ok(uuid) => return Ok(uuid),
            Err(e) => {
                warn!("ignoring non-auth TUIC v5 unidirectional stream: {e}");
            }
        }
    }
}

async fn read_authenticate_command(
    conn: &Connection,
    users: &HashMap<Uuid, TuicAuthUser>,
    recv: &mut RecvStream,
) -> Result<Uuid> {
    let mut header = [0u8; 2];
    recv.read_exact(&mut header).await?;
    if header != [TUIC_VERSION, CMD_AUTHENTICATE] {
        anyhow::bail!("expected authenticate command");
    }
    let mut body = [0u8; 48];
    recv.read_exact(&mut body).await?;
    let uuid = Uuid::from_slice(&body[..16]).context("invalid TUIC UUID")?;
    let Some(user) = users.get(&uuid) else {
        anyhow::bail!("unknown TUIC UUID {uuid}");
    };
    let expected = export_token(conn, uuid, &user.password)
        .map_err(|e| anyhow::anyhow!("export TUIC token: {e:?}"))?;
    if body[16..] != expected {
        anyhow::bail!("bad TUIC token");
    }
    Ok(uuid)
}

/// A TUIC v5 outbound client.
pub struct TuicClient {
    config: TuicClientConfig,
    sessions: Vec<Mutex<Option<Arc<TuicClientSession>>>>,
    next_session: AtomicUsize,
}

struct TuicClientSession {
    conn: Connection,
    _endpoint: Endpoint,
}

impl TuicClient {
    /// Create a reusable TUIC v5 outbound client.
    pub fn new(config: TuicClientConfig) -> Self {
        let shard_count = config.endpoint_shards.clamp(1, MAX_CLIENT_SESSIONS);
        let sessions = (0..shard_count).map(|_| Mutex::new(None)).collect();
        Self {
            config,
            sessions,
            next_session: AtomicUsize::new(0),
        }
    }

    /// Open a TUIC TCP proxy stream to `dest`.
    pub async fn connect_and_dial(&self, dest: &Address) -> Result<BoxedStream, ProxyError> {
        let shard = self.next_session.fetch_add(1, Ordering::Relaxed) % self.sessions.len();
        let session = self.session(shard).await?;
        let (mut send, recv) = timeout(OPEN_STREAM_TIMEOUT, session.conn.open_bi())
            .await
            .map_err(|_| ProxyError::Timeout)?
            .map_err(|e| ProxyError::Transport(format!("open TUIC stream: {e}")))?;
        write_connect_command(&mut send, dest).await?;
        Ok(Box::new(ReunionStream::new(recv, send)))
    }

    async fn session(&self, shard: usize) -> Result<Arc<TuicClientSession>, ProxyError> {
        let mut guard = self.sessions[shard].lock().await;
        if let Some(session) = guard.as_ref() {
            if session.conn.close_reason().is_none() {
                return Ok(Arc::clone(session));
            }
        }
        let endpoint = build_client_endpoint_with_alpn_and_socket(
            self.config.skip_cert_verify,
            &[b"h3".to_vec()],
            self.config.socket,
        )
        .map_err(|e| ProxyError::Transport(format!("TUIC client endpoint: {e}")))?;
        let conn = endpoint
            .connect(self.config.server, &self.config.server_name)
            .map_err(|e| ProxyError::Transport(format!("TUIC QUIC connect: {e}")))?
            .await
            .map_err(|e| ProxyError::Transport(format!("TUIC QUIC handshake: {e}")))?;
        write_authenticate_command(&conn, self.config.uuid, &self.config.password).await?;
        let session = Arc::new(TuicClientSession {
            conn,
            _endpoint: endpoint,
        });
        *guard = Some(Arc::clone(&session));
        Ok(session)
    }
}

/// Outbound handler that dials destinations through a TUIC v5 client.
pub struct TuicOutboundHandler {
    client: Arc<TuicClient>,
    udp_pool: Option<Arc<udp_pool::Pool>>,
    tag: String,
}

impl TuicOutboundHandler {
    /// Create an outbound handler that dials destinations via TUIC v5.
    pub fn new(config: TuicClientConfig, tag: String) -> Arc<Self> {
        Self::build(config, tag, false)
    }

    /// Opt into a UDP-only connection pool. TCP retains its existing cache;
    /// standalone UDP sessions and the default constructor remain dedicated.
    /// Configuration/schema integration is separate from this library opt-in.
    pub fn new_with_udp_pool(config: TuicClientConfig, tag: String) -> Arc<Self> {
        Self::build(config, tag, true)
    }

    /// Use the TUIC v5 QUIC stream relay mode on pooled UDP associations.
    pub fn new_with_udp_stream_pool(
        config: TuicClientConfig,
        tag: String,
        associations_per_connection: Option<std::num::NonZeroUsize>,
    ) -> Arc<Self> {
        Arc::new(Self {
            udp_pool: Some(Arc::new(udp_pool::Pool::new_stream(
                config.clone(),
                associations_per_connection,
            ))),
            client: Arc::new(TuicClient::new(config)),
            tag,
        })
    }

    /// Bound how many active UDP associations share each QUIC connection.
    pub fn new_with_bounded_udp_pool(
        config: TuicClientConfig,
        tag: String,
        associations_per_connection: std::num::NonZeroUsize,
    ) -> Arc<Self> {
        Arc::new(Self {
            udp_pool: Some(Arc::new(udp_pool::Pool::new_bounded(
                config.clone(),
                associations_per_connection,
            ))),
            client: Arc::new(TuicClient::new(config)),
            tag,
        })
    }

    fn build(config: TuicClientConfig, tag: String, pooled: bool) -> Arc<Self> {
        Arc::new(Self {
            udp_pool: pooled.then(|| Arc::new(udp_pool::Pool::new_native(config.clone()))),
            client: Arc::new(TuicClient::new(config)),
            tag,
        })
    }
}

#[async_trait::async_trait]
impl OutboundHandler for TuicOutboundHandler {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn open_udp_session(
        &self,
        _ctx: &Context,
        dest: &Address,
    ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        if !self.client.config.enable_udp {
            return Err(ProxyError::Protocol("TUIC native UDP disabled".into()));
        }
        encode_udp_packet(&TuicUdpPacket {
            assoc_id: 0,
            pkt_id: 0,
            addr: dest.clone(),
            data: Bytes::new(),
        })?;
        if let Some(pool) = &self.udp_pool {
            return Ok(Some(pool.open(dest.clone()).await?));
        }
        let session = TuicUdpSession::connect(&self.client.config).await?;
        Ok(Some(Arc::new(TuicOutboundUdpSession {
            session,
            destination: dest.clone(),
        })))
    }

    async fn connect(&self, _ctx: &Context, dest: &Address) -> Result<BoxedStream, ProxyError> {
        self.client.connect_and_dial(dest).await
    }
}

async fn write_authenticate_command(
    conn: &Connection,
    uuid: Uuid,
    password: &str,
) -> Result<(), ProxyError> {
    let mut send = conn
        .open_uni()
        .await
        .map_err(|e| ProxyError::Transport(format!("open TUIC auth stream: {e}")))?;
    let token = export_token(conn, uuid, password)
        .map_err(|e| ProxyError::Transport(format!("export TUIC token: {e:?}")))?;
    send.write_all(&[TUIC_VERSION, CMD_AUTHENTICATE])
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))?;
    send.write_all(uuid.as_bytes())
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))?;
    send.write_all(&token)
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))?;
    send.finish()
        .map_err(|e| ProxyError::Transport(format!("finish TUIC auth stream: {e}")))?;
    Ok(())
}

fn export_token(
    conn: &Connection,
    uuid: Uuid,
    password: &str,
) -> Result<[u8; 32], quinn::crypto::ExportKeyingMaterialError> {
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())?;
    Ok(token)
}

async fn write_connect_command(send: &mut SendStream, dest: &Address) -> Result<(), ProxyError> {
    let mut buf = BytesMut::new();
    buf.put_u8(TUIC_VERSION);
    buf.put_u8(CMD_CONNECT);
    encode_address(&mut buf, Some(dest))?;
    send.write_all(&buf)
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))
}

async fn read_connect_command(recv: &mut RecvStream) -> Result<Address, ProxyError> {
    let mut header = [0u8; 2];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))?;
    validate_header(header, CMD_CONNECT)?;
    decode_address_from_stream(recv, false).await
}

fn validate_header(header: [u8; 2], expected_type: u8) -> Result<(), ProxyError> {
    if header[0] != TUIC_VERSION {
        return Err(ProxyError::Protocol(format!(
            "unsupported TUIC version 0x{:02x}",
            header[0]
        )));
    }
    if header[1] != expected_type {
        return Err(ProxyError::Protocol(format!(
            "unexpected TUIC command type 0x{:02x}",
            header[1]
        )));
    }
    Ok(())
}

fn encode_address(buf: &mut BytesMut, addr: Option<&Address>) -> Result<(), ProxyError> {
    match addr {
        None => buf.put_u8(ADDR_NONE),
        Some(Address::Domain(host, port)) => {
            let bytes = host.as_bytes();
            if bytes.len() > u8::MAX as usize {
                return Err(ProxyError::Protocol("TUIC domain too long".into()));
            }
            buf.put_u8(ADDR_DOMAIN);
            buf.put_u8(bytes.len() as u8);
            buf.extend_from_slice(bytes);
            buf.put_u16(*port);
        }
        Some(Address::Ipv4(ip, port)) => {
            buf.put_u8(ADDR_IPV4);
            buf.extend_from_slice(&ip.octets());
            buf.put_u16(*port);
        }
        Some(Address::Ipv6(ip, port)) => {
            buf.put_u8(ADDR_IPV6);
            buf.extend_from_slice(&ip.octets());
            buf.put_u16(*port);
        }
    }
    Ok(())
}

async fn decode_address_from_stream(
    recv: &mut RecvStream,
    allow_none: bool,
) -> Result<Address, ProxyError> {
    let mut typ = [0u8; 1];
    recv.read_exact(&mut typ)
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))?;
    match typ[0] {
        ADDR_NONE if allow_none => Err(ProxyError::Protocol("TUIC address none".into())),
        ADDR_DOMAIN => {
            let mut len = [0u8; 1];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| ProxyError::Transport(e.to_string()))?;
            let mut host = vec![0u8; len[0] as usize];
            recv.read_exact(&mut host)
                .await
                .map_err(|e| ProxyError::Transport(e.to_string()))?;
            let port = read_u16(recv).await?;
            let host = String::from_utf8(host)
                .map_err(|e| ProxyError::Protocol(format!("bad TUIC domain: {e}")))?;
            Ok(Address::Domain(host, port))
        }
        ADDR_IPV4 => {
            let mut octets = [0u8; 4];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| ProxyError::Transport(e.to_string()))?;
            let port = read_u16(recv).await?;
            Ok(Address::Ipv4(Ipv4Addr::from(octets), port))
        }
        ADDR_IPV6 => {
            let mut octets = [0u8; 16];
            recv.read_exact(&mut octets)
                .await
                .map_err(|e| ProxyError::Transport(e.to_string()))?;
            let port = read_u16(recv).await?;
            Ok(Address::Ipv6(Ipv6Addr::from(octets), port))
        }
        other => Err(ProxyError::Protocol(format!(
            "unsupported TUIC address type 0x{other:02x}"
        ))),
    }
}

async fn read_u16(recv: &mut RecvStream) -> Result<u16, ProxyError> {
    let mut raw = [0u8; 2];
    recv.read_exact(&mut raw)
        .await
        .map_err(|e| ProxyError::Transport(e.to_string()))?;
    Ok(u16::from_be_bytes(raw))
}

/// TUIC v5 UDP packet command payload carried in QUIC DATAGRAM frames.
#[derive(Debug, Clone)]
pub struct TuicUdpPacket {
    /// UDP association identifier.
    pub assoc_id: u16,
    /// Packet sequence identifier within the association.
    pub pkt_id: u16,
    /// Destination or source address encoded in the packet command.
    pub addr: Address,
    /// UDP payload bytes.
    pub data: Bytes,
}

/// Encode a TUIC v5 UDP packet command for QUIC DATAGRAM transmission.
pub fn encode_udp_packet(packet: &TuicUdpPacket) -> Result<Bytes, ProxyError> {
    let mut buf = BytesMut::new();
    buf.put_u8(TUIC_VERSION);
    buf.put_u8(CMD_PACKET);
    buf.put_u16(packet.assoc_id);
    buf.put_u16(packet.pkt_id);
    buf.put_u8(1); // one fragment
    buf.put_u8(0); // first fragment
    if packet.data.len() > u16::MAX as usize {
        return Err(ProxyError::Protocol("TUIC UDP packet too large".into()));
    }
    buf.put_u16(packet.data.len() as u16);
    encode_address(&mut buf, Some(&packet.addr))?;
    buf.extend_from_slice(&packet.data);
    Ok(buf.freeze())
}

/// Fragment a complete TUIC packet for the current native QUIC datagram limit.
pub fn encode_udp_fragments(
    packet: &TuicUdpPacket,
    limit: usize,
) -> Result<Vec<Bytes>, ProxyError> {
    if packet.data.len() > crate::udp_fragment::MAX_UDP_SIZE {
        return Err(ProxyError::Protocol(
            "TUIC UDP payload exceeds 65507 bytes".into(),
        ));
    }
    let header = encode_udp_packet(&TuicUdpPacket {
        data: Bytes::new(),
        ..packet.clone()
    })?
    .len();
    let capacity = limit
        .checked_sub(header)
        .filter(|size| *size > 0)
        .ok_or_else(|| {
            ProxyError::Protocol("TUIC datagram limit cannot fit address and payload".into())
        })?;
    let total = packet.data.len().div_ceil(capacity).max(1);
    let total = u8::try_from(total)
        .map_err(|_| ProxyError::Protocol("TUIC requires more than 255 fragments".into()))?;
    let mut fragments = Vec::with_capacity(usize::from(total));
    for index in 0..total {
        let start = usize::from(index) * capacity;
        let data = packet
            .data
            .slice(start..(start + capacity).min(packet.data.len()));
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[TUIC_VERSION, CMD_PACKET]);
        buf.put_u16(packet.assoc_id);
        buf.put_u16(packet.pkt_id);
        buf.put_u8(total);
        buf.put_u8(index);
        buf.put_u16(data.len() as u16);
        encode_address(&mut buf, if index == 0 { Some(&packet.addr) } else { None })?;
        buf.extend_from_slice(&data);
        fragments.push(buf.freeze());
    }
    Ok(fragments)
}

struct UdpFragment {
    assoc_id: u16,
    packet_id: u16,
    total: u8,
    index: u8,
    address: Option<Address>,
    data: Bytes,
}
fn decode_udp_fragment(mut raw: Bytes) -> Result<UdpFragment, ProxyError> {
    if raw.len() < 11 || raw[0] != TUIC_VERSION || raw[1] != CMD_PACKET {
        return Err(ProxyError::Protocol("invalid TUIC packet header".into()));
    }
    raw.advance(2);
    let assoc_id = raw.get_u16();
    let packet_id = raw.get_u16();
    let total = raw.get_u8();
    let index = raw.get_u8();
    let size = usize::from(raw.get_u16());
    if total == 0 || index >= total {
        return Err(ProxyError::Protocol(
            "invalid TUIC fragment index/count".into(),
        ));
    }
    let address = if index == 0 {
        Some(decode_address_from_buf(&mut raw, false)?)
    } else {
        if raw.get_u8() != ADDR_NONE {
            return Err(ProxyError::Protocol(
                "TUIC continuation fragment must omit address".into(),
            ));
        }
        None
    };
    if raw.len() != size {
        return Err(ProxyError::Protocol(
            "TUIC fragment payload size mismatch".into(),
        ));
    }
    Ok(UdpFragment {
        assoc_id,
        packet_id,
        total,
        index,
        address,
        data: raw,
    })
}
fn reassemble_udp_fragment(
    assembler: &mut crate::udp_fragment::Reassembler<Address>,
    raw: Bytes,
) -> Result<Option<TuicUdpPacket>, ProxyError> {
    let fragment = decode_udp_fragment(raw)?;
    Ok(assembler
        .push(
            (u32::from(fragment.assoc_id), fragment.packet_id),
            fragment.total,
            fragment.index,
            fragment.address,
            fragment.data,
            Instant::now(),
        )?
        .map(|(addr, data)| TuicUdpPacket {
            assoc_id: fragment.assoc_id,
            pkt_id: fragment.packet_id,
            addr,
            data,
        }))
}

/// Convenience decoder for a complete unfragmented TUIC UDP packet.
pub fn decode_udp_packet(raw: Bytes) -> Result<TuicUdpPacket, ProxyError> {
    reassemble_udp_fragment(&mut crate::udp_fragment::Reassembler::default(), raw)?
        .ok_or_else(|| ProxyError::Protocol("TUIC packet requires reassembly".into()))
}

fn decode_address_from_buf(raw: &mut Bytes, allow_none: bool) -> Result<Address, ProxyError> {
    if !raw.has_remaining() {
        return Err(ProxyError::Protocol("TUIC address missing".into()));
    }
    match raw.get_u8() {
        ADDR_NONE if allow_none => Err(ProxyError::Protocol("TUIC address none".into())),
        ADDR_DOMAIN => {
            if raw.remaining() < 1 {
                return Err(ProxyError::Protocol("TUIC domain length missing".into()));
            }
            let len = raw.get_u8() as usize;
            if raw.remaining() < len + 2 {
                return Err(ProxyError::Protocol("TUIC domain address truncated".into()));
            }
            let host = raw.copy_to_bytes(len);
            let port = raw.get_u16();
            let host = String::from_utf8(host.to_vec())
                .map_err(|e| ProxyError::Protocol(format!("bad TUIC domain: {e}")))?;
            Ok(Address::Domain(host, port))
        }
        ADDR_IPV4 => {
            if raw.remaining() < 6 {
                return Err(ProxyError::Protocol("TUIC IPv4 address truncated".into()));
            }
            let mut octets = [0u8; 4];
            raw.copy_to_slice(&mut octets);
            let port = raw.get_u16();
            Ok(Address::Ipv4(Ipv4Addr::from(octets), port))
        }
        ADDR_IPV6 => {
            if raw.remaining() < 18 {
                return Err(ProxyError::Protocol("TUIC IPv6 address truncated".into()));
            }
            let mut octets = [0u8; 16];
            raw.copy_to_slice(&mut octets);
            let port = raw.get_u16();
            Ok(Address::Ipv6(Ipv6Addr::from(octets), port))
        }
        other => Err(ProxyError::Protocol(format!(
            "unsupported TUIC address type 0x{other:02x}"
        ))),
    }
}

fn record_tuic_udp_event(event: &'static str) {
    metrics::counter!("blackwire_tuic_udp_events_total", "event" => event).increment(1);
}

fn record_tuic_udp_sessions(active: usize) {
    metrics::gauge!("blackwire_tuic_udp_sessions_active").set(active as f64);
}

struct TuicOutboundUdpSession {
    session: TuicUdpSession,
    destination: Address,
}
#[async_trait::async_trait]
impl UdpOutboundSession for TuicOutboundUdpSession {
    async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
        self.session.send(self.destination.clone(), &payload).await
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        let packet = self.session.recv().await?;
        Ok(UdpOutboundResponse {
            source: packet.addr,
            data: packet.data,
        })
    }
}

/// A client-side TUIC v5 native UDP session.
pub struct TuicUdpSession {
    conn: Connection,
    _endpoint: Endpoint,
    assoc_id: u16,
    next_packet_id: AtomicU16,
    reassembly: Mutex<crate::udp_fragment::Reassembler<Address>>,
}

impl Drop for TuicUdpSession {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"UDP flow closed");
    }
}

impl TuicUdpSession {
    /// Establish an authenticated TUIC v5 UDP association.
    pub async fn connect(config: &TuicClientConfig) -> Result<Self, ProxyError> {
        let endpoint = build_client_endpoint_with_alpn_and_socket(
            config.skip_cert_verify,
            &[b"h3".to_vec()],
            config.socket,
        )
        .map_err(|e| ProxyError::Transport(format!("TUIC client endpoint: {e}")))?;
        let conn = endpoint
            .connect(config.server, &config.server_name)
            .map_err(|e| ProxyError::Transport(format!("TUIC QUIC connect: {e}")))?
            .await
            .map_err(|e| ProxyError::Transport(format!("TUIC QUIC handshake: {e}")))?;
        write_authenticate_command(&conn, config.uuid, &config.password).await?;
        Ok(Self {
            conn,
            _endpoint: endpoint,
            assoc_id: rand::random(),
            next_packet_id: AtomicU16::new(1),
            reassembly: Mutex::new(crate::udp_fragment::Reassembler::default()),
        })
    }

    /// Return the underlying QUIC connection for advanced diagnostics.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Send one UDP datagram to `dest` through this TUIC association.
    pub async fn send(&self, dest: Address, data: &[u8]) -> Result<(), ProxyError> {
        let packet = TuicUdpPacket {
            assoc_id: self.assoc_id,
            pkt_id: self.next_packet_id.fetch_add(1, Ordering::Relaxed),
            addr: dest,
            data: Bytes::copy_from_slice(data),
        };
        let limit = self
            .conn
            .max_datagram_size()
            .ok_or_else(|| ProxyError::Protocol("peer does not support QUIC datagrams".into()))?;
        let fragments =
            encode_udp_fragments(&packet, limit.min(crate::quic::STABLE_UDP_DATAGRAM_LIMIT))?;
        timeout(OPEN_STREAM_TIMEOUT, async {
            for raw in fragments {
                self.conn.send_datagram_wait(raw).await.map_err(|error| {
                    ProxyError::Transport(format!("TUIC send_datagram: {error}"))
                })?;
            }
            Ok::<_, ProxyError>(())
        })
        .await
        .map_err(|_| ProxyError::Timeout)?
    }

    /// Receive the next UDP datagram for this TUIC association.
    pub async fn recv(&self) -> Result<TuicUdpPacket, ProxyError> {
        let mut reassembly = self.reassembly.lock().await;
        loop {
            let raw =
                self.conn.read_datagram().await.map_err(|error| {
                    ProxyError::Transport(format!("TUIC read_datagram: {error}"))
                })?;
            // Filter associations before allocating fragment state.
            if raw.len() < 4 || u16::from_be_bytes([raw[2], raw[3]]) != self.assoc_id {
                continue;
            }
            match reassemble_udp_fragment(&mut reassembly, raw) {
                Ok(Some(packet)) => return Ok(packet),
                Ok(None) | Err(_) => continue,
            }
        }
    }
}

/// Encode a TUIC v5 dissociate command for `assoc_id`.
pub fn encode_dissociate(assoc_id: u16) -> Bytes {
    let mut buf = BytesMut::new();
    buf.put_u8(TUIC_VERSION);
    buf.put_u8(CMD_DISSOCIATE);
    buf.put_u16(assoc_id);
    buf.freeze()
}

/// Encode a TUIC v5 heartbeat command.
pub fn encode_heartbeat() -> Bytes {
    Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_packet_roundtrips() {
        let packet = TuicUdpPacket {
            assoc_id: 7,
            pkt_id: 9,
            addr: Address::Domain("example.com".into(), 443),
            data: Bytes::from_static(b"hello"),
        };
        let encoded = encode_udp_packet(&packet).unwrap();
        let decoded = decode_udp_packet(encoded).unwrap();
        assert_eq!(decoded.assoc_id, 7);
        assert_eq!(decoded.pkt_id, 9);
        assert_eq!(decoded.addr, Address::Domain("example.com".into(), 443));
        assert_eq!(&decoded.data[..], b"hello");
    }

    #[test]
    fn fragments_use_address_only_in_zero_and_reassemble_reverse_order() {
        for addr in [
            Address::Ipv4(Ipv4Addr::LOCALHOST, 53),
            Address::Ipv6(Ipv6Addr::LOCALHOST, 53),
            Address::Domain("fragment.test".into(), 53),
        ] {
            for size in [0, 1, 4096, crate::udp_fragment::MAX_UDP_SIZE] {
                let packet = TuicUdpPacket {
                    assoc_id: 7,
                    pkt_id: 9,
                    addr: addr.clone(),
                    data: Bytes::from(vec![0xab; size]),
                };
                let fragments = encode_udp_fragments(&packet, 1200).unwrap();
                for (index, wire) in fragments.iter().enumerate() {
                    assert!(wire.len() <= 1200);
                    assert_eq!(&wire[..2], &[5, 2]);
                    assert_eq!(usize::from(wire[6]), fragments.len());
                    assert_eq!(usize::from(wire[7]), index);
                    if index > 0 {
                        assert_eq!(wire[10], ADDR_NONE);
                    }
                }
                let mut buffer = crate::udp_fragment::Reassembler::default();
                let mut result = None;
                for wire in fragments.into_iter().rev() {
                    result = reassemble_udp_fragment(&mut buffer, wire)
                        .unwrap()
                        .or(result);
                }
                let result = result.unwrap();
                assert_eq!(result.addr, addr);
                assert_eq!(result.data, packet.data);
                assert_eq!(result.assoc_id, packet.assoc_id);
                assert_eq!(result.pkt_id, packet.pkt_id);
            }
        }
        let packet = TuicUdpPacket {
            assoc_id: 1,
            pkt_id: 1,
            addr: Address::Ipv4(Ipv4Addr::LOCALHOST, 53),
            data: Bytes::from(vec![0; 65508]),
        };
        assert!(encode_udp_fragments(&packet, 1200).is_err());
        let bounded = TuicUdpPacket {
            data: Bytes::from(vec![0; 256]),
            ..packet.clone()
        };
        let header = encode_udp_packet(&TuicUdpPacket {
            data: Bytes::new(),
            ..bounded.clone()
        })
        .unwrap()
        .len();
        assert!(encode_udp_fragments(&bounded, header + 1).is_err());
        assert!(encode_udp_fragments(
            &TuicUdpPacket {
                data: Bytes::new(),
                ..packet
            },
            1
        )
        .is_err());
        let mut invalid = vec![5, 2, 0, 1, 0, 1, 2, 1, 0, 0, 1]; // continuation incorrectly carries IPv4 address
        invalid.extend_from_slice(&[127, 0, 0, 1, 0, 53]);
        assert!(decode_udp_fragment(Bytes::from(invalid)).is_err());
        assert!(decode_udp_fragment(Bytes::from_static(&[
            5, 2, 0, 1, 0, 1, 1, 0, 0, 1, 1, 127, 0, 0, 1, 0, 53
        ]))
        .is_err());
    }
}
