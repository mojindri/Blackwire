//! Opt-in UDP-only pooling. Task closures retain registry/connection handles,
//! never the generation that owns their join handles.
use super::*;
use crate::quic_udp_pool::{EndpointBudget, EndpointOwner};
use crate::quic_udp_registry::{AssociationLease, AssociationRegistry, Delivery};
use futures::{stream::FuturesUnordered, StreamExt};
use tokio::sync::{mpsc, oneshot};

const CONTROL_CAPACITY: usize = 256;
const MAX_PACKET_STREAM_READS: usize = 64;
// Packet header (10), maximum encoded domain and port (259), and UDP payload.
const MAX_PACKET_STREAM_BYTES: usize = 10 + 259 + crate::udp_fragment::MAX_UDP_SIZE;
const RETIRE_TIMEOUT: Duration = Duration::from_secs(5);
const RETIRE_GRACE: Duration = Duration::from_millis(250);

struct Limits {
    generations: usize,
    wire_ids: u32,
    idle: Duration,
    sweep: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            generations: 8,
            wire_ids: u16::MAX.into(),
            idle: UDP_SESSION_IDLE,
            sweep: Duration::from_secs(1),
        }
    }
}
pub(super) struct Pool {
    config: TuicClientConfig,
    associations_per_connection: usize,
    spread_native: bool,
    stream_relay: bool,
    fragment_spacing: Duration,
    generations: Mutex<Vec<Arc<Generation>>>,
    limits: Limits,
    budget: Arc<EndpointBudget>,
}
impl Pool {
    pub(super) fn new(config: TuicClientConfig) -> Self {
        Self::with_limits(config, Limits::default())
    }
    pub(super) fn new_native(config: TuicClientConfig) -> Self {
        Self {
            associations_per_connection: 2,
            spread_native: true,
            fragment_spacing: Duration::from_millis(6),
            ..Self::new(config)
        }
    }
    pub(super) fn new_stream(
        config: TuicClientConfig,
        limit: Option<std::num::NonZeroUsize>,
    ) -> Self {
        Self {
            stream_relay: true,
            ..match limit {
                Some(limit) => Self::new_bounded(config, limit),
                None => Self::new(config),
            }
        }
    }
    pub(super) fn new_bounded(config: TuicClientConfig, limit: std::num::NonZeroUsize) -> Self {
        Self {
            associations_per_connection: limit.get().min(256),
            ..Self::new(config)
        }
    }
    fn with_limits(config: TuicClientConfig, limits: Limits) -> Self {
        // The worker starts on first endpoint creation, so constructing a handler
        // itself does not require an entered Tokio runtime.
        Self {
            config,
            associations_per_connection: 256,
            spread_native: false,
            stream_relay: false,
            fragment_spacing: Duration::ZERO,
            generations: Mutex::new(Vec::new()),
            budget: Arc::new(EndpointBudget::new(limits.generations)),
            limits,
        }
    }
    pub(super) async fn open(
        &self,
        destination: Address,
    ) -> Result<Arc<PooledSession>, ProxyError> {
        if !self.config.enable_udp {
            return Err(ProxyError::Protocol("TUIC native UDP disabled".into()));
        }
        encode_udp_packet(&TuicUdpPacket {
            assoc_id: 0,
            pkt_id: 0,
            addr: destination.clone(),
            data: Bytes::new(),
        })?;
        // Serialize creation so simultaneous opens cannot overrun the pool cap
        // or authenticate duplicate connections for the same admission slot.
        let mut generations = self.generations.lock().await;
        for generation in generations.iter() {
            if generation.registry.usage().draining {
                // Mark empty generations terminal; dropping them below drains
                // their final Dissociate controls before closing the connection.
                generation.registry.fail_if_empty("TUIC UDP IDs exhausted");
            }
        }
        generations
            .retain(|generation| !(generation.terminal() && Arc::strong_count(generation) == 1));
        let can_create = generations.len() < self.limits.generations && self.budget.available() > 0;
        // Spread bursts across congestion windows. Once the endpoint budget is
        // full, retain the original per-connection admission capacity.
        let hard_limit = if self.spread_native {
            256
        } else {
            self.associations_per_connection
        };
        let mut candidates = Vec::with_capacity(generations.len());
        for generation in &*generations {
            let usage = generation.registry.usage();
            if generation.terminal() || usage.draining || usage.active_associations >= hard_limit {
                continue;
            }
            candidates.push((usage.active_associations, generation));
        }
        if self.spread_native {
            candidates.sort_by_key(|(active, _)| *active);
        }
        let mut overflow = None;
        for (active, generation) in candidates {
            if self.spread_native && can_create && active >= self.associations_per_connection {
                overflow.get_or_insert(generation);
                continue;
            }
            if let Ok(lease) = generation.registry.register(destination.clone()) {
                return Ok(Arc::new(PooledSession {
                    generation: Arc::clone(generation),
                    lease,
                }));
            }
        }
        if generations.len() >= self.limits.generations {
            return Err(ProxyError::Transport(
                "TUIC UDP pool capacity reached".into(),
            ));
        }
        let result = Generation::connect(
            &self.config,
            &self.limits,
            Arc::clone(&self.budget),
            self.stream_relay,
            self.fragment_spacing,
        )
        .await;
        let generation = match result {
            Ok(generation) => Arc::new(generation),
            Err(error) => {
                // Some peers limit connections independently of associations.
                let Some(generation) = overflow else {
                    return Err(error);
                };
                let lease = generation
                    .registry
                    .register(destination)
                    .map_err(|_| error)?;
                return Ok(Arc::new(PooledSession {
                    generation: Arc::clone(generation),
                    lease,
                }));
            }
        };
        let lease = generation.registry.register(destination)?;
        generations.push(Arc::clone(&generation));
        Ok(Arc::new(PooledSession { generation, lease }))
    }
}

struct ConnectionOwner {
    conn: Connection,
    _endpoint: EndpointOwner,
}
impl Drop for ConnectionOwner {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"UDP generation closed");
    }
}
struct Generation {
    owner: Arc<ConnectionOwner>,
    stream_relay: bool,
    fragment_spacing: Duration,
    next_fragment: Mutex<tokio::time::Instant>,
    registry: Arc<AssociationRegistry>,
    control: mpsc::Sender<u16>,
    reader: tokio::task::JoinHandle<()>,
    control_task: tokio::task::JoinHandle<()>,
    retire: Option<oneshot::Sender<Instant>>,
}
impl Drop for Generation {
    fn drop(&mut self) {
        let stats = self.owner.conn.stats();
        metrics::counter!("blackwire_tuic_udp_events_total", "event" => "pool_quic_lost_packets")
            .increment(stats.path.lost_packets);
        metrics::counter!("blackwire_tuic_udp_events_total", "event" => "pool_quic_tx_datagrams")
            .increment(stats.udp_tx.datagrams);
        metrics::counter!("blackwire_tuic_udp_events_total", "event" => "pool_quic_rx_datagrams")
            .increment(stats.udp_rx.datagrams);
        metrics::counter!("blackwire_tuic_udp_events_total", "event" => "pool_quic_tx_frames")
            .increment(stats.frame_tx.datagram);
        metrics::counter!("blackwire_tuic_udp_events_total", "event" => "pool_quic_rx_frames")
            .increment(stats.frame_rx.datagram);
        metrics::counter!("blackwire_tuic_udp_events_total", "event" => "pool_quic_black_holes")
            .increment(stats.path.black_holes_detected);
        metrics::counter!("blackwire_tuic_udp_events_total", "event" => "pool_quic_final_mtu_bytes")
            .increment(u64::from(stats.path.current_mtu));
        self.registry.fail("TUIC UDP generation dropped");
        self.reader.abort();
        if let Some(retire) = self.retire.take() {
            let _ = retire.send(Instant::now());
        }
        // The existing control worker retains the owner/reservation while it
        // drains, with RETIRE_TIMEOUT as a bound. It never retains Generation.
    }
}
impl Generation {
    fn terminal(&self) -> bool {
        self.owner.conn.close_reason().is_some()
            || self.registry.usage().terminal
            || self.reader.is_finished()
            || self.control_task.is_finished()
    }
    async fn connect(
        config: &TuicClientConfig,
        limits: &Limits,
        budget: Arc<EndpointBudget>,
        stream_relay: bool,
        fragment_spacing: Duration,
    ) -> Result<Self, ProxyError> {
        let owner = timeout(OPEN_STREAM_TIMEOUT, async {
            let permit = budget.reserve()?;
            let endpoint = build_client_endpoint_with_alpn_and_socket(
                config.skip_cert_verify,
                &[b"h3".to_vec()],
                config.socket,
            )
            .map_err(|error| ProxyError::Transport(format!("TUIC pooled endpoint: {error}")))?;
            let endpoint = budget.own(endpoint, permit);
            let conn = endpoint
                .endpoint
                .connect(config.server, &config.server_name)
                .map_err(|error| ProxyError::Transport(format!("TUIC pooled connect: {error}")))?
                .await
                .map_err(|error| {
                    ProxyError::Transport(format!("TUIC pooled handshake: {error}"))
                })?;
            let owner = ConnectionOwner {
                conn,
                _endpoint: endpoint,
            };
            // The owner closes authenticated connections even if setup is canceled.
            write_authenticate_command(&owner.conn, config.uuid, &config.password).await?;
            Ok::<_, ProxyError>(owner)
        })
        .await
        .map_err(|_| ProxyError::Timeout)??;
        let registry = Arc::new(AssociationRegistry::new(limits.wire_ids)?);
        let owner = Arc::new(owner);
        let (control, receiver) = mpsc::channel(CONTROL_CAPACITY);
        let (retire, retired) = oneshot::channel();
        let reader = tokio::spawn(read_datagrams(
            owner.conn.clone(),
            Arc::clone(&registry),
            limits.idle,
            limits.sweep,
            stream_relay,
        ));
        let control_owner = Arc::clone(&owner);
        let control_task = tokio::spawn(async move {
            let control_conn = control_owner.conn.clone();
            let drain = async move {
                send_controls(control_conn.clone(), receiver).await;
                // TUIC has no application acknowledgement for Dissociate.
                // A FIN acknowledgement proves transport receipt only; give
                // the peer's command handlers a bounded processing interval
                // before CONNECTION_CLOSE can cancel their session context.
                if control_conn.close_reason().is_none() {
                    tokio::select! {
                        _ = tokio::time::sleep(RETIRE_GRACE) => {},
                        _ = control_conn.closed() => {},
                    }
                }
            };
            tokio::pin!(drain);
            tokio::select! {
                _ = &mut drain => {},
                started = retired => {
                    let started = started.unwrap_or_else(|_| Instant::now());
                    let deadline = tokio::time::Instant::from_std(started + RETIRE_TIMEOUT);
                    if tokio::time::timeout_at(deadline, &mut drain).await.is_err() {
                        record_tuic_udp_event("pool_control_retire_timeout");
                    }
                }
            }
            drop(control_owner);
        });
        Ok(Self {
            owner,
            stream_relay,
            fragment_spacing,
            next_fragment: Mutex::new(tokio::time::Instant::now()),
            registry,
            control,
            reader,
            control_task,
            retire: Some(retire),
        })
    }
}
async fn read_datagrams(
    conn: Connection,
    registry: Arc<AssociationRegistry>,
    idle: Duration,
    sweep: Duration,
    stream_relay: bool,
) {
    let mut timer = tokio::time::interval(sweep);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut empty_since = Some(Instant::now());
    let mut registrations = 0;
    let mut packet_streams = FuturesUnordered::new();
    loop {
        let raw = tokio::select! {
            raw = conn.read_datagram(), if !stream_relay => match raw {
                Ok(raw) => Some(raw),
                Err(error) => {
                    registry.fail(format!("TUIC pooled connection lost: {error}"));
                    break;
                }
            },
            stream = conn.accept_uni(), if stream_relay && packet_streams.len() < MAX_PACKET_STREAM_READS => {
                let mut stream = match stream {
                    Ok(stream) => stream,
                    Err(error) => {
                        registry.fail(format!("TUIC pooled connection lost: {error}"));
                        break;
                    }
                };
                packet_streams.push(async move {
                    timeout(OPEN_STREAM_TIMEOUT, stream.read_to_end(MAX_PACKET_STREAM_BYTES)).await
                });
                continue;
            }
            result = packet_streams.next(), if !packet_streams.is_empty() => {
                match result {
                    Some(Ok(Ok(raw))) => Some(Bytes::from(raw)),
                    _ => {
                        record_tuic_udp_event("pool_decode_drop");
                        None
                    }
                }
            }
            _ = timer.tick() => {
                let now = Instant::now();
                registry.expire_fragments(now);
                let usage = registry.usage();
                if usage.registrations != registrations {
                    registrations = usage.registrations;
                    empty_since = None;
                }
                if usage.active_associations == 0 {
                    let since = empty_since.get_or_insert(now);
                    if now.saturating_duration_since(*since) >= idle && registry.fail_if_empty("TUIC UDP pool idle") {
                        conn.close(0u32.into(), b"UDP pool idle");
                        break;
                    }
                } else { empty_since = None; }
                continue;
            }
        };
        let Some(raw) = raw else {
            continue;
        };
        if raw.as_ref() == [TUIC_VERSION, CMD_HEARTBEAT] {
            continue;
        }
        record_tuic_udp_event("pool_wire_rx");
        let fragment = match decode_udp_fragment(raw) {
            Ok(fragment) => fragment,
            Err(_) => {
                record_tuic_udp_event("pool_decode_drop");
                continue;
            }
        };
        match registry.push_fragment(
            registry.wire_key(fragment.assoc_id.into()),
            fragment.packet_id,
            fragment.total,
            fragment.index,
            fragment.address,
            fragment.data,
            Instant::now(),
        ) {
            Ok(Delivery::Queued) => record_tuic_udp_event("pool_packet_queued"),
            Ok(Delivery::Incomplete) => record_tuic_udp_event("pool_fragment_incomplete"),
            Ok(Delivery::Dropped(_)) => record_tuic_udp_event("pool_reply_queue_drop"),
            Err(_) => record_tuic_udp_event("pool_fragment_drop"),
        }
    }
}
async fn send_controls(conn: Connection, mut receiver: mpsc::Receiver<u16>) {
    let mut acknowledgements = FuturesUnordered::new();
    let mut receiving = true;
    while receiving || !acknowledgements.is_empty() {
        tokio::select! {
            _ = conn.closed() => break,
            result = acknowledgements.next(), if !acknowledgements.is_empty() => {
                if !matches!(result, Some(Ok(None))) {
                    record_tuic_udp_event("pool_control_send_failed");
                }
            }
            id = receiver.recv(), if receiving && acknowledgements.len() < CONTROL_CAPACITY => {
                let Some(id) = id else { receiving = false; continue; };
                let result = timeout(OPEN_STREAM_TIMEOUT, async {
                    let mut stream = conn.open_uni().await.map_err(|error| ProxyError::Transport(error.to_string()))?;
                    stream.write_all(&encode_dissociate(id)).await.map_err(|error| ProxyError::Transport(error.to_string()))?;
                    stream.finish().map_err(|error| ProxyError::Transport(error.to_string()))?;
                    Ok::<_, ProxyError>(stream.stopped())
                }).await;
                match result {
                    Ok(Ok(acknowledged)) => acknowledgements.push(acknowledged),
                    _ => record_tuic_udp_event("pool_control_send_failed"),
                }
            }
        }
    }
}

pub(super) struct PooledSession {
    generation: Arc<Generation>,
    lease: AssociationLease,
}

// Quinn finishes a stream on drop by default. Reset canceled sends so the peer
// does not receive a truncated Packet command as a successfully finished stream.
struct PacketStream {
    send: SendStream,
    finished: bool,
}
impl Drop for PacketStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.send.reset(0u32.into());
        }
    }
}

impl Drop for PooledSession {
    fn drop(&mut self) {
        // Unregister before sending control: late replies allocate no local state.
        self.lease.close();
        if self
            .generation
            .control
            .try_send(self.lease.key().wire_id() as u16)
            .is_err()
        {
            record_tuic_udp_event("pool_control_queue_drop");
        }
    }
}
#[async_trait::async_trait]
impl UdpOutboundSession for PooledSession {
    async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
        let conn = &self.generation.owner.conn;
        let packet = TuicUdpPacket {
            assoc_id: self.lease.key().wire_id() as u16,
            pkt_id: self.lease.next_packet_id()?,
            addr: self.lease.destination().clone(),
            data: payload,
        };
        if self.generation.stream_relay {
            if packet.data.len() > crate::udp_fragment::MAX_UDP_SIZE {
                return Err(ProxyError::Protocol(
                    "TUIC UDP payload exceeds 65507 bytes".into(),
                ));
            }
            let wire = encode_udp_packet(&packet)?;
            timeout(OPEN_STREAM_TIMEOUT, async {
                let send = conn.open_uni().await.map_err(|error| {
                    ProxyError::Transport(format!("TUIC pooled open packet stream: {error}"))
                })?;
                let mut stream = PacketStream {
                    send,
                    finished: false,
                };
                stream.send.write_chunk(wire).await.map_err(|error| {
                    ProxyError::Transport(format!("TUIC pooled write packet stream: {error}"))
                })?;
                stream.send.finish().map_err(|error| {
                    ProxyError::Transport(format!("TUIC pooled finish packet stream: {error}"))
                })?;
                stream.finished = true;
                Ok::<_, ProxyError>(())
            })
            .await
            .map_err(|_| ProxyError::Timeout)??;
            record_tuic_udp_event("pool_wire_tx");
        } else {
            let limit = conn.max_datagram_size().ok_or_else(|| {
                ProxyError::Protocol("peer does not support QUIC datagrams".into())
            })?;
            let fragments =
                encode_udp_fragments(&packet, limit.min(crate::quic::STABLE_UDP_DATAGRAM_LIMIT))?;
            let pace = fragments.len() > 1 && !self.generation.fragment_spacing.is_zero();
            timeout(OPEN_STREAM_TIMEOUT, async {
                for wire in fragments {
                    let mut next = if pace {
                        let next = self.generation.next_fragment.lock().await;
                        tokio::time::sleep_until(*next).await;
                        Some(next)
                    } else {
                        None
                    };
                    conn.send_datagram_wait(wire).await.map_err(|error| {
                        ProxyError::Transport(format!("TUIC pooled send: {error}"))
                    })?;
                    if let Some(next) = &mut next {
                        **next = tokio::time::Instant::now() + self.generation.fragment_spacing;
                    }
                    record_tuic_udp_event("pool_wire_tx");
                }
                Ok::<_, ProxyError>(())
            })
            .await
            .map_err(|_| ProxyError::Timeout)??;
        }
        record_tuic_udp_event("pool_packet_sent");
        Ok(())
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        self.lease.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::task::JoinSet;

    struct PeerOwner(tokio::task::JoinHandle<()>);
    impl Drop for PeerOwner {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    async fn server() -> (SocketAddr, mpsc::Receiver<Connection>, PeerOwner) {
        let (cert, key) = crate::quic::dev_self_signed().unwrap();
        let endpoint =
            crate::quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key)
                .unwrap();
        let address = endpoint.local_addr().unwrap();
        let (sender, receiver) = mpsc::channel(8);
        let owner = PeerOwner(tokio::spawn(async move {
            let mut children = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = children.join_next(), if !children.is_empty() => {},
                    incoming = endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        let sender = sender.clone();
                        children.spawn(async move {
                            let conn = incoming.await.unwrap();
                            let mut auth = conn.accept_uni().await.unwrap();
                            let raw = auth.read_to_end(128).await.unwrap();
                            assert_eq!(&raw[..2], &[5, 0]);
                            let uuid = Uuid::from_u128(1);
                            assert_eq!(&raw[2..18], uuid.as_bytes());
                            let mut token = [0; 32];
                            conn.export_keying_material(&mut token, uuid.as_bytes(), b"secret").unwrap();
                            if raw[18..] != token {
                                conn.close(1u32.into(), b"bad authentication");
                                return;
                            }
                            sender.send(conn.clone()).await.unwrap();
                            super::super::udp_relay::serve(conn, None, Arc::from("pool-peer"), super::super::udp_relay::tests::direct_dispatcher()).await;
                        });
                    }
                }
            }
        }));
        (address, receiver, owner)
    }
    fn config(server: SocketAddr) -> TuicClientConfig {
        TuicClientConfig {
            server,
            server_name: "localhost".into(),
            uuid: Uuid::from_u128(1),
            password: "secret".into(),
            skip_cert_verify: true,
            endpoint_shards: 1,
            socket: QuicSocketConfig::default(),
            enable_udp: true,
        }
    }

    #[tokio::test]
    async fn native_pool_spreads_flows_without_reducing_capacity() {
        let (address, _accepted, _peer) = server().await;
        let pool = Pool::new_native(config(address));
        let mut flows = Vec::new();
        for _ in 0..17 {
            flows.push(
                pool.open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53))
                    .await
                    .unwrap(),
            );
        }
        let generations = pool.generations.lock().await;
        let mut loads: Vec<_> = generations
            .iter()
            .map(|generation| generation.registry.usage().active_associations)
            .collect();
        loads.sort_unstable();
        assert_eq!(loads, [2, 2, 2, 2, 2, 2, 2, 3]);
    }

    async fn received(peer: &UdpSocket) -> (Bytes, SocketAddr) {
        let mut buffer = vec![0; 65535];
        let (size, source) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        (Bytes::copy_from_slice(&buffer[..size]), source)
    }
    async fn wait_released(source: SocketAddr) {
        timeout(Duration::from_secs(6), async {
            loop {
                if std::net::UdpSocket::bind(source).is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("dissociation must release the peer socket");
    }

    #[tokio::test]
    async fn native_flows_share_auth_reassemble_and_drop_without_closing_each_other() {
        let (address, mut accepted, _peer) = server().await;
        let pool = Pool::new(config(address));
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = Address::from(peer.local_addr().unwrap());
        let (first, second) = tokio::join!(pool.open(dest.clone()), pool.open(dest));
        let first = first.unwrap();
        let second = second.unwrap();
        let conn = accepted.recv().await.unwrap();
        assert!(Arc::ptr_eq(&first.generation, &second.generation));
        assert_ne!(first.lease.key(), second.lease.key());
        assert_eq!(pool.generations.lock().await.len(), 1);
        let payload = Bytes::from(vec![0x42; 8192]);
        first.send(payload.clone()).await.unwrap();
        let (data, first_source) = received(&peer).await;
        assert_eq!(data, payload);
        second.send(Bytes::from_static(b"second")).await.unwrap();
        let (_, second_source) = received(&peer).await;
        assert_ne!(first_source.port(), second_source.port());
        // Cancel while fragments/replies are pending, then deliver all replies.
        assert!(timeout(Duration::from_millis(20), first.recv())
            .await
            .is_err());
        peer.send_to(&payload, first_source).await.unwrap();
        peer.send_to(b"", second_source).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), first.recv())
                .await
                .unwrap()
                .unwrap()
                .data,
            payload
        );
        assert!(timeout(Duration::from_secs(2), second.recv())
            .await
            .unwrap()
            .unwrap()
            .data
            .is_empty());
        drop(first);
        wait_released(first_source).await;
        assert!(conn.close_reason().is_none());
        second
            .send(Bytes::from_static(b"still alive"))
            .await
            .unwrap();
        let (data, source) = received(&peer).await;
        assert_eq!(source, second_source);
        assert_eq!(data.as_ref(), b"still alive");
        // Dropping the handler/pool cache lets live flow leases drain.
        drop(pool);
        peer.send_to(b"draining", second_source).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), second.recv())
                .await
                .unwrap()
                .unwrap()
                .data
                .as_ref(),
            b"draining"
        );
        let reader = second.generation.reader.abort_handle();
        let controls = second.generation.control_task.abort_handle();
        drop(second);
        timeout(Duration::from_secs(2), conn.closed())
            .await
            .unwrap();
        wait_released(second_source).await;
        timeout(Duration::from_secs(2), async {
            while !reader.is_finished() || !controls.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    async fn retired_controls(count: usize, peer_delay: Duration) {
        let (cert, key) = crate::quic::dev_self_signed().unwrap();
        let endpoint =
            crate::quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key)
                .unwrap();
        let address = endpoint.local_addr().unwrap();
        let (ready, accepted) = oneshot::channel();
        let peer = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let mut auth = conn.accept_uni().await.unwrap();
            let raw = auth.read_to_end(128).await.unwrap();
            assert_eq!(&raw[..2], &[TUIC_VERSION, CMD_AUTHENTICATE]);
            ready.send(()).unwrap();
            tokio::time::sleep(peer_delay).await;
            assert!(
                conn.close_reason().is_none(),
                "transport acknowledgements must not cancel delayed command processing"
            );
            let mut controls = std::collections::BTreeSet::new();
            while let Ok(mut stream) = conn.accept_uni().await {
                let raw = stream.read_to_end(4).await.unwrap();
                assert_eq!(&raw[..2], &[TUIC_VERSION, CMD_DISSOCIATE]);
                controls.insert(u16::from_be_bytes(raw[2..4].try_into().unwrap()));
            }
            controls
        });
        let pool = Pool::new(config(address));
        let mut flows = Vec::new();
        for _ in 0..count {
            flows.push(
                pool.open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53))
                    .await
                    .unwrap(),
            );
        }
        accepted.await.unwrap();
        let expected = flows
            .iter()
            .map(|flow| flow.lease.key().wire_id() as u16)
            .collect::<std::collections::BTreeSet<_>>();
        let worker = flows[0].generation.control_task.abort_handle();
        drop(pool);
        // All leases disappear in one scheduler turn, including the last one.
        // Closing the connection without delivering commands fails this test.
        drop(flows);
        let actual = timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(actual, expected);
        assert!(worker.is_finished());
    }

    #[tokio::test]
    async fn retired_generation_delivers_every_final_dissociate_before_close() {
        retired_controls(256, Duration::ZERO).await;
    }

    #[tokio::test]
    async fn retirement_allows_delayed_peer_command_processing_after_transport_ack() {
        retired_controls(1, Duration::from_millis(100)).await;
    }

    #[tokio::test]
    async fn stalled_control_acks_keep_endpoint_reserved_until_bounded_retirement() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (address, mut accepted, _peer) = server().await;
        let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = front.local_addr().unwrap();
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        back.connect(address).await.unwrap();
        let blackhole = Arc::new(AtomicBool::new(false));
        let dropped = Arc::clone(&blackhole);
        let proxy = PeerOwner(tokio::spawn(async move {
            let mut client = None;
            let mut up = vec![0; 65535];
            let mut down = vec![0; 65535];
            loop {
                tokio::select! {
                    result = front.recv_from(&mut up) => {
                        let (n, source) = result.unwrap();
                        client = Some(source);
                        back.send(&up[..n]).await.unwrap();
                    }
                    result = back.recv(&mut down) => {
                        let n = result.unwrap();
                        if !dropped.load(Ordering::SeqCst) {
                            front.send_to(&down[..n], client.unwrap()).await.unwrap();
                        }
                    }
                }
            }
        }));
        let pool = Pool::with_limits(
            config(proxy_address),
            Limits {
                generations: 1,
                ..Limits::default()
            },
        );
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let flow = pool
            .open(Address::from(echo.local_addr().unwrap()))
            .await
            .unwrap();
        let conn = accepted.recv().await.unwrap();
        flow.send(Bytes::from_static(b"peer-confirmed"))
            .await
            .unwrap();
        let (_, source) = received(&echo).await;
        echo.send_to(b"warm", source).await.unwrap();
        flow.recv().await.unwrap();
        // Drain outstanding acknowledgements before deliberately losing all
        // downstream packets, including acknowledgements of Dissociate.
        tokio::time::sleep(Duration::from_millis(100)).await;
        blackhole.store(true, Ordering::SeqCst);
        let budget = Arc::clone(&pool.budget);
        let owner = Arc::downgrade(&flow.generation.owner);
        let worker = flow.generation.control_task.abort_handle();
        drop(pool);
        drop(flow);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            owner.upgrade().is_some(),
            "endpoint must outlive unacknowledged controls"
        );
        assert_eq!(budget.available(), 0);
        assert!(
            budget.reserve().is_err(),
            "retirement cannot bypass endpoint admission"
        );
        timeout(RETIRE_TIMEOUT + Duration::from_secs(3), async {
            while owner.upgrade().is_some() || !worker.is_finished() || budget.available() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("stalled retirement must eventually release worker and reservation");
        assert_eq!(budget.available(), 1);
        drop(conn);
        drop(proxy);
    }

    #[tokio::test]
    async fn connection_loss_wakes_all_flows_and_new_opens_use_another_generation() {
        let (address, mut accepted, _peer) = server().await;
        let pool = Pool::new(config(address));
        let first = pool
            .open(Address::Domain("one.test".into(), 53))
            .await
            .unwrap();
        let second = pool
            .open(Address::Domain("two.test".into(), 53))
            .await
            .unwrap();
        let old = first.lease.key().generation();
        accepted
            .recv()
            .await
            .unwrap()
            .close(0u32.into(), b"injected loss");
        let (one, two) = timeout(Duration::from_secs(2), async {
            tokio::join!(first.recv(), second.recv())
        })
        .await
        .unwrap();
        assert!(one.is_err() && two.is_err());
        assert!(first.send(Bytes::from_static(b"no replay")).await.is_err());
        let third = pool
            .open(Address::Domain("three.test".into(), 53))
            .await
            .unwrap();
        assert_ne!(third.lease.key().generation(), old);
        accepted.recv().await.unwrap();
    }

    #[tokio::test]
    async fn id_exhaustion_respects_generation_cap_then_retires_empty_generation() {
        let (address, mut accepted, _peer) = server().await;
        let pool = Pool::with_limits(
            config(address),
            Limits {
                generations: 1,
                wire_ids: 1,
                ..Limits::default()
            },
        );
        let first = pool
            .open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53))
            .await
            .unwrap();
        let conn = accepted.recv().await.unwrap();
        let generation = first.lease.key().generation();
        assert!(pool
            .open(Address::Ipv4(Ipv4Addr::LOCALHOST, 54))
            .await
            .is_err());
        assert_eq!(pool.generations.lock().await.len(), 1);
        drop(first);
        let next = timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(next) = pool.open(Address::Ipv4(Ipv4Addr::LOCALHOST, 54)).await {
                    break next;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_ne!(next.lease.key().generation(), generation);
        timeout(Duration::from_secs(2), conn.closed())
            .await
            .unwrap();
        accepted.recv().await.unwrap();
    }

    #[tokio::test]
    async fn idle_timer_reuses_empty_connections_and_does_not_close_live_leases() {
        let (address, mut accepted, _peer) = server().await;
        let mut pool = Pool::new(config(address));
        pool.limits.idle = Duration::from_millis(50);
        pool.limits.sweep = Duration::from_millis(5);
        let first = pool
            .open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53))
            .await
            .unwrap();
        let conn = accepted.recv().await.unwrap();
        let generation = first.lease.key().generation();
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(conn.close_reason().is_none());
        drop(first);
        let next = pool
            .open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53))
            .await
            .unwrap();
        assert_eq!(next.lease.key().generation(), generation);
        drop(next);
        timeout(Duration::from_secs(2), conn.closed())
            .await
            .unwrap();
        let next = pool
            .open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53))
            .await
            .unwrap();
        assert_ne!(next.lease.key().generation(), generation);
        accepted.recv().await.unwrap();
    }

    #[tokio::test]
    async fn rejected_authentication_is_terminal_and_cancelled_setup_releases_endpoint() {
        let (address, _accepted, _peer) = server().await;
        let mut settings = config(address);
        settings.password = "wrong".into();
        let pool = Pool::new(settings);
        // TUIC has no auth acknowledgement: peer rejection arrives asynchronously.
        if let Ok(flow) = pool.open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53)).await {
            assert!(timeout(Duration::from_secs(2), flow.recv())
                .await
                .unwrap()
                .is_err());
            assert!(flow.generation.registry.usage().terminal);
            assert!(flow.send(Bytes::new()).await.is_err());
        }
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = Pool::with_limits(
            config(blackhole.local_addr().unwrap()),
            Limits {
                generations: 1,
                ..Limits::default()
            },
        );
        let mut pending = Box::pin(pool.open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53)));
        let mut buffer = [0; 2048];
        let source = timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = pending.as_mut() => panic!("blackhole handshake unexpectedly completed"),
                result = blackhole.recv_from(&mut buffer) => result.unwrap().1,
            }
        })
        .await
        .unwrap();
        drop(pending);
        assert!(pool.generations.try_lock().unwrap().is_empty());
        assert_eq!(pool.budget.available(), 0);
        assert!(timeout(
            Duration::from_millis(20),
            pool.open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53))
        )
        .await
        .unwrap()
        .is_err());
        wait_released(source).await;
        timeout(Duration::from_secs(1), async {
            while pool.budget.available() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn disabled_udp_and_invalid_destinations_do_not_create_a_generation() {
        let mut settings = config("127.0.0.1:9".parse().unwrap());
        settings.enable_udp = false;
        let pool = Pool::new(settings);
        assert!(pool
            .open(Address::Ipv4(Ipv4Addr::LOCALHOST, 53))
            .await
            .is_err());
        assert!(pool.generations.lock().await.is_empty());
        let pool = Pool::new(config("127.0.0.1:9".parse().unwrap()));
        assert!(pool
            .open(Address::Domain("x".repeat(256), 53))
            .await
            .is_err());
        assert!(pool.generations.lock().await.is_empty());
    }
}
