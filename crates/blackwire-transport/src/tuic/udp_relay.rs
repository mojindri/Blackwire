//! Connection-owned native UDP associations and post-auth control streams.
use super::*;
use blackwire_app::udp_relay::{
    routed_worker, Flow, UdpReplySink, FLOW_IDLE, FLOW_QUEUE, MAX_FLOWS,
};
use std::sync::{
    atomic::{AtomicBool, AtomicU16, Ordering},
    Mutex as StdMutex,
};
use tokio::{sync::mpsc, task::JoinSet};

const MAX_ASSOCIATIONS: usize = MAX_UDP_WORKERS_PER_CONN;
const QUEUE_PACKETS: usize = 16;
const PENDING_BYTES: usize = 2 * 1024 * 1024;
const CONTROL_READERS: usize = 16;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct ServiceOwner(pub tokio::task::JoinHandle<()>);
impl Drop for ServiceOwner {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct PendingPacket {
    packet: TuicUdpPacket,
    _bytes: OwnedSemaphorePermit,
}
struct Association {
    sender: mpsc::Sender<PendingPacket>,
    task: tokio::task::AbortHandle,
    last_used: Arc<StdMutex<Instant>>,
    active: Arc<Lifetime>,
}
// Finite wire ID space bounds tombstones to 8 KiB per connection.
struct ClosedIds([u64; 1024]);
impl ClosedIds {
    fn contains(&self, id: u16) -> bool {
        self.0[usize::from(id) / 64] & (1 << (id % 64)) != 0
    }
    fn insert(&mut self, id: u16) {
        self.0[usize::from(id) / 64] |= 1 << (id % 64);
    }
}

fn retire(
    associations: &mut HashMap<u16, Association>,
    reassembly: &mut crate::udp_fragment::Reassembler<Address>,
    id: u16,
) {
    if let Some(association) = associations.remove(&id) {
        association.active.retire();
        association.task.abort();
    }
    reassembly.remove_association(u32::from(id));
    record_tuic_udp_sessions(associations.len());
}

struct Limits {
    associations: usize,
    /// Reserve before routed-session open. Direct outbounds use one UDP socket;
    /// proxy outbounds additionally enforce their own socket/endpoint budgets.
    sockets: usize,
    idle: Duration,
    pending_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            associations: MAX_ASSOCIATIONS,
            sockets: MAX_UDP_SESSIONS_PER_CONN,
            idle: UDP_SESSION_IDLE,
            pending_bytes: PENDING_BYTES,
        }
    }
}

pub(super) async fn serve(
    conn: Connection,
    user: Option<Arc<str>>,
    tag: Arc<str>,
    dispatcher: Arc<dyn Dispatcher>,
) {
    serve_with_limits(conn, user, tag, dispatcher, Limits::default()).await;
}

async fn serve_with_limits(
    conn: Connection,
    user: Option<Arc<str>>,
    tag: Arc<str>,
    dispatcher: Arc<dyn Dispatcher>,
    limits: Limits,
) {
    let mut associations = HashMap::<u16, Association>::new();
    let mut closed = ClosedIds([0; 1024]);
    let sockets = Arc::new(Semaphore::new(limits.sockets));
    let bytes = Arc::new(Semaphore::new(limits.pending_bytes));
    let mut jobs = JoinSet::new();
    let mut controls = JoinSet::new();
    let mut reassembly = crate::udp_fragment::Reassembler::default();
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = conn.closed() => break,
            Some(_) = jobs.join_next(), if !jobs.is_empty() => {},
            Some(result) = controls.join_next(), if !controls.is_empty() => {
                if let Ok(Some(id)) = result {
                    closed.insert(id);
                    retire(&mut associations, &mut reassembly, id);
                    record_tuic_udp_event("dissociated");
                }
            }
            _ = timer.tick() => {
                let now = Instant::now();
                let expired: Vec<_> = associations.iter().filter_map(|(&id, association)| {
                    (association.task.is_finished()
                        || now.saturating_duration_since(*association.last_used.lock().unwrap()) >= limits.idle)
                        .then_some(id)
                }).collect();
                for id in expired {
                    retire(&mut associations, &mut reassembly, id);
                    record_tuic_udp_event(TUIC_UDP_SESSIONS_EVICTED);
                }
                reassembly.expire(now);
            }
            stream = conn.accept_uni(), if controls.len() < CONTROL_READERS => {
                let Ok(mut stream) = stream else { break };
                controls.spawn(async move {
                    // Require a complete, exact command; stalled streams cannot consume
                    // unlimited tasks or hold control capacity indefinitely.
                    let raw = timeout(CONTROL_TIMEOUT, stream.read_to_end(4)).await.ok()?.ok()?;
                    if raw.len() == 4 && raw[..2] == [TUIC_VERSION, CMD_DISSOCIATE] {
                        Some(u16::from_be_bytes([raw[2], raw[3]]))
                    } else {
                        record_tuic_udp_event("invalid_control");
                        None
                    }
                });
            }
            raw = conn.read_datagram() => {
                let Ok(raw) = raw else { break };
                if raw.as_ref() == [TUIC_VERSION, CMD_HEARTBEAT] {
                    record_tuic_udp_event("heartbeat");
                    continue;
                }
                record_tuic_udp_event(TUIC_UDP_RX);
                if raw.len() < 4 { continue }
                let id = u16::from_be_bytes([raw[2], raw[3]]);
                if closed.contains(id) {
                    record_tuic_udp_event("closed_association_drop");
                    continue;
                }
                let packet = match reassemble_udp_fragment(&mut reassembly, raw) {
                    Ok(Some(packet)) => packet,
                    Ok(None) => continue,
                    Err(error) => {
                        record_tuic_udp_event(TUIC_UDP_DECODE_FAILED);
                        debug!(%error, "TUIC UDP decode failed");
                        continue;
                    }
                };
                let permit = match Arc::clone(&bytes).try_acquire_many_owned(packet.data.len().max(1) as u32) {
                    Ok(permit) => permit,
                    Err(_) => { record_tuic_udp_event("queue_byte_limit_drop"); continue; }
                };
                if !associations.contains_key(&id) {
                    if associations.len() >= limits.associations || jobs.len() >= limits.associations {
                        record_tuic_udp_event(TUIC_UDP_WORKER_LIMIT_DROP);
                        continue;
                    }
                    let (sender, receiver) = mpsc::channel(QUEUE_PACKETS);
                    let last_used = Arc::new(StdMutex::new(Instant::now()));
                    let active = Arc::new(Lifetime::new());
                    let task = jobs.spawn(run_association(
                        conn.clone(), id, receiver, Arc::clone(&sockets),
                        Arc::clone(&last_used), user.clone(), Arc::clone(&tag), dispatcher.clone(), active.clone(),
                    ));
                    associations.insert(id, Association { sender, task, last_used, active });
                    record_tuic_udp_sessions(associations.len());
                }
                let association = &associations[&id];
                if association.sender.try_send(PendingPacket { packet, _bytes: permit }).is_err() {
                    record_tuic_udp_event("association_queue_drop");
                } else {
                    *association.last_used.lock().unwrap() = Instant::now();
                }
            }
        }
    }
    // Dropping a service also drops both JoinSets and aborts their children.
    // Normal connection termination additionally waits for resource release.
    controls.shutdown().await;
    jobs.shutdown().await;
    record_tuic_udp_sessions(0);
    record_tuic_udp_event(TUIC_UDP_READ_CLOSED);
}

// Retain the connection-wide byte reservation through per-destination queues
// and handler clones, instead of releasing it at the association queue boundary.
struct ReservedPacket {
    data: Bytes,
    _permit: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for ReservedPacket {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

struct Lifetime {
    active: AtomicBool,
    submission: StdMutex<()>,
}
impl Lifetime {
    fn new() -> Self {
        Self {
            active: AtomicBool::new(true),
            submission: StdMutex::new(()),
        }
    }
    fn retire(&self) {
        let _guard = self.submission.lock().unwrap();
        self.active.store(false, Ordering::Release);
    }
}
struct AssociationOwner(Arc<Lifetime>);
impl Drop for AssociationOwner {
    fn drop(&mut self) {
        self.0.retire();
    }
}

struct ReplySink {
    conn: Connection,
    id: u16,
    sequence: Arc<AtomicU16>,
    active: Arc<Lifetime>,
    activity: Arc<StdMutex<Instant>>,
    _permit: OwnedSemaphorePermit,
}
#[async_trait::async_trait]
impl UdpReplySink for ReplySink {
    fn routing_context(&self, context: &Context) -> Context {
        let mut context = context.clone();
        context.source = Some(self.conn.remote_address());
        context
    }
    fn packet_sent(&self, _length: usize) {
        record_tuic_udp_event(TUIC_UDP_TX);
    }
    async fn send(
        &self,
        context: &Context,
        destination: &Address,
        data: Bytes,
    ) -> Result<(), ProxyError> {
        if !self.active.active.load(Ordering::Acquire) {
            return Ok(());
        }
        record_tuic_udp_event(TUIC_UDP_REPLY_RX);
        wait_for_user_write_budget(
            context.user.as_deref(),
            UserBandwidthDirection::Download,
            data.len(),
        )
        .await;
        if !self.active.active.load(Ordering::Acquire) {
            return Ok(());
        }
        // A Dissociate/expiry marks retirement synchronously under the same
        // guard as complete fragment submission, including multi-thread runtimes.
        let _submission = self.active.submission.lock().unwrap();
        if !self.active.active.load(Ordering::Acquire) {
            return Ok(());
        }
        let packet = TuicUdpPacket {
            assoc_id: self.id,
            pkt_id: self.sequence.fetch_add(1, Ordering::Relaxed),
            addr: destination.clone(),
            data,
        };
        let fragments = self
            .conn
            .max_datagram_size()
            .ok_or_else(|| ProxyError::Protocol("peer does not support QUIC datagrams".into()))
            .and_then(|limit| {
                encode_udp_fragments(&packet, limit.min(crate::quic::STABLE_UDP_DATAGRAM_LIMIT))
            })
            .inspect_err(|_| record_tuic_udp_event(TUIC_UDP_REPLY_ENCODE_FAILED))?;
        // No await between active check and the complete encrypted-datagram
        // submission sequence; association cancellation cannot interleave it.
        if !self.active.active.load(Ordering::Acquire) {
            return Ok(());
        }
        for wire in fragments {
            self.conn.send_datagram(wire).map_err(|error| {
                record_tuic_udp_event(TUIC_UDP_REPLY_SEND_FAILED);
                ProxyError::Transport(error.to_string())
            })?;
        }
        *self.activity.lock().unwrap() = Instant::now();
        runtime_stats::record_relay_traffic(
            &context.inbound_tag,
            context.user.as_deref(),
            0,
            packet.data.len() as u64,
        );
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_association(
    conn: Connection,
    id: u16,
    mut packets: mpsc::Receiver<PendingPacket>,
    permits: Arc<Semaphore>,
    last_used: Arc<StdMutex<Instant>>,
    user: Option<Arc<str>>,
    tag: Arc<str>,
    dispatcher: Arc<dyn Dispatcher>,
    active: Arc<Lifetime>,
) {
    let mut flows = HashMap::<Address, Flow>::new();
    let _owner = AssociationOwner(active.clone());
    let sequence = Arc::new(AtomicU16::new(0));
    let context = Context {
        source: Some(conn.remote_address()),
        inbound_tag: tag,
        user,
        ..Context::default()
    };
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = conn.closed() => break,
            _ = timer.tick() => { flows.retain(|_, flow| !flow.task.is_finished() && flow.activity.lock().unwrap().elapsed() < FLOW_IDLE); }
            pending = packets.recv() => {
                let Some(pending) = pending else { break; };
                flows.retain(|_, flow| !flow.task.is_finished() && flow.activity.lock().unwrap().elapsed() < FLOW_IDLE);
                let destination = pending.packet.addr;
                if !flows.contains_key(&destination) {
                    if flows.len() >= MAX_FLOWS { record_tuic_udp_event(TUIC_UDP_WORKER_LIMIT_DROP); continue; }
                    // Reserve before route selection or outbound open. The sink
                    // keeps this permit through worker/reader cancellation.
                    let Ok(permit) = permits.clone().try_acquire_owned() else { record_tuic_udp_event("socket_limit_drop"); continue; };
                    let sink: Arc<dyn UdpReplySink> = Arc::new(ReplySink { conn: conn.clone(), id, sequence: sequence.clone(), active: active.clone(), activity: last_used.clone(), _permit: permit });
                    let (tx, rx) = mpsc::channel(FLOW_QUEUE);
                    let activity = Arc::new(StdMutex::new(tokio::time::Instant::now()));
                    let task = tokio::spawn(routed_worker(dispatcher.clone(), context.clone(), destination.clone(), sink, rx, activity.clone()));
                    flows.insert(destination.clone(), Flow { packets: tx, task, activity });
                    record_tuic_udp_event(TUIC_UDP_SESSION_CREATED);
                } else { record_tuic_udp_event(TUIC_UDP_SESSION_REUSED); }
                let flow = flows.get(&destination).unwrap();
                let data = Bytes::from_owner(ReservedPacket { data: pending.packet.data, _permit: pending._bytes });
                if flow.packets.try_send(data).is_ok() {
                    *flow.activity.lock().unwrap() = tokio::time::Instant::now();
                    record_tuic_udp_event("destination_queue_admitted");
                } else { record_tuic_udp_event("destination_queue_drop"); }
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(super) struct Fixture {
        pub(super) client: Connection,
        pub(super) server: Connection,
        _client_endpoint: Endpoint,
        _server_endpoint: Endpoint,
        pub(super) owner: ServiceOwner,
    }
    pub(crate) fn direct_dispatcher() -> Arc<dyn Dispatcher> {
        use blackwire_app::{
            dispatcher::DefaultDispatcher,
            features::{OutboundHandler, UdpOutboundResponse, UdpOutboundSession},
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
        struct Outbound;
        struct Session {
            socket: UdpSocket,
            destination: Address,
        }
        #[async_trait::async_trait]
        impl UdpOutboundSession for Session {
            async fn send(&self, data: Bytes) -> Result<(), ProxyError> {
                self.socket.send(&data).await?;
                Ok(())
            }
            async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
                let mut data = vec![0; 65535];
                let n = self.socket.recv(&mut data).await?;
                data.truncate(n);
                Ok(UdpOutboundResponse {
                    source: self.destination.clone(),
                    data: Bytes::from(data),
                })
            }
        }
        #[async_trait::async_trait]
        impl OutboundHandler for Outbound {
            fn tag(&self) -> &str {
                "direct"
            }
            async fn connect(&self, _: &Context, _: &Address) -> Result<BoxedStream, ProxyError> {
                panic!("UDP fixture")
            }
            async fn open_udp_session(
                &self,
                _: &Context,
                destination: &Address,
            ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
                let remote = blackwire_app::dns::DestinationResolver::new(None)
                    .resolve_one(
                        destination,
                        blackwire_app::dns::AddressSelection::PreferIpv4,
                    )
                    .await?;
                let socket = blackwire_common::udp_bind(if remote.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                })
                .await?;
                socket.connect(remote).await?;
                Ok(Some(Arc::new(Session {
                    socket,
                    destination: destination.clone(),
                })))
            }
        }
        static DISPATCHER: std::sync::OnceLock<Arc<dyn Dispatcher>> = std::sync::OnceLock::new();
        DISPATCHER
            .get_or_init(|| {
                DefaultDispatcher::new(
                    Arc::new(Direct),
                    [(
                        "direct".into(),
                        Arc::new(Outbound) as Arc<dyn OutboundHandler>,
                    )]
                    .into_iter()
                    .collect(),
                )
            })
            .clone()
    }
    async fn fixture(limits: Limits) -> Fixture {
        fixture_with_dispatcher(limits, direct_dispatcher(), None).await
    }
    pub(super) async fn fixture_with_dispatcher(
        limits: Limits,
        dispatcher: Arc<dyn Dispatcher>,
        user: Option<Arc<str>>,
    ) -> Fixture {
        let (cert, key) = crate::quic::dev_self_signed().unwrap();
        let endpoint =
            crate::quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key)
                .unwrap();
        let client_endpoint = crate::quic::build_client_endpoint_with_alpn_and_socket(
            true,
            &[b"h3".to_vec()],
            QuicSocketConfig::default(),
        )
        .unwrap();
        let connecting = client_endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap();
        let (client, server) =
            tokio::join!(connecting, async { endpoint.accept().await.unwrap().await });
        let client = client.unwrap();
        let server = server.unwrap();
        let conn = server.clone();
        let owner = ServiceOwner(tokio::spawn(async move {
            serve_with_limits(conn, user, Arc::from("test"), dispatcher, limits).await;
        }));
        Fixture {
            client,
            server,
            _client_endpoint: client_endpoint,
            _server_endpoint: endpoint,
            owner,
        }
    }
    fn send(conn: &Connection, id: u16, dest: SocketAddr, payload: &'static [u8]) {
        conn.send_datagram(
            encode_udp_packet(&TuicUdpPacket {
                assoc_id: id,
                pkt_id: 1,
                addr: Address::from(dest),
                data: Bytes::from_static(payload),
            })
            .unwrap(),
        )
        .unwrap();
    }
    async fn received(peer: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buffer = [0; 512];
        let (size, source) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        (buffer[..size].to_vec(), source)
    }
    pub(super) async fn reply(conn: &Connection) -> TuicUdpPacket {
        decode_udp_packet(
            timeout(Duration::from_secs(2), conn.read_datagram())
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }
    pub(super) async fn dissociate(conn: &Connection, id: u16) {
        let mut stream = conn.open_uni().await.unwrap();
        stream.write_all(&encode_dissociate(id)).await.unwrap();
        stream.finish().unwrap();
    }
    async fn wait_released(addr: SocketAddr) {
        // Binding without reuse proves no task retains this upstream socket.
        timeout(Duration::from_secs(2), async {
            loop {
                if std::net::UdpSocket::bind(addr).is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("association socket was not released");
    }

    #[tokio::test]
    async fn dissociation_releases_both_families_preserves_other_flow_and_blocks_recreation() {
        let fixture = fixture(Limits::default()).await;
        let peer4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer6 = UdpSocket::bind("[::1]:0").await.unwrap();
        let dest4 = peer4.local_addr().unwrap();
        let dest6 = peer6.local_addr().unwrap();
        send(&fixture.client, 1, dest4, b"v4");
        let (_, source4) = received(&peer4).await;
        send(&fixture.client, 1, dest6, b"v6");
        let (_, source6) = received(&peer6).await;
        send(&fixture.client, 2, dest4, b"other");
        let (_, other) = received(&peer4).await;
        // Persistent readers handle multiple replies even without another send.
        peer4.send_to(b"first", source4).await.unwrap();
        let first = reply(&fixture.client).await;
        peer4.send_to(b"delayed", source4).await.unwrap();
        let second = reply(&fixture.client).await;
        assert_eq!(first.assoc_id, 1);
        assert_eq!(second.assoc_id, 1);
        assert_ne!(first.pkt_id, second.pkt_id);
        assert_eq!(second.data.as_ref(), b"delayed");
        dissociate(&fixture.client, 1).await;
        wait_released(source4).await;
        wait_released(source6).await;
        send(&fixture.client, 1, dest4, b"late");
        assert!(timeout(Duration::from_millis(40), received(&peer4))
            .await
            .is_err());
        fixture.client.send_datagram(encode_heartbeat()).unwrap();
        send(&fixture.client, 2, dest4, b"still alive");
        let (data, same_source) = received(&peer4).await;
        assert_eq!(data, b"still alive");
        assert_eq!(same_source, other);
        peer4.send_to(b"reply", other).await.unwrap();
        assert_eq!(reply(&fixture.client).await.assoc_id, 2);
        fixture.client.close(0u32.into(), b"done");
        fixture.server.closed().await;
        wait_released(other).await;
    }

    #[tokio::test]
    async fn idle_cleanup_runs_without_packets_and_allows_a_new_session() {
        let fixture = fixture(Limits {
            idle: Duration::from_millis(30),
            ..Limits::default()
        })
        .await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        send(&fixture.client, 1, peer.local_addr().unwrap(), b"idle");
        let (_, source) = received(&peer).await;
        wait_released(source).await;
        send(
            &fixture.client,
            1,
            peer.local_addr().unwrap(),
            b"new session",
        );
        assert_eq!(received(&peer).await.0, b"new session");
    }

    #[tokio::test]
    async fn capacity_and_owner_drop_bound_and_release_sockets() {
        let fixture = fixture(Limits {
            associations: 2,
            sockets: 1,
            ..Limits::default()
        })
        .await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = peer.local_addr().unwrap();
        send(&fixture.client, 1, destination, b"one");
        let (_, source) = received(&peer).await;
        send(&fixture.client, 2, destination, b"socket capacity");
        send(&fixture.client, 3, destination, b"association capacity");
        assert!(timeout(Duration::from_millis(40), received(&peer))
            .await
            .is_err());
        // Queued sends and receive futures cannot outlive their owner.
        for _ in 0..16 {
            send(&fixture.client, 1, destination, b"pending");
        }
        drop(fixture.owner);
        wait_released(source).await;
    }

    #[tokio::test]
    async fn stalled_control_streams_do_not_block_native_udp_and_unopened_ids_can_close() {
        let fixture = fixture(Limits::default()).await;
        dissociate(&fixture.client, 7).await;
        // No wire acknowledgement exists; wait through a reader scheduling window.
        assert!(
            timeout(Duration::from_millis(30), fixture.client.read_datagram())
                .await
                .is_err()
        );
        let mut stalled = Vec::new();
        for _ in 0..CONTROL_READERS {
            let mut stream = fixture.client.open_uni().await.unwrap();
            stream.write_all(&[TUIC_VERSION]).await.unwrap();
            stalled.push(stream);
        }
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = peer.local_addr().unwrap();
        send(&fixture.client, 7, destination, b"closed before creation");
        assert!(timeout(Duration::from_millis(40), received(&peer))
            .await
            .is_err());
        send(&fixture.client, 8, destination, b"alive");
        let (data, source) = received(&peer).await;
        assert_eq!(data, b"alive");
        peer.send_to(b"reply", source).await.unwrap();
        assert_eq!(reply(&fixture.client).await.assoc_id, 8);
        drop(fixture.owner);
        wait_released(source).await;
        drop(stalled);
    }

    #[test]
    fn association_retirement_purges_only_its_fragments_and_bounds_tombstones() {
        let mut buffer = crate::udp_fragment::Reassembler::<Address>::default();
        let address = Address::Ipv4(Ipv4Addr::LOCALHOST, 53);
        let now = Instant::now();
        for id in [1, 2] {
            buffer
                .push(
                    (id, 1),
                    2,
                    0,
                    Some(address.clone()),
                    Bytes::from_static(b"first"),
                    now,
                )
                .unwrap();
        }
        retire(&mut HashMap::new(), &mut buffer, 1);
        assert!(buffer
            .push((1, 1), 2, 1, None, Bytes::from_static(b"last"), now)
            .unwrap()
            .is_none());
        assert_eq!(
            buffer
                .push((2, 1), 2, 1, None, Bytes::from_static(b"last"), now)
                .unwrap()
                .unwrap()
                .1
                .as_ref(),
            b"firstlast"
        );
        let mut closed = ClosedIds([0; 1024]);
        for id in 0..=u16::MAX {
            closed.insert(id);
        }
        for id in 0..=u16::MAX {
            assert!(closed.contains(id));
        }
        assert_eq!(std::mem::size_of_val(&closed), 8192);
    }
}

#[cfg(test)]
#[path = "udp_routing_tests.rs"]
mod routing_tests;
