//! UDP-only generations; task closures do not retain their owning generation.
use super::*;
use crate::quic_udp_pool::{EndpointBudget, EndpointOwner};
use crate::quic_udp_registry::{AssociationLease, AssociationRegistry, Delivery};
use bytes::Bytes;
use std::time::Instant;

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
            wire_ids: u32::MAX,
            idle: Duration::from_secs(60),
            sweep: Duration::from_secs(1),
        }
    }
}
pub(super) struct Pool {
    config: Hysteria2ClientConfig,
    generations: Mutex<Vec<Arc<Generation>>>,
    limits: Limits,
    budget: Arc<EndpointBudget>,
}
impl Pool {
    pub(super) fn new(config: Hysteria2ClientConfig) -> Self {
        Self::with_limits(config, Limits::default())
    }
    fn with_limits(config: Hysteria2ClientConfig, limits: Limits) -> Self {
        Self {
            config,
            generations: Mutex::new(Vec::new()),
            budget: Arc::new(EndpointBudget::new(limits.generations)),
            limits,
        }
    }
    pub(super) async fn open(
        &self,
        destination: Address,
    ) -> Result<Arc<PooledSession>, ProxyError> {
        if !self.config.datagram_enabled {
            return Err(ProxyError::Protocol(
                "Hysteria2 UDP DATAGRAM lane disabled".into(),
            ));
        }
        if matches!(&destination, Address::Domain(name, _) if name.is_empty() || name.len() > 2048)
        {
            return Err(ProxyError::Protocol("invalid Hysteria2 UDP domain".into()));
        }
        let probe = udp::UdpDatagram {
            session_id: 0,
            packet_id: 0,
            frag_id: 0,
            frag_num: 1,
            dest: to_destination(&destination),
            data: Bytes::new(),
        };
        udp::decode_udp_datagram(&udp::encode_udp_datagram(&probe))
            .map_err(|error| ProxyError::Protocol(error.to_string()))?;
        let mut generations = self.generations.lock().await;
        for generation in generations.iter() {
            if generation.registry.usage().draining
                && generation
                    .registry
                    .fail_if_empty("Hysteria2 UDP IDs exhausted")
            {
                generation
                    .owner
                    .conn
                    .close(0u32.into(), b"UDP IDs exhausted");
            }
        }
        generations
            .retain(|generation| !(generation.terminal() && Arc::strong_count(generation) == 1));
        for generation in generations.iter() {
            let usage = generation.registry.usage();
            if generation.terminal() || usage.draining || usage.active_associations >= 256 {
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
                "Hysteria2 UDP pool capacity reached".into(),
            ));
        }
        let generation = Arc::new(
            Generation::connect(&self.config, &self.limits, Arc::clone(&self.budget)).await?,
        );
        let lease = generation.registry.register(destination)?;
        generations.push(Arc::clone(&generation));
        Ok(Arc::new(PooledSession { generation, lease }))
    }
}
fn to_destination(address: &Address) -> udp::Destination {
    match address {
        Address::Ipv4(ip, port) => udp::Destination::V4(*ip, *port),
        Address::Ipv6(ip, port) => udp::Destination::V6(*ip, *port),
        Address::Domain(name, port) => udp::Destination::Domain(name.clone(), *port),
    }
}
fn to_address(destination: udp::Destination) -> Address {
    match destination {
        udp::Destination::V4(ip, port) => Address::Ipv4(ip, port),
        udp::Destination::V6(ip, port) => Address::Ipv6(ip, port),
        udp::Destination::Domain(name, port) => Address::Domain(name, port),
    }
}
struct ConnectionOwner {
    conn: quinn::Connection,
    _endpoint: EndpointOwner,
}
impl Drop for ConnectionOwner {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"UDP generation closed");
    }
}
struct FecState {
    encoder: udp::FecEncoder,
    decoder: udp::FecDecoder,
}
impl FecState {
    fn maintain(&mut self, registry: &AssociationRegistry) {
        self.encoder.maintain_pool(|id| registry.contains(id));
        self.decoder.maintain_pool(|id| registry.contains(id));
    }
}
struct Generation {
    owner: ConnectionOwner,
    h3: H3Driver,
    registry: Arc<AssociationRegistry>,
    fec: Arc<StdMutex<FecState>>,
    reader: tokio::task::JoinHandle<()>,
    policy: DatagramPolicy,
}
impl Drop for Generation {
    fn drop(&mut self) {
        self.registry.fail("Hysteria2 UDP generation dropped");
        self.reader.abort();
        self.h3.0.abort();
    }
}
impl Generation {
    fn terminal(&self) -> bool {
        self.owner.conn.close_reason().is_some()
            || self.registry.usage().terminal
            || self.reader.is_finished()
            || self.h3.0.is_finished()
    }
    async fn connect(
        config: &Hysteria2ClientConfig,
        limits: &Limits,
        budget: Arc<EndpointBudget>,
    ) -> Result<Self, ProxyError> {
        let (owner, h3) = timeout(CLIENT_AUTH_TIMEOUT, async {
            let permit = budget.reserve()?;
            let client_config = udp_client_config(config)?;
            let endpoint = crate::quic::build_client_endpoint_with_alpn_and_socket(
                config.skip_cert_verify,
                &[b"h3".to_vec()],
                config.socket,
            )
            .map_err(|error| {
                ProxyError::Transport(format!("Hysteria2 pooled endpoint: {error}"))
            })?;
            let endpoint = budget.own(endpoint, permit);
            let conn = endpoint
                .endpoint
                .connect_with(client_config, config.server, &config.server_name)
                .map_err(|error| ProxyError::Transport(error.to_string()))?
                .await
                .map_err(|error| {
                    ProxyError::Transport(format!("Hysteria2 pooled handshake: {error}"))
                })?;
            let owner = ConnectionOwner {
                conn,
                _endpoint: endpoint,
            };
            let h3 = client_h3_auth(
                &owner.conn,
                &config.password,
                config.down_mbps.saturating_mul(1_000_000 / 8),
                true,
            )
            .await?;
            Ok::<_, ProxyError>((owner, h3))
        })
        .await
        .map_err(|_| ProxyError::Timeout)??;
        let registry = Arc::new(AssociationRegistry::new(limits.wire_ids)?);
        let fec = Arc::new(StdMutex::new(FecState {
            encoder: udp::FecEncoder::new(config.fec),
            decoder: udp::FecDecoder::new(config.fec),
        }));
        let reader = tokio::spawn(read_datagrams(
            owner.conn.clone(),
            Arc::clone(&registry),
            Arc::clone(&fec),
            config.datagram_policy,
            limits.idle,
            limits.sweep,
        ));
        Ok(Self {
            owner,
            h3,
            registry,
            fec,
            reader,
            policy: config.datagram_policy,
        })
    }
}
fn record(event: &'static str) {
    metrics::counter!("blackwire_hysteria2_udp_pool_events_total", "event" => event).increment(1);
}
async fn read_datagrams(
    conn: quinn::Connection,
    registry: Arc<AssociationRegistry>,
    fec: Arc<StdMutex<FecState>>,
    policy: DatagramPolicy,
    idle: Duration,
    sweep: Duration,
) {
    let mut timer = tokio::time::interval(sweep);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut empty_since = Some(Instant::now());
    let mut registrations = 0;
    loop {
        tokio::select! {
            raw = conn.read_datagram() => {
                let raw = match raw { Ok(raw) => raw, Err(error) => { registry.fail(format!("Hysteria2 pooled connection lost: {error}")); break; } };
                crate::quic::record_endpoint_io("client", "rx", raw.len());
                // Validate the outer session before FEC can retain originals/parity.
                let outer = match udp::decode_udp_datagram(&raw) { Ok(packet) => packet, Err(_) => { record("decode_drop"); continue; } };
                let mut state = fec.lock().unwrap();
                if !registry.contains(outer.session_id) { record("closed_id_drop"); continue; }
                for packet in state.decoder.decode(raw) {
                    if packet.session_id != outer.session_id { record("foreign_fec_drop"); continue; }
                    let lane = policy.lane_for(&packet.dest, packet.data.len());
                    match registry.push_fragment(registry.wire_key(packet.session_id), packet.packet_id, packet.frag_num, packet.frag_id, Some(to_address(packet.dest)), packet.data, Instant::now()) {
                        Ok(Delivery::Queued) => udp::record_datagram_packet(lane.class(), "rx"),
                        Ok(Delivery::Incomplete) => {},
                        Ok(Delivery::Dropped(_)) => record("reply_queue_drop"),
                        Err(_) => record("fragment_drop"),
                    }
                }
                state.maintain(&registry);
            }
            _ = timer.tick() => {
                let now = Instant::now();
                registry.expire_fragments(now);
                fec.lock().unwrap().maintain(&registry);
                let usage = registry.usage();
                if usage.registrations != registrations { registrations = usage.registrations; empty_since = None; }
                if usage.active_associations == 0 {
                    let since = empty_since.get_or_insert(now);
                    if now.saturating_duration_since(*since) >= idle && registry.fail_if_empty("Hysteria2 UDP pool idle") {
                        conn.close(0u32.into(), b"UDP pool idle");
                        break;
                    }
                } else { empty_since = None; }
            }
        }
    }
    fec.lock().unwrap().maintain(&registry);
}
pub(super) struct PooledSession {
    generation: Arc<Generation>,
    lease: AssociationLease,
}
impl Drop for PooledSession {
    fn drop(&mut self) {
        self.lease.close();
        self.generation
            .fec
            .lock()
            .unwrap()
            .maintain(&self.generation.registry);
    }
}
#[async_trait::async_trait]
impl UdpOutboundSession for PooledSession {
    async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
        let generation = &self.generation;
        let packet = udp::UdpDatagram {
            session_id: self.lease.key().wire_id(),
            packet_id: self.lease.next_packet_id()?,
            frag_id: 0,
            frag_num: 1,
            dest: to_destination(self.lease.destination()),
            data: payload,
        };
        let limit =
            generation.owner.conn.max_datagram_size().ok_or_else(|| {
                ProxyError::Protocol("peer does not support QUIC datagrams".into())
            })?;
        let limit = limit.min(crate::quic::STABLE_UDP_DATAGRAM_LIMIT);
        let fragments = udp::fragment_udp_datagram(&packet, limit)?;
        let lane = generation.policy.lane_for(&packet.dest, packet.data.len());
        let use_fec = fragments.len() == 1 && matches!(lane, DatagramLane::Priority);
        for encoded in fragments {
            let parity = if use_fec {
                let mut state = generation.fec.lock().unwrap();
                let parity = state.encoder.protect(&packet, &encoded);
                state.maintain(&generation.registry);
                parity
            } else {
                None
            };
            udp::record_datagram_packet(lane.class(), "tx");
            crate::quic::record_endpoint_io("client", "tx", encoded.len());
            generation
                .owner
                .conn
                .send_datagram(encoded)
                .map_err(|error| {
                    ProxyError::Transport(format!("Hysteria2 pooled send: {error}"))
                })?;
            if let Some(parity) = parity.filter(|packet| packet.len() <= limit) {
                generation
                    .owner
                    .conn
                    .send_datagram(parity)
                    .map_err(|error| {
                        ProxyError::Transport(format!("Hysteria2 pooled FEC send: {error}"))
                    })?;
            }
        }
        Ok(())
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        self.lease.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;

    #[derive(Clone, Copy)]
    enum Auth {
        Accept,
        Reject,
        NoUdp,
        Stall,
    }
    struct Peer {
        task: tokio::task::JoinHandle<()>,
        endpoint: quinn::Endpoint,
    }
    impl Drop for Peer {
        fn drop(&mut self) {
            self.endpoint.close(0u32.into(), b"test done");
            self.task.abort();
        }
    }
    fn config(server: SocketAddr) -> Hysteria2ClientConfig {
        Hysteria2ClientConfig {
            server,
            server_name: "localhost".into(),
            password: "secret".into(),
            up_mbps: 10,
            down_mbps: 10,
            skip_cert_verify: true,
            congestion: CongestionConfig::default(),
            endpoint_shards: 1,
            socket: QuicSocketConfig::default(),
            datagram_enabled: true,
            fec: FecPolicy::default(),
            datagram_policy: DatagramPolicy::default(),
        }
    }
    async fn server(mode: Auth) -> (SocketAddr, mpsc::Receiver<quinn::Connection>, Peer) {
        let (cert, key) = crate::quic::dev_self_signed().unwrap();
        let endpoint =
            crate::quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key)
                .unwrap();
        let address = endpoint.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(16);
        let owned = endpoint.clone();
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                    incoming = owned.accept() => {
                        let Some(incoming) = incoming else { break };
                        let tx = tx.clone();
                        tasks.spawn(async move {
                            let conn = incoming.await.unwrap();
                            tx.send(conn.clone()).await.unwrap();
                            let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone())).await.unwrap();
                            let (request, mut stream) = h3.accept().await.unwrap().unwrap().resolve_request().await.unwrap();
                            assert_eq!(request.headers().get("hysteria-auth").unwrap(), "secret");
                            if matches!(mode, Auth::Stall) { conn.closed().await; return; }
                            let response = http::Response::builder().status(if matches!(mode, Auth::Reject) { 403 } else { 233 })
                                .header("hysteria-udp", if matches!(mode, Auth::NoUdp) { "false" } else { "true" })
                                .header("hysteria-cc-rx", "0").body(()).unwrap();
                            stream.send_response(response).await.unwrap();
                            stream.finish().await.unwrap();
                            conn.closed().await;
                            drop(h3);
                        });
                    }
                }
            }
        });
        (address, rx, Peer { task, endpoint })
    }
    fn dest(port: u16) -> Address {
        Address::Ipv4(Ipv4Addr::LOCALHOST, port)
    }
    async fn echo(conn: &quinn::Connection) -> udp::UdpDatagram {
        let raw = timeout(Duration::from_secs(2), conn.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let packet = udp::decode_udp_datagram(&raw).unwrap();
        conn.send_datagram(raw).unwrap();
        packet
    }
    async fn wait_released(address: SocketAddr) {
        timeout(Duration::from_secs(6), async {
            loop {
                if let Ok(socket) = UdpSocket::bind(address).await {
                    drop(socket);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("endpoint must release its exact UDP socket");
    }
    #[tokio::test]
    async fn two_flows_share_auth_keep_queues_independent_and_survive_owner_drop() {
        let (address, mut accepted, _peer) = server(Auth::Accept).await;
        let pool = Pool::new(config(address));
        let (one, two) = tokio::join!(pool.open(dest(53)), pool.open(dest(54)));
        let one = one.unwrap();
        let two = two.unwrap();
        assert!(Arc::ptr_eq(&one.generation, &two.generation));
        assert_ne!(one.lease.key(), two.lease.key());
        let conn = accepted.recv().await.unwrap();
        assert!(accepted.try_recv().is_err());
        one.send(Bytes::from_static(b"one")).await.unwrap();
        two.send(Bytes::new()).await.unwrap();
        let a = echo(&conn).await;
        let b = echo(&conn).await;
        assert_eq!(a.packet_id, b.packet_id);
        assert_eq!(one.recv().await.unwrap().data.as_ref(), b"one");
        assert!(timeout(Duration::from_millis(20), one.recv())
            .await
            .is_err());
        assert!(two.recv().await.unwrap().data.is_empty());
        let closed_id = one.lease.key().wire_id();
        drop(one);
        conn.send_datagram(udp::encode_udp_datagram(&udp::UdpDatagram {
            session_id: closed_id,
            packet_id: 20,
            frag_id: 0,
            frag_num: 2,
            dest: to_destination(&dest(53)),
            data: Bytes::from_static(b"late"),
        }))
        .unwrap();
        two.send(Bytes::from_static(b"survivor")).await.unwrap();
        echo(&conn).await;
        assert_eq!(two.recv().await.unwrap().data.as_ref(), b"survivor");
        assert_eq!(two.generation.registry.usage().incomplete_packets, 0);
        drop(pool);
        two.send(Bytes::from_static(b"draining")).await.unwrap();
        echo(&conn).await;
        assert_eq!(two.recv().await.unwrap().data.as_ref(), b"draining");
        let reader = two.generation.reader.abort_handle();
        let h3 = two.generation.h3.0.abort_handle();
        let local = conn.remote_address();
        drop(two);
        timeout(Duration::from_secs(2), conn.closed())
            .await
            .unwrap();
        timeout(Duration::from_secs(2), async {
            while !reader.is_finished() || !h3.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        wait_released(local).await;
    }
    #[tokio::test]
    async fn connection_loss_fails_all_leases_without_replay_and_allows_fresh_generation() {
        let (address, mut accepted, _peer) = server(Auth::Accept).await;
        let pool = Pool::new(config(address));
        let one = pool.open(dest(53)).await.unwrap();
        let two = pool.open(dest(54)).await.unwrap();
        let old = one.lease.key().generation();
        accepted
            .recv()
            .await
            .unwrap()
            .close(0u32.into(), b"injected loss");
        let (a, b) = timeout(Duration::from_secs(2), async {
            tokio::join!(one.recv(), two.recv())
        })
        .await
        .unwrap();
        assert!(a.is_err() && b.is_err());
        assert!(one.send(Bytes::from_static(b"no replay")).await.is_err());
        let next = pool.open(dest(55)).await.unwrap();
        assert_ne!(next.lease.key().generation(), old);
        accepted.recv().await.unwrap();
    }
    #[tokio::test]
    async fn idle_reuses_connections_and_exhaustion_respects_hard_cap() {
        let (address, mut accepted, _peer) = server(Auth::Accept).await;
        let pool = Pool::with_limits(
            config(address),
            Limits {
                generations: 1,
                wire_ids: 2,
                idle: Duration::from_millis(50),
                sweep: Duration::from_millis(5),
            },
        );
        let first = pool.open(dest(53)).await.unwrap();
        let conn = accepted.recv().await.unwrap();
        let old = first.lease.key().generation();
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(conn.close_reason().is_none());
        drop(first);
        let second = pool.open(dest(54)).await.unwrap();
        assert_eq!(second.lease.key().generation(), old);
        assert!(pool.open(dest(55)).await.is_err());
        drop(second);
        timeout(Duration::from_secs(2), conn.closed())
            .await
            .unwrap();
        let next = timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(next) = pool.open(dest(55)).await {
                    break next;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_ne!(next.lease.key().generation(), old);
        accepted.recv().await.unwrap();
    }
    #[tokio::test]
    async fn udp_required_auth_rejects_remote_disable_and_wrong_password_without_leaks() {
        for (mode, disabled) in [(Auth::NoUdp, true), (Auth::Reject, false)] {
            let (address, mut accepted, _peer) = server(mode).await;
            let pool = Pool::new(config(address));
            let result = pool.open(dest(53)).await;
            assert!(matches!(
                (result, disabled),
                (Err(ProxyError::UnsupportedNetwork), true) | (Err(ProxyError::AuthFailed), false)
            ));
            assert!(pool.generations.lock().await.is_empty());
            let conn = accepted.recv().await.unwrap();
            timeout(Duration::from_secs(2), conn.closed())
                .await
                .unwrap();
            wait_released(conn.remote_address()).await;
        }
    }
    #[tokio::test]
    async fn canceled_http3_auth_releases_driver_connection_and_admission() {
        let (address, mut accepted, _peer) = server(Auth::Stall).await;
        let pool = Pool::with_limits(
            config(address),
            Limits {
                generations: 1,
                ..Limits::default()
            },
        );
        let mut pending = Box::pin(pool.open(dest(53)));
        let conn = timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = pending.as_mut() => panic!("stalled auth completed"),
                conn = accepted.recv() => conn.unwrap(),
            }
        })
        .await
        .unwrap();
        // Poll until the client has started the owned HTTP/3 driver.
        tokio::select! { _ = pending.as_mut() => panic!("stalled auth completed"), _ = tokio::time::sleep(Duration::from_millis(30)) => {} }
        drop(pending);
        assert!(pool.generations.try_lock().unwrap().is_empty());
        assert_eq!(pool.budget.available(), 0);
        assert!(pool.open(dest(54)).await.is_err());
        timeout(Duration::from_secs(2), conn.closed())
            .await
            .unwrap();
        wait_released(conn.remote_address()).await;
        timeout(Duration::from_secs(1), async {
            while pool.budget.available() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn canceled_quic_handshake_keeps_endpoint_reserved_through_draining() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = Pool::with_limits(
            config(socket.local_addr().unwrap()),
            Limits {
                generations: 1,
                ..Limits::default()
            },
        );
        let mut pending = Box::pin(pool.open(dest(53)));
        let mut raw = [0; 2048];
        let local = timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = pending.as_mut() => panic!("blackhole handshake completed"),
                result = socket.recv_from(&mut raw) => result.unwrap().1,
            }
        })
        .await
        .unwrap();
        drop(pending);
        assert_eq!(pool.budget.available(), 0);
        assert!(pool.open(dest(54)).await.is_err());
        wait_released(local).await;
        timeout(Duration::from_secs(1), async {
            while pool.budget.available() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn disabled_udp_and_invalid_destination_do_not_dial() {
        let mut settings = config("127.0.0.1:9".parse().unwrap());
        settings.datagram_enabled = false;
        let pool = Pool::new(settings);
        assert!(pool.open(dest(53)).await.is_err());
        assert_eq!(pool.budget.available(), 8);
        let pool = Pool::new(config("127.0.0.1:9".parse().unwrap()));
        assert!(pool.open(Address::Domain("".into(), 53)).await.is_err());
        assert_eq!(pool.budget.available(), 8);
    }
    #[cfg(feature = "experimental-fec")]
    #[tokio::test]
    async fn fec_recovers_each_flow_with_identical_packet_ids_and_deduplicates_late_originals() {
        let (address, mut accepted, _peer) = server(Auth::Accept).await;
        let mut settings = config(address);
        settings.fec = FecPolicy {
            mode: FecMode::Xor1OfN,
            max_overhead_percent: 255,
            group_size: 4,
            disable_for_sequential_dns: false,
            min_concurrency_for_block_fec: 1,
            ..FecPolicy::default()
        };
        settings.datagram_policy.mode = DatagramPriorityMode::H2Plus;
        let policy = settings.fec;
        let pool = Pool::new(settings);
        let one = pool.open(dest(53)).await.unwrap();
        let two = pool.open(dest(54)).await.unwrap();
        let conn = accepted.recv().await.unwrap();
        let mut encoder = udp::FecEncoder::new(policy);
        for flow in [&one, &two] {
            let mut originals = Vec::new();
            let mut parity = None;
            for packet_id in 0..4 {
                let packet = udp::UdpDatagram {
                    session_id: flow.lease.key().wire_id(),
                    packet_id,
                    frag_id: 0,
                    frag_num: 1,
                    dest: to_destination(flow.lease.destination()),
                    data: Bytes::from(format!("reply-{}-{packet_id}", flow.lease.key().wire_id())),
                };
                let raw = udp::encode_udp_datagram(&packet);
                parity = encoder.protect(&packet, &raw).or(parity);
                originals.push(raw);
            }
            for index in [0, 1, 3] {
                conn.send_datagram(originals[index].clone()).unwrap();
            }
            conn.send_datagram(parity.unwrap()).unwrap();
            for index in [0, 1, 3, 2] {
                let expected = format!("reply-{}-{index}", flow.lease.key().wire_id());
                assert_eq!(
                    timeout(Duration::from_secs(2), flow.recv())
                        .await
                        .unwrap()
                        .unwrap()
                        .data
                        .as_ref(),
                    expected.as_bytes()
                );
            }
            conn.send_datagram(originals[2].clone()).unwrap();
            assert!(timeout(Duration::from_millis(20), flow.recv())
                .await
                .is_err());
        }
        assert_eq!(
            one.generation
                .fec
                .lock()
                .unwrap()
                .decoder
                .snapshot()
                .recovered_packets,
            2
        );
        // Outgoing protected groups also share the encoder without mixing wire IDs.
        for index in 0..4 {
            one.send(Bytes::from(format!("one-{index}"))).await.unwrap();
            two.send(Bytes::from(format!("two-{index}"))).await.unwrap();
        }
        let mut decoder = udp::FecDecoder::new(policy);
        let mut ids = std::collections::HashMap::new();
        for _ in 0..10 {
            let raw = timeout(Duration::from_secs(2), conn.read_datagram())
                .await
                .unwrap()
                .unwrap();
            for packet in decoder.decode(raw) {
                *ids.entry(packet.session_id).or_insert(0) += 1;
            }
        }
        assert_eq!(ids.get(&one.lease.key().wire_id()), Some(&4));
        assert_eq!(ids.get(&two.lease.key().wire_id()), Some(&4));
        assert_eq!(
            one.generation
                .fec
                .lock()
                .unwrap()
                .encoder
                .snapshot()
                .parity_packets,
            2
        );
    }
}
