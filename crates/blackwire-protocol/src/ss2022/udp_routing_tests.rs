use super::*;
use async_trait::async_trait;
use blackwire_app::{
    dispatcher::DefaultDispatcher,
    features::{OutboundHandler, UdpOutboundResponse, UdpOutboundSession},
    router::{Route, Router, RoutingContext},
};
use blackwire_common::BoxedStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{sync::Mutex as AsyncMutex, time::timeout};

struct TestRouter(Arc<AtomicUsize>);
impl Router for TestRouter {
    fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
        assert_eq!(ctx.network, blackwire_common::Network::Udp);
        assert_eq!(ctx.inbound_tag, "ss-routed-test");
        (
            Route {
                outbound_tag: Arc::from(if self.0.load(Ordering::SeqCst) == 0 {
                    "first"
                } else {
                    "next"
                }),
            },
            true,
        )
    }
}
struct DropCount(Arc<AtomicUsize>);
impl Drop for DropCount {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
struct TestOutbound {
    tag: &'static str,
    mode: usize,
    packets: mpsc::UnboundedSender<(Context, Address, Bytes)>,
    opens: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}
struct TestSession {
    context: Context,
    destination: Address,
    packets: mpsc::UnboundedSender<(Context, Address, Bytes)>,
    tx: mpsc::UnboundedSender<Bytes>,
    rx: AsyncMutex<mpsc::UnboundedReceiver<Bytes>>,
    _drop: DropCount,
}
#[async_trait]
impl UdpOutboundSession for TestSession {
    async fn send(&self, data: Bytes) -> Result<(), ProxyError> {
        self.packets
            .send((self.context.clone(), self.destination.clone(), data.clone()))
            .unwrap();
        if data != b"hold".as_slice() {
            self.tx.send(data).unwrap();
        }
        Ok(())
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        Ok(UdpOutboundResponse {
            source: self.destination.clone(),
            data: self.rx.lock().await.recv().await.unwrap(),
        })
    }
}
#[async_trait]
impl OutboundHandler for TestOutbound {
    fn tag(&self) -> &str {
        self.tag
    }
    async fn connect(&self, _: &Context, _: &Address) -> Result<BoxedStream, ProxyError> {
        panic!("UDP must not connect TCP")
    }
    async fn open_udp_session(
        &self,
        context: &Context,
        destination: &Address,
    ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let guard = DropCount(self.drops.clone());
        match self.mode {
            1 => Ok(None),
            2 => Err(ProxyError::Protocol("selected outbound rejects UDP".into())),
            3 => {
                std::future::pending::<()>().await;
                unreachable!()
            }
            _ => {
                let (tx, rx) = mpsc::unbounded_channel();
                Ok(Some(Arc::new(TestSession {
                    context: context.clone(),
                    destination: destination.clone(),
                    packets: self.packets.clone(),
                    tx,
                    rx: AsyncMutex::new(rx),
                    _drop: guard,
                })))
            }
        }
    }
    async fn udp_roundtrip(
        &self,
        context: &Context,
        destination: &Address,
        data: Bytes,
    ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
        assert_eq!(self.mode, 1, "session errors cannot fall back to roundtrip");
        self.packets
            .send((context.clone(), destination.clone(), data.clone()))
            .unwrap();
        Ok(Some(UdpOutboundResponse {
            source: destination.clone(),
            data,
        }))
    }
}
struct Fixture {
    listener: Arc<UdpSocket>,
    auth: Arc<Ss2022AuthStore>,
    table: SessionTable,
    client: UdpSocket,
    dispatcher: Arc<dyn Dispatcher>,
    selected: Arc<AtomicUsize>,
    packets: mpsc::UnboundedReceiver<(Context, Address, Bytes)>,
    opens: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}
impl Fixture {
    async fn new(mode: usize) -> Self {
        let selected = Arc::new(AtomicUsize::new(0));
        let opens = Arc::new(AtomicUsize::new(0));
        let drops = Arc::new(AtomicUsize::new(0));
        let (tx, packets) = mpsc::unbounded_channel();
        let outbounds = ["first", "next"]
            .into_iter()
            .map(|tag| {
                (
                    tag.into(),
                    Arc::new(TestOutbound {
                        tag,
                        mode,
                        packets: tx.clone(),
                        opens: opens.clone(),
                        drops: drops.clone(),
                    }) as Arc<dyn OutboundHandler>,
                )
            })
            .collect();
        let dispatcher = DefaultDispatcher::new(Arc::new(TestRouter(selected.clone())), outbounds);
        let auth = Ss2022AuthStore::new();
        auth.replace_password("routing-test", Some("ss-routed-user"));
        Self {
            listener: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            auth,
            table: SessionTable::default(),
            client: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            dispatcher,
            selected,
            packets,
            opens,
            drops,
        }
    }
    async fn send_from(
        &mut self,
        source: SocketAddr,
        session: u64,
        packet: u64,
        destination: &Address,
        data: &[u8],
    ) {
        let wire = encode_client_packet(
            &self.auth.load().unwrap().psk,
            session,
            packet,
            destination,
            data,
        )
        .unwrap();
        process_ss2022_packet(
            &self.listener,
            &self.auth,
            &mut self.table,
            &wire,
            source,
            &self.dispatcher,
            "ss-routed-test",
        )
        .await;
    }
    async fn send(&mut self, session: u64, packet: u64, destination: &Address, data: &[u8]) {
        self.send_from(
            self.client.local_addr().unwrap(),
            session,
            packet,
            destination,
            data,
        )
        .await;
    }
    async fn packet(&mut self) -> (Context, Address, Bytes) {
        timeout(Duration::from_secs(2), self.packets.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn response(&self) -> ServerPacket {
        response(&self.client, &self.auth.load().unwrap().psk).await
    }
}
fn destination(port: u16) -> Address {
    Address::Domain("unresolvable.invalid".into(), port)
}
async fn response(socket: &UdpSocket, psk: &[u8; 32]) -> ServerPacket {
    let mut wire = vec![0; 65535];
    let n = timeout(Duration::from_secs(2), socket.recv(&mut wire))
        .await
        .unwrap()
        .unwrap();
    decode_server_response(&wire[..n], psk).unwrap()
}
async fn count(counter: &AtomicUsize, expected: usize) {
    timeout(Duration::from_secs(2), async {
        while counter.load(Ordering::SeqCst) < expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn domain_routing_replay_roaming_route_change_and_retained_session_counter() {
    let mut f = Fixture::new(0).await;
    let dest = destination(53);
    f.send(42, 0, &dest, b"first").await;
    let (ctx, target, _) = f.packet().await;
    assert_eq!(ctx.source, Some(f.client.local_addr().unwrap()));
    assert_eq!(ctx.user.as_deref(), Some("ss-routed-user"));
    assert_eq!(target, dest);
    let first = f.response().await;
    assert_eq!(first.packet_id, 0);
    assert_eq!(first.source, dest);
    let roaming = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    f.send_from(roaming.local_addr().unwrap(), 42, 1, &dest, b"")
        .await;
    f.packet().await;
    let second = response(&roaming, &f.auth.load().unwrap().psk).await;
    assert!(second.payload.is_empty());
    assert_eq!(second.packet_id, 1);
    assert_eq!(second.server_session_id, first.server_session_id);
    assert_eq!(f.opens.load(Ordering::SeqCst), 1);
    let key = (f.auth.load().unwrap().psk, 42);
    let old_activity = *f.table.entries[&key].last_used.lock();
    f.send(42, 1, &dest, b"replay").await;
    assert_eq!(
        *f.table.entries[&key].client_addr.lock(),
        roaming.local_addr().unwrap()
    );
    assert_eq!(*f.table.entries[&key].last_used.lock(), old_activity);
    assert!(f.packets.try_recv().is_err());
    f.selected.store(1, Ordering::SeqCst);
    f.send_from(roaming.local_addr().unwrap(), 42, 2, &dest, b"new")
        .await;
    let (ctx, _, _) = f.packet().await;
    assert_eq!(ctx.source, Some(roaming.local_addr().unwrap()));
    let third = response(&roaming, &f.auth.load().unwrap().psk).await;
    assert_eq!(third.packet_id, 2);
    assert_eq!(third.server_session_id, first.server_session_id);
    assert_eq!(f.opens.load(Ordering::SeqCst), 2);
    count(&f.drops, 1).await;
}

#[tokio::test]
async fn concurrent_destinations_share_one_server_session_and_never_reuse_reply_ids() {
    let mut f = Fixture::new(0).await;
    for id in 0..16 {
        f.send(7, id, &destination(100 + id as u16), &[id as u8])
            .await;
    }
    for _ in 0..16 {
        f.packet().await;
    }
    let mut ids = std::collections::HashSet::new();
    let mut server = None;
    for _ in 0..16 {
        let reply = f.response().await;
        assert!(ids.insert(reply.packet_id));
        assert_eq!(
            *server.get_or_insert(reply.server_session_id),
            reply.server_session_id
        );
        assert_eq!(reply.client_session_id, 7);
    }
    assert_eq!(ids.len(), 16);
    assert_eq!(f.table.entries.len(), 1);
}

#[tokio::test]
async fn route_failure_retains_replay_state_and_cannot_leak_directly() {
    let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut f = Fixture::new(2).await;
    let dest = Address::from(trap.local_addr().unwrap());
    f.send(9, 0, &dest, b"must-not-leak").await;
    count(&f.opens, 1).await;
    assert!(timeout(Duration::from_millis(50), trap.recv(&mut [0; 64]))
        .await
        .is_err());
    let roaming = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    f.send_from(roaming.local_addr().unwrap(), 9, 0, &dest, b"replay")
        .await;
    let key = (f.auth.load().unwrap().psk, 9);
    assert_eq!(
        *f.table.entries[&key].client_addr.lock(),
        f.client.local_addr().unwrap()
    );
    assert!(f.packets.try_recv().is_err());
}

#[tokio::test]
async fn routed_roundtrip_compatibility_preserves_session_reply_framing() {
    let mut f = Fixture::new(1).await;
    f.send(5, 0, &destination(53), b"routed").await;
    f.packet().await;
    let reply = f.response().await;
    assert_eq!(reply.payload, b"routed");
    assert_eq!(reply.client_session_id, 5);
}

#[tokio::test]
async fn global_flow_and_byte_admission_keep_replay_records_and_release_on_expiry() {
    let mut f = Fixture::new(3).await;
    f.table.flow_slots = Arc::new(Semaphore::new(1));
    f.table.pending_bytes = Arc::new(Semaphore::new(5));
    f.send(1, 0, &destination(53), b"1234").await;
    count(&f.opens, 1).await;
    assert_eq!(f.table.pending_bytes.available_permits(), 1);
    f.send(1, 1, &destination(53), b"12").await; // byte budget
    f.send(2, 0, &destination(54), b"").await; // flow budget, still authenticates
    assert_eq!(f.table.entries.len(), 2);
    assert_eq!(f.table.flow_slots.available_permits(), 0);
    assert_eq!(
        f.table.entries[&(f.auth.load().unwrap().psk, 2)]
            .flows
            .len(),
        0
    );
    let now = Instant::now();
    for entry in f.table.entries.values() {
        *entry.last_used.lock() = now - Duration::from_secs(60);
    }
    let bytes = f.table.pending_bytes.clone();
    let slots = f.table.flow_slots.clone();
    f.table.expire(now);
    count(&f.drops, 1).await;
    timeout(Duration::from_secs(2), async {
        while slots.available_permits() != 1 || bytes.available_permits() != 5 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn per_session_flow_cap_and_idle_retirement_do_not_forget_replay_history() {
    let mut f = Fixture::new(0).await;
    for id in 0..MAX_FLOWS {
        f.send(1, id as u64, &destination(100 + id as u16), b"hold")
            .await;
        f.packet().await;
    }
    f.send(1, MAX_FLOWS as u64, &destination(999), b"blocked")
        .await;
    let key = (f.auth.load().unwrap().psk, 1);
    assert_eq!(f.table.entries[&key].flows.len(), MAX_FLOWS);
    assert_eq!(f.opens.load(Ordering::SeqCst), MAX_FLOWS);
    for flow in f.table.entries[&key].flows.values() {
        *flow.activity.lock().unwrap() = tokio::time::Instant::now() - FLOW_IDLE;
    }
    f.table.expire(Instant::now());
    assert!(f.table.entries[&key].flows.is_empty());
    count(&f.drops, MAX_FLOWS).await;
    f.send(1, 0, &destination(53), b"replay-after-idle").await;
    assert!(f.packets.try_recv().is_err());
    assert_eq!(f.opens.load(Ordering::SeqCst), MAX_FLOWS);
}

#[tokio::test]
async fn reply_counter_exhaustion_never_wraps_and_oversized_replies_are_not_encrypted() {
    let mut f = Fixture::new(0).await;
    f.send(1, 0, &destination(53), b"hold").await;
    f.packet().await;
    let key = (f.auth.load().unwrap().psk, 1);
    let sink = f.table.entries[&key].replies.clone();
    *sink.next_packet.lock() = Some(u64::MAX);
    let context = Context::new("ss-routed-test", f.client.local_addr().unwrap());
    let huge = Bytes::from(vec![0; MAX_UDP_WIRE_LEN]);
    sink.send(&context, &destination(53), huge).await.unwrap();
    assert_eq!(*sink.next_packet.lock(), Some(u64::MAX));
    sink.send(&context, &destination(53), Bytes::from_static(b"last"))
        .await
        .unwrap();
    assert_eq!(f.response().await.packet_id, u64::MAX);
    assert!(sink
        .send(
            &context,
            &destination(53),
            Bytes::from_static(b"must-not-wrap")
        )
        .await
        .is_err());
}

#[tokio::test]
async fn credential_rotation_isolates_sessions_and_restoring_a_key_retains_its_replay_window() {
    let mut f = Fixture::new(0).await;
    let first_key = f.auth.load().unwrap().psk;
    f.send(7, 0, &destination(53), b"first-key").await;
    f.packet().await;
    let first = f.response().await;
    f.auth.replace_password("next-key", Some("next-user"));
    let second_key = f.auth.load().unwrap().psk;
    f.send(7, 0, &destination(53), b"second-key").await;
    let (context, _, _) = f.packet().await;
    assert_eq!(context.user.as_deref(), Some("next-user"));
    let second = f.response().await;
    assert_ne!(first.server_session_id, second.server_session_id);
    assert!(f.table.entries.contains_key(&(first_key, 7)));
    assert!(f.table.entries.contains_key(&(second_key, 7)));
    let wire =
        encode_client_packet(&first_key, 7, 1, &destination(53), b"old-key-rejected").unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    process_ss2022_packet(
        &f.listener,
        &f.auth,
        &mut f.table,
        &wire,
        stranger.local_addr().unwrap(),
        &f.dispatcher,
        "ss-routed-test",
    )
    .await;
    assert_eq!(
        *f.table.entries[&(first_key, 7)].client_addr.lock(),
        f.client.local_addr().unwrap()
    );
    f.auth
        .replace_password("routing-test", Some("restored-user"));
    f.send(7, 0, &destination(53), b"replay-after-restore")
        .await;
    assert!(f.packets.try_recv().is_err());
    f.send(7, 1, &destination(53), b"fresh-after-restore").await;
    f.packet().await;
    let restored = f.response().await;
    assert_eq!(restored.server_session_id, first.server_session_id);
    assert_eq!(restored.packet_id, 1);
}
