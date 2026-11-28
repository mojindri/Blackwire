use super::*;
use async_trait::async_trait;
use blackwire_app::{
    dispatcher::DefaultDispatcher,
    features::{OutboundHandler, UdpOutboundResponse, UdpOutboundSession},
    router::{Route, Router, RoutingContext},
};
use std::sync::atomic::AtomicUsize;
use tokio::sync::Mutex as AsyncMutex;
struct TestRouter(Arc<AtomicUsize>);
impl Router for TestRouter {
    fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
        assert_eq!(ctx.network, blackwire_common::Network::Udp);
        assert_eq!(ctx.inbound_tag, "test");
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
    mode: usize,
}
#[async_trait]
impl UdpOutboundSession for TestSession {
    async fn send(&self, data: Bytes) -> Result<(), ProxyError> {
        self.packets
            .send((self.context.clone(), self.destination.clone(), data.clone()))
            .unwrap();
        if self.mode == 4 {
            std::future::pending::<()>().await;
        }
        if data != b"hold".as_slice() {
            self.tx.send(data.clone()).unwrap();
            if data == b"two".as_slice() {
                self.tx.send(Bytes::from_static(b"extra")).unwrap();
                self.tx.send(Bytes::new()).unwrap();
            }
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
                    mode: self.mode,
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

struct RoutedFixture {
    wire: tests::Fixture,
    packets: mpsc::UnboundedReceiver<(Context, Address, Bytes)>,
    selected: Arc<AtomicUsize>,
    opens: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
    reassembly: crate::udp_fragment::Reassembler<Address>,
}
impl RoutedFixture {
    async fn new(mode: usize, limits: Limits) -> Self {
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
        let wire =
            tests::fixture_with_dispatcher(limits, dispatcher, Some(Arc::from("tuic-routed-user")))
                .await;
        Self {
            wire,
            packets,
            selected,
            opens,
            drops,
            reassembly: crate::udp_fragment::Reassembler::default(),
        }
    }
    fn send(&self, id: u16, packet: u16, destination: &Address, data: &[u8]) {
        let packet = TuicUdpPacket {
            assoc_id: id,
            pkt_id: packet,
            addr: destination.clone(),
            data: Bytes::copy_from_slice(data),
        };
        for raw in encode_udp_fragments(
            &packet,
            self.wire
                .client
                .max_datagram_size()
                .unwrap()
                .min(crate::quic::STABLE_UDP_DATAGRAM_LIMIT),
        )
        .unwrap()
        {
            self.wire.client.send_datagram(raw).unwrap();
        }
    }
    async fn packet(&mut self) -> (Context, Address, Bytes) {
        timeout(Duration::from_secs(2), self.packets.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn reply(&mut self) -> TuicUdpPacket {
        timeout(Duration::from_secs(2), async {
            loop {
                let raw = self.wire.client.read_datagram().await.unwrap();
                if let Some(packet) = reassemble_udp_fragment(&mut self.reassembly, raw).unwrap() {
                    return packet;
                }
            }
        })
        .await
        .unwrap()
    }
}
fn destination(port: u16) -> Address {
    Address::Domain("unresolvable.invalid".into(), port)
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
async fn routed_domains_metadata_fragmentation_extra_empty_replies_and_route_changes() {
    let mut f = RoutedFixture::new(0, Limits::default()).await;
    let first = destination(53);
    let payload = vec![7; 8192];
    f.send(1, 0, &first, &payload);
    let (ctx, target, data) = f.packet().await;
    assert_eq!(target, first);
    assert_eq!(data.as_ref(), payload);
    assert_eq!(ctx.user.as_deref(), Some("tuic-routed-user"));
    assert_eq!(ctx.source, Some(f.wire.server.remote_address()));
    assert_eq!(ctx.network, Some(blackwire_common::Network::Udp));
    let reply = f.reply().await;
    assert_eq!(reply.addr, first);
    assert_eq!(reply.data.as_ref(), payload);
    assert_eq!(reply.pkt_id, 0);
    f.send(1, 1, &first, b"two");
    f.packet().await;
    for (expected, sequence) in [(b"two".as_slice(), 1), (b"extra", 2), (b"", 3)] {
        let reply = f.reply().await;
        assert_eq!(reply.data.as_ref(), expected);
        assert_eq!(reply.pkt_id, sequence);
    }
    f.selected.store(1, Ordering::SeqCst);
    f.send(1, 2, &first, b"new-route");
    f.packet().await;
    let reply = f.reply().await;
    assert_eq!(reply.data.as_ref(), b"new-route");
    assert_eq!(reply.pkt_id, 4);
    assert_eq!(f.opens.load(Ordering::SeqCst), 2);
    count(&f.drops, 1).await;
    tests::dissociate(&f.wire.client, 1).await;
    count(&f.drops, 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_destinations_share_one_association_reply_sequence() {
    let mut f = RoutedFixture::new(0, Limits::default()).await;
    for id in 0..16 {
        f.send(1, id, &destination(100 + id), &[id as u8]);
    }
    for _ in 0..16 {
        f.packet().await;
    }
    let mut ids = std::collections::HashSet::new();
    for _ in 0..16 {
        let reply = f.reply().await;
        assert_eq!(reply.assoc_id, 1);
        assert!(ids.insert(reply.pkt_id));
        assert_eq!(reply.addr.port(), 100 + u16::from(reply.data[0]));
    }
    tests::dissociate(&f.wire.client, 1).await;
    count(&f.drops, 16).await;
}

#[tokio::test]
async fn selected_outbound_errors_never_send_directly_and_explicit_roundtrip_remains_routed() {
    let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let f = RoutedFixture::new(2, Limits::default()).await;
    f.send(
        1,
        0,
        &Address::from(trap.local_addr().unwrap()),
        b"must-not-leak",
    );
    count(&f.opens, 1).await;
    assert!(timeout(Duration::from_millis(50), trap.recv(&mut [0; 64]))
        .await
        .is_err());
    tests::dissociate(&f.wire.client, 1).await;
    let mut f = RoutedFixture::new(1, Limits::default()).await;
    f.send(1, 0, &destination(53), b"routed");
    f.packet().await;
    assert_eq!(f.reply().await.data.as_ref(), b"routed");
}

#[tokio::test]
async fn admission_precedes_outbound_open_and_dissociate_cancels_blocked_opens_and_sends() {
    for mode in [3, 4] {
        let f = RoutedFixture::new(
            mode,
            Limits {
                associations: 4,
                sockets: 1,
                ..Limits::default()
            },
        )
        .await;
        f.send(1, 0, &destination(53), b"blocked");
        count(&f.opens, 1).await;
        f.send(2, 0, &destination(54), b"no-capacity");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(f.opens.load(Ordering::SeqCst), 1);
        tests::dissociate(&f.wire.client, 1).await;
        count(&f.drops, 1).await;
        f.send(1, 1, &destination(53), b"closed-id");
        f.send(2, 1, &destination(54), b"admitted");
        count(&f.opens, 2).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(f.opens.load(Ordering::SeqCst), 2);
        drop(f.wire.owner);
        count(&f.drops, 2).await;
    }
}

#[tokio::test]
async fn pending_byte_reservations_follow_inner_queues_and_release_on_dissociation() {
    let f = RoutedFixture::new(
        3,
        Limits {
            pending_bytes: 5,
            ..Limits::default()
        },
    )
    .await;
    f.send(1, 0, &destination(53), b"1234");
    count(&f.opens, 1).await;
    f.send(1, 1, &destination(54), b"12");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(f.opens.load(Ordering::SeqCst), 1);
    tests::dissociate(&f.wire.client, 1).await;
    count(&f.drops, 1).await;
    f.send(2, 0, &destination(54), b"12345");
    count(&f.opens, 2).await;
    drop(f.wire.owner);
    count(&f.drops, 2).await;
}

#[tokio::test]
async fn per_association_destination_cap_retains_connection_and_other_associations() {
    let mut f = RoutedFixture::new(0, Limits::default()).await;
    for id in 0..MAX_FLOWS {
        f.send(1, id as u16, &destination(100 + id as u16), b"hold");
        f.packet().await;
    }
    f.send(1, MAX_FLOWS as u16, &destination(999), b"excess");
    assert!(timeout(Duration::from_millis(30), f.packets.recv())
        .await
        .is_err());
    assert_eq!(f.opens.load(Ordering::SeqCst), MAX_FLOWS);
    tests::dissociate(&f.wire.client, 1).await;
    count(&f.drops, MAX_FLOWS).await;
    f.send(2, 0, &destination(53), b"alive");
    f.packet().await;
    assert_eq!(f.reply().await.assoc_id, 2);
}
