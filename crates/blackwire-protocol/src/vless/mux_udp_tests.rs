use super::*;
use async_trait::async_trait;
use blackwire_app::{
    dispatcher::DefaultDispatcher,
    features::{OutboundHandler, UdpOutboundResponse, UdpOutboundSession},
    router::{Route, Router, RoutingContext},
};
use std::sync::atomic::AtomicUsize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex as AsyncMutex,
    time::timeout,
};
struct TestRouter(Arc<AtomicUsize>);
impl Router for TestRouter {
    fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
        assert_eq!(ctx.network, blackwire_common::Network::Udp);
        assert_eq!(ctx.inbound_tag, "mux-routed-test");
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

struct Fixture {
    peer: FrameReader<tokio::io::DuplexStream>,
    task: tokio::task::JoinHandle<Result<(), ProxyError>>,
    packets: mpsc::UnboundedReceiver<(Context, Address, Bytes)>,
    selected: Arc<AtomicUsize>,
    opens: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
type DispatcherParts = (
    Arc<dyn Dispatcher>,
    mpsc::UnboundedReceiver<(Context, Address, Bytes)>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
);

fn dispatcher(mode: usize) -> DispatcherParts {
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
    (
        DefaultDispatcher::new(Arc::new(TestRouter(selected.clone())), outbounds),
        packets,
        selected,
        opens,
        drops,
    )
}
fn context() -> Context {
    Context::new("mux-routed-test", "127.0.0.1:3210".parse().unwrap()).with_user("mux-user")
}
fn destination(port: u16) -> Address {
    Address::Domain("unresolvable.invalid".into(), port)
}
fn new_udp(id: u16, dest: &Address, opt: u8) -> Vec<u8> {
    let mut meta = encode_new_metadata(id, dest, opt).unwrap();
    meta[4] = TargetNetwork::Udp as u8;
    meta
}
impl Fixture {
    async fn new(mode: usize, capacity: usize) -> Self {
        let (dispatcher, packets, selected, opens, drops) = dispatcher(mode);
        let (peer, stream) = tokio::io::duplex(capacity);
        let task = tokio::spawn(relay_mux_cool(Box::new(stream), context(), dispatcher));
        Self {
            peer: FrameReader::new(peer),
            task,
            packets,
            selected,
            opens,
            drops,
        }
    }
    async fn send(&mut self, metadata: &[u8], payload: Option<&[u8]>) {
        self.peer
            .stream
            .write_all(&encode_frame(metadata, payload).unwrap())
            .await
            .unwrap();
    }
    async fn reply(&mut self) -> (FrameMetadata, Option<Vec<u8>>) {
        timeout(Duration::from_secs(2), self.peer.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }
    async fn packet(&mut self) -> (Context, Address, Bytes) {
        timeout(Duration::from_secs(2), self.packets.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn close(&mut self) {
        self.peer.stream.shutdown().await.unwrap();
        timeout(Duration::from_secs(1), &mut self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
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
async fn ordinary_udp_routes_domains_per_packet_and_preserves_empty_extra_and_changed_destinations()
{
    let mut f = Fixture::new(0, 131072).await;
    let first = destination(53);
    let second = Address::Ipv6("2001:db8::1".parse().unwrap(), 54);
    f.send(&new_udp(7, &first, OPT_DATA), Some(b"hold")).await;
    let (ctx, target, _) = f.packet().await;
    assert_eq!(target, first);
    assert_eq!(ctx.user.as_deref(), Some("mux-user"));
    assert_eq!(ctx.source, Some("127.0.0.1:3210".parse().unwrap()));
    f.send(&encode_keep_metadata(7, OPT_DATA), Some(b"two"))
        .await;
    f.packet().await;
    for expected in [b"two".as_slice(), b"extra", b""] {
        let (meta, payload) = f.reply().await;
        assert_eq!(meta.session_id, 7);
        assert!(meta.target.is_none());
        assert_eq!(payload.as_deref(), Some(expected));
    }
    f.send(
        &encode_keep_metadata_udp(7, &second, OPT_DATA).unwrap(),
        Some(b"other"),
    )
    .await;
    assert_eq!(f.packet().await.1, second);
    assert_eq!(f.reply().await.1.unwrap(), b"other");
    f.selected.store(1, Ordering::SeqCst);
    f.send(&encode_keep_metadata(7, OPT_DATA), Some(b"new-route"))
        .await;
    assert_eq!(f.packet().await.1, first);
    assert_eq!(f.reply().await.1.unwrap(), b"new-route");
    assert_eq!(f.opens.load(Ordering::SeqCst), 3);
    count(&f.drops, 1).await;
    let maximum = vec![7; MAX_DATA_LEN];
    f.send(&encode_keep_metadata(7, OPT_DATA), Some(&maximum))
        .await;
    assert_eq!(f.packet().await.2.len(), MAX_DATA_LEN);
    assert_eq!(f.reply().await.1.unwrap(), maximum);
    f.close().await;
    count(&f.drops, 3).await;
}

#[tokio::test]
async fn xudp_global_id_replacement_and_end_preserve_destination_metadata_and_reject_unknown_keep()
{
    let mut f = Fixture::new(0, 131072).await;
    let first = destination(53);
    let second = destination(54);
    f.send(
        &encode_new_metadata_xudp(&first, &[1; 8], OPT_DATA).unwrap(),
        Some(b"hold"),
    )
    .await;
    f.packet().await;
    f.send(
        &encode_keep_metadata_udp(0, &second, OPT_DATA).unwrap(),
        Some(b"two"),
    )
    .await;
    f.packet().await;
    for expected in [b"two".as_slice(), b"extra", b""] {
        let (meta, payload) = f.reply().await;
        assert_eq!(meta.target, Some((TargetNetwork::Udp, second.clone())));
        assert_eq!(payload.as_deref(), Some(expected));
    }
    f.send(
        &encode_new_metadata_xudp(&first, &[2; 8], OPT_DATA).unwrap(),
        Some(b"replacement"),
    )
    .await;
    f.packet().await;
    assert_eq!(f.reply().await.1.unwrap(), b"replacement");
    count(&f.drops, 2).await;
    f.send(&encode_end_metadata(0, 0), None).await;
    count(&f.drops, 3).await;
    f.send(
        &encode_keep_metadata_udp(0, &first, OPT_DATA).unwrap(),
        Some(b"unknown"),
    )
    .await;
    assert!(timeout(Duration::from_millis(30), f.packets.recv())
        .await
        .is_err());
    f.close().await;
}

#[tokio::test]
async fn end_drains_coalesced_admitted_packets_and_final_payload_without_blocking_new_sessions() {
    let mut f = Fixture::new(0, 131072).await;
    let dest = destination(53);
    let wire = [
        encode_frame(&new_udp(7, &dest, OPT_DATA), Some(b"one")).unwrap(),
        encode_frame(&encode_keep_metadata(7, OPT_DATA), Some(b"two")).unwrap(),
        encode_frame(&encode_end_metadata(7, OPT_DATA), Some(b"final")).unwrap(),
    ]
    .concat();
    f.peer.stream.write_all(&wire).await.unwrap();
    for expected in [b"one".as_slice(), b"two", b"final"] {
        assert_eq!(f.packet().await.2.as_ref(), expected);
    }
    count(&f.drops, 1).await;
    f.send(&new_udp(9, &dest, OPT_DATA), Some(b"fresh")).await;
    f.packet().await;
    loop {
        let (meta, data) = f.reply().await;
        if meta.session_id == 9 {
            assert_eq!(data.unwrap(), b"fresh");
            break;
        }
        assert_eq!(meta.session_id, 7);
    }
    f.close().await;
    count(&f.drops, 2).await;
}

#[tokio::test]
async fn replacing_global_id_finishes_an_inflight_frame_and_discards_other_retired_replies() {
    let mut f = Fixture::new(0, 16).await;
    let first = destination(53);
    let second = destination(54);
    f.send(
        &encode_new_metadata_xudp(&first, &[1; 8], OPT_DATA).unwrap(),
        Some(b"two"),
    )
    .await;
    f.packet().await;
    let mut prefix = [0; 1];
    timeout(
        Duration::from_secs(2),
        f.peer.stream.read_exact(&mut prefix),
    )
    .await
    .unwrap()
    .unwrap();
    f.peer.buffered.extend_from_slice(&prefix);
    f.send(
        &encode_new_metadata_xudp(&second, &[2; 8], OPT_DATA).unwrap(),
        Some(b"replacement"),
    )
    .await;
    f.packet().await;
    let (meta, data) = f.reply().await;
    assert_eq!(meta.target, Some((TargetNetwork::Udp, first)));
    assert_eq!(data.unwrap(), b"two");
    let (meta, data) = f.reply().await;
    assert_eq!(meta.target, Some((TargetNetwork::Udp, second)));
    assert_eq!(data.unwrap(), b"replacement");
    assert!(timeout(Duration::from_millis(30), f.peer.next())
        .await
        .is_err());
    f.close().await;
    count(&f.drops, 2).await;
}

#[tokio::test]
async fn failed_outbound_has_no_direct_fallback_and_explicit_roundtrip_is_routed() {
    let trap = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut f = Fixture::new(2, 4096).await;
    f.send(
        &new_udp(7, &Address::from(trap.local_addr().unwrap()), OPT_DATA),
        Some(b"must-not-leak"),
    )
    .await;
    count(&f.opens, 1).await;
    assert!(timeout(Duration::from_millis(50), trap.recv(&mut [0; 64]))
        .await
        .is_err());
    f.close().await;
    let mut f = Fixture::new(1, 4096).await;
    f.send(&new_udp(7, &destination(53), OPT_DATA), Some(b"routed"))
        .await;
    f.packet().await;
    assert_eq!(f.reply().await.1.unwrap(), b"routed");
    f.close().await;
}

#[tokio::test]
async fn blocked_open_or_send_does_not_block_end_or_connection_cancellation() {
    for mode in [3, 4] {
        let mut f = Fixture::new(mode, 8192).await;
        f.send(&new_udp(7, &destination(53), OPT_DATA), Some(b"blocked"))
            .await;
        count(&f.opens, 1).await;
        f.send(&encode_end_metadata(7, 0), None).await;
        f.send(&new_udp(8, &destination(54), OPT_DATA), Some(b"other"))
            .await;
        count(&f.opens, 2).await;
        f.close().await;
        count(&f.drops, 2).await;
    }
}

#[tokio::test]
async fn connection_eof_cancels_a_blocked_reply_writer_and_its_flow() {
    let mut f = Fixture::new(0, 16).await;
    f.send(
        &new_udp(7, &destination(53), OPT_DATA),
        Some(b"response-must-block"),
    )
    .await;
    f.packet().await;
    let mut prefix = [0; 1];
    timeout(
        Duration::from_secs(2),
        f.peer.stream.read_exact(&mut prefix),
    )
    .await
    .unwrap()
    .unwrap();
    f.close().await;
    count(&f.drops, 1).await;
}

#[tokio::test]
async fn end_drain_deadline_releases_a_blocked_open_without_closing_the_connection() {
    let (dispatcher, _packets, _, opens, drops) = dispatcher(3);
    let (tx, _rx) = mpsc::channel(32);
    let mut sessions = Sessions::new(dispatcher, context(), tx);
    sessions.slots = Arc::new(Semaphore::new(1));
    let meta = parse_metadata(&new_udp(7, &destination(53), OPT_DATA)).unwrap();
    sessions.open(&meta, Some(b"blocked".to_vec())).unwrap();
    count(&opens, 1).await;
    sessions.end(7, None);
    assert_eq!(sessions.slots.available_permits(), 0);
    timeout(DRAIN_TIMEOUT + Duration::from_secs(2), async {
        while sessions.slots.available_permits() == 0 {
            sessions.expire();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    count(&drops, 1).await;
    timeout(Duration::from_secs(1), async {
        while !sessions.retirement.is_empty() {
            sessions.expire();
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn flow_and_byte_reservations_are_bounded_and_cancelled_with_the_scope() {
    let (dispatcher, _packets, _, opens, drops) = dispatcher(3);
    let (tx, _rx) = mpsc::channel(32);
    let mut sessions = Sessions::new(dispatcher, context(), tx);
    sessions.slots = Arc::new(Semaphore::new(1));
    sessions.bytes = Arc::new(Semaphore::new(5));
    let metadata = parse_metadata(&new_udp(7, &destination(53), OPT_DATA)).unwrap();
    sessions.open(&metadata, Some(b"1234".to_vec())).unwrap();
    count(&opens, 1).await;
    sessions.send(7, None, Some(b"12".to_vec()));
    assert_eq!(sessions.bytes.available_permits(), 1);
    let metadata = parse_metadata(&new_udp(8, &destination(54), OPT_DATA)).unwrap();
    sessions.open(&metadata, Some(Vec::new())).unwrap();
    assert!(sessions.normal[&8].flows.is_empty());
    sessions.remove(7);
    count(&drops, 1).await;
    timeout(Duration::from_secs(1), async {
        while sessions.slots.available_permits() != 1 || sessions.bytes.available_permits() != 5 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for id in 9..9 + MAX_FLOWS as u16 {
        let meta = parse_metadata(&new_udp(id, &destination(id), 0)).unwrap();
        sessions.open(&meta, None).unwrap();
    }
    assert_eq!(sessions.normal.len(), MAX_FLOWS);
}

#[tokio::test]
async fn incremental_mux_reader_survives_cancellation_at_every_frame_boundary_and_rejects_truncation(
) {
    let frame = encode_frame(
        &encode_new_metadata_xudp(&destination(53), &[1; 8], OPT_DATA).unwrap(),
        Some(b"split"),
    )
    .unwrap();
    let (mut peer, stream) = tokio::io::duplex(8192);
    let mut reader = FrameReader::new(stream);
    for split in 1..frame.len() {
        peer.write_all(&frame[..split]).await.unwrap();
        assert!(timeout(Duration::from_millis(1), reader.next())
            .await
            .is_err());
        peer.write_all(&frame[split..]).await.unwrap();
        let (meta, data) = reader.next().await.unwrap().unwrap();
        assert_eq!(meta.global_id, Some([1; 8]));
        assert_eq!(data.unwrap(), b"split");
    }
    peer.shutdown().await.unwrap();
    assert!(reader.next().await.unwrap().is_none());
    for bad in [vec![0, 3], frame[..frame.len() - 1].to_vec()] {
        let (mut peer, stream) = tokio::io::duplex(8192);
        peer.write_all(&bad).await.unwrap();
        peer.shutdown().await.unwrap();
        assert!(FrameReader::new(stream).next().await.is_err());
    }
}
