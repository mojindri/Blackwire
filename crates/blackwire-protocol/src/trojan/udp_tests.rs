use super::super::{
    codec::{compute_token, encode_request, CMD_UDP_ASSOCIATE, MAX_UDP_PAYLOAD_LEN},
    inbound::{TrojanInbound, TrojanUser},
};
use super::*;
use async_trait::async_trait;
use blackwire_app::features::UdpOutboundSession;
use blackwire_app::user_limits::UserConnectionLimiter;
use blackwire_app::{
    dispatcher::DefaultDispatcher,
    features::{InboundHandler, OutboundHandler, UdpOutboundResponse},
    router::{Route, Router, RoutingContext},
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::task::JoinHandle;
use tokio::{io::AsyncWriteExt, sync::Mutex as AsyncMutex, time::timeout};

type Packet = (Address, Bytes);

struct TestRouter(Arc<AtomicUsize>);
impl Router for TestRouter {
    fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
        assert_eq!(ctx.network, blackwire_common::Network::Udp);
        assert_eq!(ctx.inbound_tag, "trojan-test");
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

struct TestOutbound {
    tag: &'static str,
    mode: usize, // 0: persistent, 1: roundtrip, 2: open failure, 3: blocked open
    packets: mpsc::UnboundedSender<Packet>,
    opens: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}
struct DropCount(Arc<AtomicUsize>);
impl Drop for DropCount {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
struct TestSession {
    destination: Address,
    packets: mpsc::UnboundedSender<Packet>,
    replies: mpsc::UnboundedSender<Bytes>,
    receiver: AsyncMutex<mpsc::UnboundedReceiver<Bytes>>,
    _drop: DropCount,
    mode: usize,
}
#[async_trait]
impl UdpOutboundSession for TestSession {
    async fn send(&self, data: Bytes) -> Result<(), ProxyError> {
        self.packets
            .send((self.destination.clone(), data.clone()))
            .unwrap();
        if self.mode == 4 {
            std::future::pending::<()>().await;
        }
        if data != b"wait".as_slice() {
            self.replies
                .send(if self.mode == 5 {
                    Bytes::from(vec![0; MAX_UDP_PAYLOAD_LEN + 1])
                } else {
                    data.clone()
                })
                .unwrap();
            if data == b"two".as_slice() {
                self.replies.send(Bytes::from_static(b"extra")).unwrap();
                self.replies.send(Bytes::new()).unwrap();
            }
        }
        Ok(())
    }
    async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        let data = self.receiver.lock().await.recv().await.unwrap();
        Ok(UdpOutboundResponse {
            source: self.destination.clone(),
            data,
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
        ctx: &Context,
        dest: &Address,
    ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        assert_eq!(ctx.source.unwrap().ip(), std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(ctx.destination.as_ref(), Some(dest));
        assert_eq!(ctx.network, Some(blackwire_common::Network::Udp));
        assert!(ctx.user.as_deref().unwrap().starts_with("trojan-udp-test-"));
        self.opens.fetch_add(1, Ordering::SeqCst);
        let guard = DropCount(self.drops.clone());
        match self.mode {
            1 => Ok(None),
            2 => Err(ProxyError::Protocol("blocked by selected outbound".into())),
            3 => {
                std::future::pending::<()>().await;
                unreachable!()
            }
            _ => {
                let (tx, rx) = mpsc::unbounded_channel();
                Ok(Some(Arc::new(TestSession {
                    destination: dest.clone(),
                    packets: self.packets.clone(),
                    replies: tx,
                    receiver: AsyncMutex::new(rx),
                    _drop: guard,
                    mode: self.mode,
                })))
            }
        }
    }
    async fn udp_roundtrip(
        &self,
        _: &Context,
        dest: &Address,
        data: Bytes,
    ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
        assert_eq!(
            self.mode, 1,
            "session error must not fall back to roundtrip"
        );
        self.packets.send((dest.clone(), data.clone())).unwrap();
        Ok(Some(UdpOutboundResponse {
            source: dest.clone(),
            data,
        }))
    }
}

static NEXT_USER: AtomicUsize = AtomicUsize::new(0);
struct Fixture {
    stream: tokio::io::DuplexStream,
    buffered: BytesMut,
    task: JoinHandle<Result<(), ProxyError>>,
    packets: mpsc::UnboundedReceiver<Packet>,
    selected: Arc<AtomicUsize>,
    opens: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
    limiter: Arc<UserConnectionLimiter>,
    user: Arc<str>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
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
                    tag.to_string(),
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
        let limiter = Arc::new(UserConnectionLimiter::new(1));
        let user: Arc<str> = format!(
            "trojan-udp-test-{}",
            NEXT_USER.fetch_add(1, Ordering::SeqCst)
        )
        .into();
        let inbound = TrojanInbound::new_with_users(
            "trojan-test",
            &[TrojanUser {
                password: "password".into(),
                label: Some(user.to_string()),
            }],
            None,
            Some(limiter.clone()),
        );
        let (mut stream, server) = tokio::io::duplex(32768);
        let task = tokio::spawn(async move {
            inbound
                .handle(
                    Box::new(server),
                    "127.0.0.1:3210".parse().unwrap(),
                    dispatcher,
                )
                .await
        });
        // Coalesce authentication and first UDP frame in callers by retaining
        // the request in the duplex buffer before the server is scheduled.
        stream
            .write_all(
                &encode_request(
                    &compute_token("password"),
                    CMD_UDP_ASSOCIATE,
                    &Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED, 0),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        Self {
            stream,
            buffered: BytesMut::new(),
            task,
            packets,
            selected,
            opens,
            drops,
            limiter,
            user,
        }
    }
    async fn send(&mut self, dest: &Address, data: &[u8]) {
        self.stream
            .write_all(&encode_udp_datagram(dest, data).unwrap())
            .await
            .unwrap();
    }
    async fn received(&mut self) -> (Address, Vec<u8>) {
        timeout(Duration::from_secs(2), async {
            loop {
                if let Some(frame) = try_parse_udp_datagram(&self.buffered).unwrap() {
                    let result = (frame.address, frame.payload.to_vec());
                    let consumed = frame.consumed;
                    let _ = self.buffered.split_to(consumed);
                    return result;
                }
                let mut chunk = [0; 4096];
                let n = self.stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                self.buffered.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .unwrap()
    }
    async fn packet(&mut self) -> Packet {
        timeout(Duration::from_secs(2), self.packets.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn close(&mut self) {
        self.stream.shutdown().await.unwrap();
        timeout(Duration::from_secs(1), &mut self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
fn destination(port: u16) -> Address {
    Address::Domain("unresolvable.invalid".into(), port)
}
async fn wait_count(count: &AtomicUsize, expected: usize) {
    timeout(Duration::from_secs(2), async {
        while count.load(Ordering::SeqCst) < expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn authenticated_stream_routes_domains_and_preserves_extra_empty_and_maximum_datagrams() {
    let mut f = Fixture::new(0).await;
    let dest = destination(53);
    f.send(&dest, b"wait").await;
    f.packet().await;
    // Authentication keeps its per-user connection slot until stream closure.
    assert!(f.limiter.try_acquire(Some(&f.user)).is_none());
    f.send(&dest, b"two").await;
    f.packet().await;
    for data in [b"two".as_slice(), b"extra", b""] {
        assert_eq!(f.received().await, (dest.clone(), data.to_vec()));
    }
    for data in [vec![], vec![7; MAX_UDP_PAYLOAD_LEN]] {
        f.send(&dest, &data).await;
        assert_eq!(f.packet().await.1.as_ref(), data);
        assert_eq!(f.received().await, (dest.clone(), data));
    }
    assert_eq!(f.opens.load(Ordering::SeqCst), 1);
    f.close().await;
    wait_count(&f.drops, 1).await;
    assert!(f.limiter.try_acquire(Some(&f.user)).is_some());
    for direction in ["uplink", "downlink"] {
        let key = format!("user>>>{}>>>traffic>>>{direction}", f.user);
        assert!(
            blackwire_app::runtime_stats::get(&key, false).unwrap() >= MAX_UDP_PAYLOAD_LEN as i64
        );
    }
}

#[tokio::test]
async fn multiple_destinations_and_route_changes_keep_framing_separate() {
    let mut f = Fixture::new(0).await;
    let first = destination(53);
    let second = Address::Ipv6("2001:db8::1".parse().unwrap(), 54);
    f.send(&first, b"wait").await;
    f.packet().await;
    f.send(&second, b"other").await;
    f.packet().await;
    assert_eq!(f.received().await, (second, b"other".to_vec()));
    f.selected.store(1, Ordering::SeqCst);
    f.send(&first, b"new").await;
    f.packet().await;
    assert_eq!(f.received().await, (first, b"new".to_vec()));
    assert_eq!(f.opens.load(Ordering::SeqCst), 3);
    wait_count(&f.drops, 1).await;
    f.close().await;
    wait_count(&f.drops, 3).await;
}

#[tokio::test]
async fn explicit_no_session_uses_only_routed_roundtrip() {
    let mut f = Fixture::new(1).await;
    let dest = destination(53);
    f.send(&dest, b"routed").await;
    f.packet().await;
    assert_eq!(f.received().await, (dest, b"routed".to_vec()));
    f.close().await;
}

#[tokio::test]
async fn selected_outbound_failure_cannot_leak_to_direct_udp() {
    let trap = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut f = Fixture::new(2).await;
    f.send(&Address::from(trap.local_addr().unwrap()), b"must-not-leak")
        .await;
    wait_count(&f.opens, 1).await;
    assert!(timeout(Duration::from_millis(100), trap.recv(&mut [0; 64]))
        .await
        .is_err());
    assert!(f.packets.try_recv().is_err());
    f.close().await;
}

#[tokio::test]
async fn control_eof_cancels_blocked_opens_and_sends_and_bounds_flow_admission() {
    for mode in [3, 4] {
        let mut f = Fixture::new(mode).await;
        for port in 1..=MAX_FLOWS {
            f.send(&destination(port as u16), b"blocked").await;
        }
        wait_count(&f.opens, MAX_FLOWS).await;
        f.send(&destination(999), b"overflow").await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(f.opens.load(Ordering::SeqCst), MAX_FLOWS);
        f.close().await;
        wait_count(&f.drops, MAX_FLOWS).await;
    }
}

#[tokio::test]
async fn incremental_reader_preserves_every_split_and_rejects_invalid_or_truncated_frames() {
    let dest = destination(53);
    let frame = encode_udp_datagram(&dest, b"split").unwrap();
    let (mut tx, rx) = tokio::io::duplex(1024);
    let mut reader = PacketReader::new(rx);
    for split in 1..frame.len() {
        tx.write_all(&frame[..split]).await.unwrap();
        assert!(timeout(Duration::from_millis(1), reader.next())
            .await
            .is_err());
        tx.write_all(&frame[split..]).await.unwrap();
        assert_eq!(
            reader.next().await.unwrap().unwrap(),
            (dest.clone(), Bytes::from_static(b"split"))
        );
    }
    tx.shutdown().await.unwrap();
    assert!(reader.next().await.unwrap().is_none());
    let mut oversize =
        encode_udp_datagram(&Address::Ipv4(std::net::Ipv4Addr::LOCALHOST, 53), &[]).unwrap();
    oversize[7..9].copy_from_slice(&((MAX_UDP_PAYLOAD_LEN + 1) as u16).to_be_bytes());
    let mut crlf = frame.clone();
    let pos = crlf.len() - b"split".len() - 2;
    crlf[pos] = b'x';
    for bytes in [
        vec![0xff],
        frame[..frame.len() - 1].to_vec(),
        oversize,
        crlf,
    ] {
        let (mut tx, rx) = tokio::io::duplex(1024);
        tx.write_all(&bytes).await.unwrap();
        tx.shutdown().await.unwrap();
        assert!(PacketReader::new(rx).next().await.is_err());
    }
}

#[tokio::test]
async fn oversized_outbound_reply_is_not_written_as_an_invalid_trojan_frame() {
    let mut f = Fixture::new(5).await;
    f.send(&destination(53), b"trigger").await;
    f.packet().await;
    assert!(
        timeout(Duration::from_millis(50), f.stream.read(&mut [0; 64]))
            .await
            .is_err()
    );
    f.close().await;
    wait_count(&f.drops, 1).await;
}

#[tokio::test]
async fn eof_cancels_a_blocked_response_writer() {
    let mut f = Fixture::new(0).await;
    let payload = vec![1; MAX_UDP_PAYLOAD_LEN];
    // The duplex holds fewer than four framed replies. Leave them unread to
    // block the writer while upload continues independently.
    for _ in 0..6 {
        f.send(&destination(53), &payload).await;
        f.packet().await;
    }
    f.close().await;
    wait_count(&f.drops, 1).await;
}
