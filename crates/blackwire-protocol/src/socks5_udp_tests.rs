use super::*;
use async_trait::async_trait;
use blackwire_app::{
    dispatcher::DefaultDispatcher,
    features::{InboundHandler, OutboundHandler, UdpOutboundResponse},
    router::{Route, Router, RoutingContext},
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{io::AsyncWriteExt, sync::Mutex as AsyncMutex, time::timeout};

type Packet = (Address, Bytes);

struct TestRouter(Arc<AtomicUsize>);
impl Router for TestRouter {
    fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
        assert_eq!(ctx.network, blackwire_common::Network::Udp);
        assert_eq!(ctx.inbound_tag, "socks-test");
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
}
#[async_trait]
impl UdpOutboundSession for TestSession {
    async fn send(&self, data: Bytes) -> Result<(), ProxyError> {
        self.packets
            .send((self.destination.clone(), data.clone()))
            .unwrap();
        if data != b"wait".as_slice() {
            self.replies.send(data.clone()).unwrap();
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

struct Fixture {
    control: tokio::io::DuplexStream,
    task: JoinHandle<Result<(), ProxyError>>,
    client: UdpSocket,
    relay: SocketAddr,
    packets: mpsc::UnboundedReceiver<Packet>,
    selected: Arc<AtomicUsize>,
    opens: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Fixture {
    async fn new(mode: usize, full_handshake: bool) -> Self {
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
        let (mut control, stream) = tokio::io::duplex(1024);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (task, relay) = if full_handshake {
            let source = client.local_addr().unwrap();
            let task = tokio::spawn(async move {
                crate::socks::Socks5Inbound::new("socks-test", None)
                    .handle(Box::new(stream), source, dispatcher)
                    .await
            });
            control.write_all(&[5, 1, 0]).await.unwrap();
            let mut response = [0; 2];
            control.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [5, 0]);
            control
                .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut response = [0; 10];
            control.read_exact(&mut response).await.unwrap();
            assert_eq!(&response[..4], &[5, 0, 0, 1]);
            (
                task,
                SocketAddr::from((
                    [127, 0, 0, 1],
                    u16::from_be_bytes([response[8], response[9]]),
                )),
            )
        } else {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let relay = udp.local_addr().unwrap();
            (
                tokio::spawn(relay_socks5_udp(
                    Box::new(stream),
                    udp,
                    std::net::Ipv4Addr::LOCALHOST.into(),
                    Arc::from("socks-test"),
                    dispatcher,
                )),
                relay,
            )
        };
        Self {
            control,
            task,
            client,
            relay,
            packets,
            selected,
            opens,
            drops,
        }
    }
    async fn send(&self, dest: &Address, data: &[u8]) {
        self.client
            .send_to(&encode_udp_datagram(dest, data).unwrap(), self.relay)
            .await
            .unwrap();
    }
    async fn received(&self) -> (Address, Vec<u8>) {
        let mut buf = [0; 1024];
        let (n, _) = timeout(Duration::from_secs(2), self.client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (dest, data) = parse_udp_datagram(&buf[..n]).unwrap();
        (dest, data.to_vec())
    }
    async fn packet(&mut self) -> Packet {
        timeout(Duration::from_secs(2), self.packets.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn close(&mut self) {
        self.control.shutdown().await.unwrap();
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

#[test]
fn short_and_fragmented_datagrams_are_rejected_without_panicking() {
    for packet in [
        b"".as_slice(),
        &[0],
        &[0, 0],
        &[0, 0, 0],
        &[0, 0, 1, 1, 127, 0, 0, 1, 0, 53],
    ] {
        assert!(parse_udp_datagram(packet).is_err());
    }
}

#[tokio::test]
async fn handshake_routes_unresolved_domains_and_preserves_independent_extra_empty_replies() {
    let mut f = Fixture::new(0, true).await;
    let dest = destination(53);
    f.send(&dest, b"wait").await;
    assert_eq!(
        f.packet().await,
        (dest.clone(), Bytes::from_static(b"wait"))
    );
    f.send(&dest, b"two").await;
    assert_eq!(f.packet().await.1, b"two".as_slice());
    for data in [b"two".as_slice(), b"extra", b""] {
        assert_eq!(f.received().await, (dest.clone(), data.to_vec()));
    }
    f.send(&dest, b"").await;
    assert!(f.packet().await.1.is_empty());
    assert_eq!(f.received().await, (dest, Vec::new()));
    assert_eq!(f.opens.load(Ordering::SeqCst), 1);
    f.close().await;
    wait_count(&f.drops, 1).await;
}

#[tokio::test]
async fn route_reload_retires_session_and_destination_flows_are_independent() {
    let mut f = Fixture::new(0, false).await;
    let first = destination(53);
    let second = destination(54);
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
    let mut f = Fixture::new(1, false).await;
    let dest = destination(53);
    f.send(&dest, b"routed").await;
    f.packet().await;
    assert_eq!(f.received().await, (dest, b"routed".to_vec()));
    f.close().await;
}

#[tokio::test]
async fn peers_with_the_same_ip_keep_separate_sessions_and_reply_ports() {
    let mut f = Fixture::new(0, false).await;
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dest = destination(53);
    f.send(&dest, b"wait").await;
    f.packet().await;
    second
        .send_to(&encode_udp_datagram(&dest, b"second").unwrap(), f.relay)
        .await
        .unwrap();
    f.packet().await;
    let mut buffer = [0; 1024];
    let n = timeout(Duration::from_secs(2), second.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parse_udp_datagram(&buffer[..n]).unwrap().1, b"second");
    assert!(
        timeout(Duration::from_millis(50), f.client.recv(&mut buffer))
            .await
            .is_err()
    );
    assert_eq!(f.opens.load(Ordering::SeqCst), 2);
    f.close().await;
    wait_count(&f.drops, 2).await;
}

#[tokio::test]
async fn outbound_open_failure_never_sends_directly() {
    let trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut f = Fixture::new(2, false).await;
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
async fn control_eof_cancels_blocked_opens_and_flow_admission_is_bounded() {
    let mut f = Fixture::new(3, false).await;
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
