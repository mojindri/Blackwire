use super::super::{
    auth::cmd_key,
    inbound::{VmessInbound, VmessUserRegistry},
    udp_session::{open_vmess_udp_session, MAX_UDP_PAYLOAD_LEN},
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
use blackwire_common::BoxedStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::{sync::Mutex as AsyncMutex, time::timeout};

type Packet = (Address, Bytes);

struct TestRouter(Arc<AtomicUsize>);
impl Router for TestRouter {
    fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
        assert_eq!(ctx.network, blackwire_common::Network::Udp);
        assert_eq!(ctx.inbound_tag, "vmess-test");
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
                .send(if self.mode == 6 {
                    Bytes::new()
                } else if self.mode == 5 {
                    Bytes::from(vec![0; MAX_UDP_PAYLOAD_LEN + 1])
                } else {
                    data.clone()
                })
                .unwrap();
            if self.mode == 5 || self.mode == 6 {
                self.replies.send(data.clone()).unwrap();
            }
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
        assert!(ctx.user.as_deref().unwrap().starts_with("vmess-udp-test-"));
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
    flow: Option<Arc<dyn UdpOutboundSession>>,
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
    async fn new(mode: usize, destination: &Address) -> Self {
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
            "vmess-udp-test-{}",
            NEXT_USER.fetch_add(1, Ordering::SeqCst)
        )
        .into();
        let registry = VmessUserRegistry::new();
        let uuid = [1; 16];
        registry.add_user(uuid, user.clone());
        let inbound = VmessInbound::new("vmess-test", registry, None, Some(limiter.clone()));
        let (stream, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(async move {
            inbound
                .handle(
                    Box::new(server),
                    "127.0.0.1:3210".parse().unwrap(),
                    dispatcher,
                )
                .await
        });
        let flow = open_vmess_udp_session(Box::new(stream), &cmd_key(&uuid), destination)
            .await
            .unwrap();
        Self {
            flow: Some(flow),
            task,
            packets,
            selected,
            opens,
            drops,
            limiter,
            user,
        }
    }
    async fn send(&self, data: &[u8]) {
        self.flow
            .as_ref()
            .unwrap()
            .send(Bytes::copy_from_slice(data))
            .await
            .unwrap();
    }
    async fn received(&self) -> Bytes {
        timeout(Duration::from_secs(2), self.flow.as_ref().unwrap().recv())
            .await
            .unwrap()
            .unwrap()
            .data
    }
    async fn packet(&mut self) -> Packet {
        timeout(Duration::from_secs(2), self.packets.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn close(&mut self) {
        self.flow.take();
        let result = timeout(Duration::from_secs(1), &mut self.task)
            .await
            .unwrap()
            .unwrap();
        if let Err(error) = result {
            assert!(
                matches!(error, ProxyError::Io(ref io) if matches!(io.kind(), std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset)),
                "unexpected relay failure: {error}"
            );
        }
    }
}
fn destination() -> Address {
    Address::Domain("unresolvable.invalid".into(), 53)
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
async fn authenticated_routing_preserves_packets_extra_replies_maximum_and_user_limits() {
    let mut f = Fixture::new(0, &destination()).await;
    f.send(b"wait").await;
    assert_eq!(f.packet().await.0, destination());
    assert!(f.limiter.try_acquire(Some(&f.user)).is_none());
    f.send(b"two").await;
    f.packet().await;
    assert_eq!(f.received().await, b"two".as_slice());
    assert_eq!(f.received().await, b"extra".as_slice());
    let maximum = vec![7; MAX_UDP_PAYLOAD_LEN];
    f.send(&maximum).await;
    assert_eq!(f.packet().await.1.as_ref(), maximum);
    assert_eq!(f.received().await.as_ref(), maximum);
    assert_eq!(f.opens.load(Ordering::SeqCst), 1);
    f.close().await;
    wait_count(&f.drops, 1).await;
    assert!(f.limiter.try_acquire(Some(&f.user)).is_some());
    for direction in ["uplink", "downlink"] {
        assert!(
            runtime_stats::get(&format!("user>>>{}>>>traffic>>>{direction}", f.user), false)
                .unwrap()
                >= MAX_UDP_PAYLOAD_LEN as i64
        );
    }
}

#[tokio::test]
async fn route_reload_retires_the_old_fixed_destination_session() {
    let mut f = Fixture::new(0, &destination()).await;
    f.send(b"wait").await;
    f.packet().await;
    f.selected.store(1, Ordering::SeqCst);
    f.send(b"new").await;
    f.packet().await;
    assert_eq!(f.received().await, b"new".as_slice());
    assert_eq!(f.opens.load(Ordering::SeqCst), 2);
    wait_count(&f.drops, 1).await;
    f.close().await;
    wait_count(&f.drops, 2).await;
}

#[tokio::test]
async fn explicit_no_session_uses_routed_roundtrip_for_ipv4_and_ipv6_targets() {
    for dest in [
        Address::Ipv4("192.0.2.1".parse().unwrap(), 53),
        Address::Ipv6("2001:db8::1".parse().unwrap(), 53),
    ] {
        let mut f = Fixture::new(1, &dest).await;
        f.send(b"routed").await;
        assert_eq!(f.packet().await.0, dest);
        assert_eq!(f.received().await, b"routed".as_slice());
        f.close().await;
    }
}

#[tokio::test]
async fn failed_selected_outbound_never_sends_directly() {
    let trap = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut f = Fixture::new(2, &Address::from(trap.local_addr().unwrap())).await;
    f.send(b"must-not-leak").await;
    wait_count(&f.opens, 1).await;
    assert!(timeout(Duration::from_millis(100), trap.recv(&mut [0; 64]))
        .await
        .is_err());
    assert!(f.packets.try_recv().is_err());
    f.close().await;
}

#[tokio::test]
async fn eof_cancels_blocked_opens_sends_and_response_writes() {
    for mode in [3, 4] {
        let mut f = Fixture::new(mode, &destination()).await;
        f.send(b"blocked").await;
        wait_count(&f.opens, 1).await;
        f.close().await;
        wait_count(&f.drops, 1).await;
    }
    let mut f = Fixture::new(0, &destination()).await;
    for _ in 0..6 {
        f.send(&vec![1; MAX_UDP_PAYLOAD_LEN]).await;
        f.packet().await;
    }
    f.close().await;
    wait_count(&f.drops, 1).await;
}

#[tokio::test]
async fn empty_and_oversized_replies_do_not_emit_eof_split_packets_or_poison_the_writer() {
    for mode in [5, 6] {
        let mut f = Fixture::new(mode, &destination()).await;
        for payload in [b"first".as_slice(), b"second"] {
            f.send(payload).await;
            f.packet().await;
            assert_eq!(f.received().await.as_ref(), payload);
        }
        assert_eq!(f.opens.load(Ordering::SeqCst), 1);
        f.close().await;
        wait_count(&f.drops, 1).await;
    }
}

#[tokio::test]
async fn aes_and_chacha_with_masking_padding_and_authenticated_lengths_keep_packet_boundaries() {
    use super::super::{
        codec::Security,
        stream::{
            REQUEST_OPTION_AUTHENTICATED_LENGTH, REQUEST_OPTION_CHUNK_MASKING,
            REQUEST_OPTION_GLOBAL_PADDING,
        },
    };
    for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
        for options in [
            0,
            REQUEST_OPTION_CHUNK_MASKING
                | REQUEST_OPTION_GLOBAL_PADDING
                | REQUEST_OPTION_AUTHENTICATED_LENGTH,
        ] {
            let selected = Arc::new(AtomicUsize::new(0));
            let (tx, mut packets) = mpsc::unbounded_channel();
            let handler = Arc::new(TestOutbound {
                tag: "first",
                mode: 5,
                packets: tx,
                opens: Arc::new(AtomicUsize::new(0)),
                drops: Arc::new(AtomicUsize::new(0)),
            });
            let dispatcher = DefaultDispatcher::new(
                Arc::new(TestRouter(selected)),
                [("first".into(), handler as Arc<dyn OutboundHandler>)]
                    .into_iter()
                    .collect(),
            );
            let (peer, stream) = tokio::io::duplex(8192);
            let request_key = [1; 16];
            let request_iv = [2; 16];
            let response_key = [3; 16];
            let response_iv = [4; 16];
            let server = VmessStream::new_bidir_with_auth_len_base(
                Box::new(stream),
                &request_key,
                &request_iv,
                &response_key,
                &response_iv,
                &request_key,
                &request_iv,
                security,
                options,
            );
            let maximum = server.max_datagram_payload();
            let context = Context::new("vmess-test", "127.0.0.1:3210".parse().unwrap())
                .with_user("vmess-udp-test-options");
            let task = tokio::spawn(relay_vmess_udp(server, destination(), context, dispatcher));
            let mut peer = VmessStream::new_bidir_with_auth_len_base(
                Box::new(peer),
                &response_key,
                &response_iv,
                &request_key,
                &request_iv,
                &request_key,
                &request_iv,
                security,
                options,
            )
            .into_datagram_mode();
            for payload in [vec![9; maximum], b"next".to_vec()] {
                peer.write_all(&payload).await.unwrap();
                peer.flush().await.unwrap();
                timeout(Duration::from_secs(2), packets.recv())
                    .await
                    .unwrap()
                    .unwrap();
                let mut response = vec![0; 65535];
                let n = timeout(Duration::from_secs(2), peer.read(&mut response))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&response[..n], payload);
            }
            peer.shutdown().await.unwrap();
            timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
}
