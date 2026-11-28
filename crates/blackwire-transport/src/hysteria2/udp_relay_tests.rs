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

struct Fixture {
    _endpoints: (quinn::Endpoint, quinn::Endpoint),
    client: Connection,
    server: Connection,
    state: Hysteria2UdpServeState,
    sessions: Sessions,
    scheduled: mpsc::Receiver<ScheduledUdpDatagram>,
    packets: mpsc::UnboundedReceiver<(Context, Address, Bytes)>,
    selected: Arc<AtomicUsize>,
    opens: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}
impl Fixture {
    async fn new(mode: usize, limits: Limits) -> Self {
        let (cert, key) = crate::quic::dev_self_signed().unwrap();
        let endpoint =
            crate::quic::build_server_endpoint("127.0.0.1:0".parse().unwrap(), &cert, &key)
                .unwrap();
        let client_endpoint = crate::quic::build_client_endpoint(true).unwrap();
        let connecting = client_endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap();
        let (client, server) =
            tokio::join!(connecting, async { endpoint.accept().await.unwrap().await });
        let (client, server) = (client.unwrap(), server.unwrap());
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
        let state = Hysteria2UdpServeState {
            inbound_tag: "test".into(),
            user: Some("hy-routed-user".into()),
            dispatcher: DefaultDispatcher::new(Arc::new(TestRouter(selected.clone())), outbounds),
            diagnostics: Hysteria2Diagnostics {
                conn_id: 0,
                stats: Arc::new(Hysteria2ConnectionStats::default()),
            },
        };
        let (tx, scheduled) = mpsc::channel(32);
        let sessions = Sessions::new(
            server.clone(),
            state.clone(),
            Arc::new(StdMutex::new(FecEncoder::new(Default::default()))),
            tx,
            Default::default(),
            limits,
        );
        Self {
            _endpoints: (endpoint, client_endpoint),
            client,
            server,
            state,
            sessions,
            scheduled,
            packets,
            selected,
            opens,
            drops,
        }
    }
    fn request(&mut self, id: u32, port: u16, data: &[u8]) {
        self.sessions.handle(UdpDatagram {
            session_id: id,
            packet_id: 9000,
            frag_id: 0,
            frag_num: 1,
            dest: Destination::Domain("unresolvable.invalid".into(), port),
            data: Bytes::copy_from_slice(data),
        });
    }
    async fn packet(&mut self) -> (Context, Address, Bytes) {
        timeout(Duration::from_secs(2), self.packets.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn reply(&mut self) -> UdpDatagram {
        let item = timeout(Duration::from_secs(2), self.scheduled.recv())
            .await
            .unwrap()
            .unwrap();
        let mut reassembly = crate::udp_fragment::Reassembler::default();
        let mut result = None;
        for raw in std::iter::once(item.packet.payload).chain(item.packet.followups) {
            let dg = super::super::super::udp::decode_udp_datagram(&raw).unwrap();
            result = super::super::super::udp::reassemble_udp_datagram(&mut reassembly, dg)
                .unwrap()
                .or(result);
        }
        result.unwrap()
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
async fn persistent_routes_preserve_metadata_fragmentation_extra_empty_and_independent_ids() {
    let mut f = Fixture::new(0, Limits::default()).await;
    f.request(7, 53, b"hold");
    let (ctx, dest, _) = f.packet().await;
    assert_eq!(ctx.user.as_deref(), Some("hy-routed-user"));
    assert_eq!(ctx.source, Some(f.server.remote_address()));
    assert_eq!(dest, Address::Domain("unresolvable.invalid".into(), 53));
    f.request(7, 53, b"two");
    f.packet().await;
    for (id, data) in [b"two".as_slice(), b"extra".as_slice(), b"".as_slice()]
        .into_iter()
        .enumerate()
    {
        let reply = f.reply().await;
        assert_eq!(reply.session_id, 7);
        assert_eq!(reply.packet_id, id as u16);
        assert_eq!(reply.data.as_ref(), data);
        assert_eq!(destination_to_address(&reply.dest), dest);
    }
    assert_eq!(f.opens.load(Ordering::SeqCst), 1);
    let payload = vec![9; 8192];
    f.request(7, 443, &payload);
    f.packet().await;
    let reply = f.reply().await;
    assert_eq!(reply.packet_id, 3);
    assert_eq!(reply.data.as_ref(), payload);
    assert_eq!(
        destination_to_address(&reply.dest),
        Address::Domain("unresolvable.invalid".into(), 443)
    );
    f.selected.store(1, Ordering::SeqCst);
    f.request(7, 53, b"changed");
    f.packet().await;
    assert_eq!(f.reply().await.data.as_ref(), b"changed");
    count(&f.drops, 1).await;
    assert_eq!(f.opens.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn explicit_roundtrip_and_failed_selected_outbound_do_not_bypass_router() {
    let mut f = Fixture::new(1, Limits::default()).await;
    f.request(1, 53, b"roundtrip");
    f.packet().await;
    assert_eq!(f.reply().await.data.as_ref(), b"roundtrip");
    let mut f = Fixture::new(2, Limits::default()).await;
    let trap = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    f.sessions.handle(UdpDatagram {
        session_id: 1,
        packet_id: 2,
        frag_id: 0,
        frag_num: 1,
        dest: Destination::V4(
            std::net::Ipv4Addr::LOCALHOST,
            trap.local_addr().unwrap().port(),
        ),
        data: Bytes::from_static(b"rejected"),
    });
    count(&f.opens, 1).await;
    assert!(timeout(Duration::from_millis(40), f.scheduled.recv())
        .await
        .is_err());
    assert!(f.packets.try_recv().is_err());
    assert!(
        timeout(Duration::from_millis(40), trap.recv_from(&mut [0; 64]))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn request_flow_session_limits_and_cancellation_release_admission() {
    let mut f = Fixture::new(
        3,
        Limits {
            sessions: 1,
            flows: 1,
            request_bytes: 5,
            ..Limits::default()
        },
    )
    .await;
    f.request(1, 53, b"hold");
    count(&f.opens, 1).await;
    f.request(1, 53, b"xx"); // Byte limit: held open owns four bytes.
    f.request(1, 443, b""); // Flow limit, even empty requests reserve one byte.
    f.request(2, 53, b""); // Session limit.
    assert_eq!(f.sessions.requests.available_permits(), 1);
    assert_eq!(
        f.state
            .diagnostics
            .stats
            .udp_datagrams_worker_drops
            .load(Ordering::Relaxed),
        3
    );
    f.sessions.limits.flow_idle = Duration::ZERO;
    f.sessions.limits.session_idle = Duration::ZERO;
    f.sessions.expire(Instant::now());
    count(&f.drops, 1).await;
    assert!(f.sessions.entries.is_empty());
    assert_eq!(f.sessions.requests.available_permits(), 5);
    assert_eq!(f.sessions.slots.available_permits(), 1);
}

#[tokio::test]
async fn destination_limit_and_expiry_retire_queued_reply_tokens() {
    let mut f = Fixture::new(0, Limits::default()).await;
    f.request(1, 53, b"queued");
    f.packet().await;
    let queued = timeout(Duration::from_secs(2), f.scheduled.recv())
        .await
        .unwrap()
        .unwrap();
    for port in 100..131 {
        f.request(1, port, b"hold");
    }
    f.request(1, 999, b"hold");
    assert_eq!(f.sessions.entries[&1].flows.len(), MAX_FLOWS);
    assert!(!queued.packet.cancellation.as_ref().unwrap().is_cancelled());
    f.sessions.limits.flow_idle = Duration::ZERO;
    f.sessions.expire(Instant::now());
    assert!(queued.packet.cancellation.as_ref().unwrap().is_cancelled());
    assert!(f.sessions.entries[&1].flows.is_empty());
}

#[tokio::test]
async fn reply_byte_budget_survives_channel_receive_and_fragment_clones() {
    let payload = vec![3; 8192];
    let mut f = Fixture::new(
        0,
        Limits {
            reply_bytes: 9000,
            ..Limits::default()
        },
    )
    .await;
    f.request(1, 443, &payload);
    f.packet().await;
    let first = timeout(Duration::from_secs(2), f.scheduled.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!first.packet.followups.is_empty());
    let fragment = first.packet.followups[0].clone();
    f.request(1, 443, &payload);
    f.packet().await;
    assert!(timeout(Duration::from_millis(40), f.scheduled.recv())
        .await
        .is_err());
    drop(first);
    assert!(timeout(Duration::from_millis(40), f.scheduled.recv())
        .await
        .is_err());
    drop(fragment);
    let second = timeout(Duration::from_secs(2), f.scheduled.recv())
        .await
        .unwrap()
        .unwrap();
    drop(second);
    assert_eq!(f.sessions.replies.available_permits(), 9000);
}

#[tokio::test]
async fn oversized_reply_drops_without_poisoning_following_small_reply() {
    let mut f = Fixture::new(
        0,
        Limits {
            reply_bytes: 100,
            ..Limits::default()
        },
    )
    .await;
    f.request(1, 53, &[0; 200]);
    f.packet().await;
    f.request(1, 53, b"valid");
    f.packet().await;
    assert_eq!(f.reply().await.data.as_ref(), b"valid");
    assert_eq!(f.opens.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn service_owner_drop_cancels_pending_open_and_scheduler() {
    let mut f = Fixture::new(3, Limits::default()).await;
    let task = UdpSchedulerOwner(tokio::spawn(serve_udp_sessions(
        f.server.clone(),
        f.state.clone(),
        true,
        Default::default(),
        Default::default(),
    )));
    let request = UdpDatagram {
        session_id: 1,
        packet_id: 8,
        frag_id: 0,
        frag_num: 1,
        dest: Destination::Domain("unresolvable.invalid".into(), 53),
        data: Bytes::from_static(b"hold"),
    };
    for wire in super::super::super::udp::fragment_udp_datagram(&request, 1000).unwrap() {
        f.client.send_datagram(wire).unwrap();
    }
    count(&f.opens, 1).await;
    drop(task);
    count(&f.drops, 1).await;
    assert!(f.packets.try_recv().is_err());
}

#[tokio::test]
async fn actual_wire_service_reassembles_and_sends_independent_replies() {
    let mut f = Fixture::new(0, Limits::default()).await;
    let _task = UdpSchedulerOwner(tokio::spawn(serve_udp_sessions(
        f.server.clone(),
        f.state.clone(),
        true,
        Default::default(),
        Default::default(),
    )));
    let payload = vec![8; 8192];
    for data in [payload.as_slice(), b"two".as_slice()] {
        let request = UdpDatagram {
            session_id: 42,
            packet_id: 300,
            frag_id: 0,
            frag_num: 1,
            dest: Destination::Domain("unresolvable.invalid".into(), 443),
            data: Bytes::copy_from_slice(data),
        };
        for wire in super::super::super::udp::fragment_udp_datagram(&request, 1000).unwrap() {
            f.client.send_datagram(wire).unwrap();
        }
        f.packet().await;
        let expected = if data == b"two" {
            vec![b"two".as_slice(), b"extra".as_slice(), b"".as_slice()]
        } else {
            vec![payload.as_slice()]
        };
        let mut reassembly = crate::udp_fragment::Reassembler::default();
        for expected in expected {
            let reply = timeout(Duration::from_secs(2), async {
                loop {
                    let raw = f.client.read_datagram().await.unwrap();
                    let dg = super::super::super::udp::decode_udp_datagram(&raw).unwrap();
                    if let Some(packet) =
                        super::super::super::udp::reassemble_udp_datagram(&mut reassembly, dg)
                            .unwrap()
                    {
                        break packet;
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(reply.data.as_ref(), expected);
            assert_eq!(reply.session_id, 42);
        }
    }
    assert_eq!(f.opens.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn scheduler_discards_retired_queued_replies_and_keeps_live_replies() {
    let mut f = Fixture::new(0, Limits::default()).await;
    f.request(1, 53, b"retired");
    f.packet().await;
    let old = timeout(Duration::from_secs(2), f.scheduled.recv())
        .await
        .unwrap()
        .unwrap();
    f.sessions.limits.flow_idle = Duration::ZERO;
    f.sessions.expire(Instant::now());
    f.sessions.limits.flow_idle = FLOW_IDLE;
    f.request(1, 53, b"live");
    f.packet().await;
    let live = timeout(Duration::from_secs(2), f.scheduled.recv())
        .await
        .unwrap()
        .unwrap();
    let (tx, rx) = mpsc::channel(2);
    tx.send(old).await.unwrap();
    tx.send(live).await.unwrap();
    let _owner = UdpSchedulerOwner(tokio::spawn(send_scheduled_udp_datagrams(
        f.server.clone(),
        "test".into(),
        f.state.diagnostics.clone(),
        rx,
    )));
    let raw = timeout(Duration::from_secs(2), f.client.read_datagram())
        .await
        .unwrap()
        .unwrap();
    let reply = super::super::super::udp::decode_udp_datagram(&raw).unwrap();
    assert_eq!(reply.data.as_ref(), b"live");
    assert!(timeout(Duration::from_millis(40), f.client.read_datagram())
        .await
        .is_err());
}

#[tokio::test]
async fn cancellation_interrupts_reply_budget_wait_and_releases_worker_slot() {
    let mut f = Fixture::new(
        0,
        Limits {
            reply_bytes: 9000,
            ..Limits::default()
        },
    )
    .await;
    f.request(1, 443, &[3; 8192]);
    f.packet().await;
    let first = timeout(Duration::from_secs(2), f.scheduled.recv())
        .await
        .unwrap()
        .unwrap();
    f.request(1, 443, &[3; 8192]);
    f.packet().await;
    assert!(timeout(Duration::from_millis(40), f.scheduled.recv())
        .await
        .is_err());
    f.sessions.limits.flow_idle = Duration::ZERO;
    f.sessions.expire(Instant::now());
    count(&f.drops, 1).await;
    timeout(Duration::from_secs(2), async {
        while f.sessions.slots.available_permits() != f.sessions.limits.flows {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(first.packet.cancellation.as_ref().unwrap().is_cancelled());
    drop(first);
    assert_eq!(f.sessions.replies.available_permits(), 9000);
}

#[tokio::test]
async fn connection_close_cancels_blocked_outbound_send() {
    let mut f = Fixture::new(4, Limits::default()).await;
    let _owner = UdpSchedulerOwner(tokio::spawn(serve_udp_sessions(
        f.server.clone(),
        f.state.clone(),
        true,
        Default::default(),
        Default::default(),
    )));
    let request = UdpDatagram {
        session_id: 1,
        packet_id: 8,
        frag_id: 0,
        frag_num: 1,
        dest: Destination::Domain("unresolvable.invalid".into(), 53),
        data: Bytes::from_static(b"blocked"),
    };
    for wire in super::super::super::udp::fragment_udp_datagram(&request, 1000).unwrap() {
        f.client.send_datagram(wire).unwrap();
    }
    f.packet().await;
    f.client.close(0u32.into(), b"done");
    count(&f.drops, 1).await;
}
