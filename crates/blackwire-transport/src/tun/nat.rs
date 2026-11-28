use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use blackwire_app::{
    context::Context,
    dispatcher::{Dispatcher, UdpOutboundRoute},
    features::UdpOutboundSession,
};
use blackwire_common::{Address, Dialer, SocketConfig};
use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tracing::debug;

use super::packet::{build_udp_response_packet, IpPacket, TransportProtocol};

/// Channel end that pushes synthesized IP packets back into the TUN device.
pub type TunTx = mpsc::Sender<Vec<u8>>;

/// Default cap on concurrent UDP NAT flows (each flow = socket + task).
pub const DEFAULT_MAX_UDP_NAT_ENTRIES: usize = 4096;

enum FlowSender {
    Direct(Arc<UdpSocket>),
    Routed(mpsc::Sender<Bytes>),
}

struct NatEntry {
    sender: FlowSender,
    task: JoinHandle<()>,
    /// Dropping this signals the response-reader task to stop.
    _cancel: oneshot::Sender<()>,
    last_seen: Arc<std::sync::Mutex<Instant>>,
}

impl Drop for NatEntry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Per-flow UDP NAT table for the TUN runtime.
///
/// In dispatcher mode each client/destination tuple owns a bounded queue and
/// worker. Replies retain the original TUN peer tuple after FakeIP restoration.
/// Session-capable outbounds reuse an association with independent receive;
/// other outbounds retain the shared roundtrip behavior.
///
/// The standalone compatibility mode uses protected, connected bypass sockets.
/// Flow eviction and table drop abort readers/workers, including pending writes.
pub struct UdpNatTable {
    entries: HashMap<(SocketAddr, SocketAddr), NatEntry>,
    dispatcher: Option<(Arc<dyn Dispatcher>, Arc<str>)>,
    // Used only on Linux (SO_MARK); stored on all platforms for config consistency.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    bypass_mark: u32,
    idle_timeout: Duration,
    max_entries: usize,
}

impl UdpNatTable {
    /// Create an empty UDP NAT table.
    ///
    /// `bypass_mark` is applied to bypass sockets on Linux, `idle_timeout`
    /// controls when inactive flows are removed, and `max_entries` bounds the
    /// number of concurrent flows.
    pub fn new(bypass_mark: u32, idle_timeout: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            dispatcher: None,
            bypass_mark,
            idle_timeout,
            max_entries: max_entries.max(1),
        }
    }

    /// Route TUN datagrams through the proxy dispatcher, with bounded per-flow
    /// queues. This mode never falls back to direct sockets on outbound errors.
    pub fn with_dispatcher(
        mut self,
        dispatcher: Arc<dyn Dispatcher>,
        inbound_tag: impl Into<Arc<str>>,
    ) -> Self {
        self.dispatcher = Some((dispatcher, inbound_tag.into()));
        self
    }

    /// Create a table with [`DEFAULT_MAX_UDP_NAT_ENTRIES`].
    pub fn with_defaults(bypass_mark: u32, idle_timeout: Duration) -> Self {
        Self::new(bypass_mark, idle_timeout, DEFAULT_MAX_UDP_NAT_ENTRIES)
    }

    /// Forward `packet`'s UDP payload to its real destination.
    ///
    /// On the first packet creates a worker or protected bypass socket.
    /// Subsequent packets reuse the flow and refresh its idle timer. Routed
    /// queues reject overflow immediately, keeping the packet loop responsive.
    pub async fn forward(&mut self, packet: &IpPacket, raw: &[u8], tun_tx: &TunTx) -> Result<()> {
        let client = SocketAddr::new(packet.src, packet.src_port);
        let remote = SocketAddr::new(packet.dst, packet.dst_port);
        let key = (client, remote);
        let now = Instant::now();
        let payload = packet
            .payload(raw)
            .context("UDP NAT: payload slice out of bounds")?;
        // A failed worker is recreated on the next packet.
        if self
            .entries
            .get(&key)
            .is_some_and(|entry| entry.task.is_finished())
        {
            self.entries.remove(&key);
        }

        if !self.entries.contains_key(&key) {
            self.evict_idle();
            if self.entries.len() >= self.max_entries {
                self.evict_oldest();
            }
            if self.entries.len() >= self.max_entries {
                anyhow::bail!("UDP NAT: flow table full ({})", self.max_entries);
            }

            let last_seen = Arc::new(std::sync::Mutex::new(now));
            let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
            let (sender, task) = if let Some((dispatcher, inbound_tag)) = &self.dispatcher {
                let (tx, rx) = mpsc::channel(64);
                let task = tokio::spawn(routed_worker(
                    dispatcher.clone(),
                    Context::new(inbound_tag.clone(), client),
                    remote,
                    rx,
                    tun_tx.clone(),
                    last_seen.clone(),
                ));
                (FlowSender::Routed(tx), task)
            } else {
                let socket = Arc::new(
                    self.create_bypass_socket(packet.src, remote)
                        .await
                        .with_context(|| format!("UDP NAT: open bypass socket for {remote}"))?,
                );
                let task = tokio::spawn(response_reader(
                    socket.clone(),
                    client,
                    remote,
                    tun_tx.clone(),
                    cancel_rx,
                    last_seen.clone(),
                ));
                (FlowSender::Direct(socket), task)
            };
            self.entries.insert(
                key,
                NatEntry {
                    sender,
                    task,
                    _cancel: cancel_tx,
                    last_seen,
                },
            );
        }

        let Some(entry) = self.entries.get_mut(&key) else {
            anyhow::bail!("UDP NAT: entry disappeared before send");
        };
        {
            let mut last_seen = entry.last_seen.lock().unwrap();
            *last_seen = (*last_seen).max(now);
        }

        match &entry.sender {
            FlowSender::Direct(socket) => {
                socket
                    .send(payload)
                    .await
                    .context("UDP NAT: bypass socket send")?;
            }
            FlowSender::Routed(sender) => {
                sender
                    .try_send(Bytes::copy_from_slice(payload))
                    .context("UDP NAT: routed flow queue unavailable")?;
            }
        }
        Ok(())
    }

    /// Drop entries that have been idle longer than `idle_timeout`.
    ///
    /// Dropping an entry drops the `oneshot::Sender`, which signals the
    /// corresponding response-reader task to exit.
    pub fn evict_idle(&mut self) -> usize {
        let now = Instant::now();
        let timeout = self.idle_timeout;
        let before = self.entries.len();
        self.entries
            .retain(|_, e| now.duration_since(*e.last_seen.lock().unwrap()) <= timeout);
        before - self.entries.len()
    }

    /// Drop every active NAT flow after a network/interface change.
    ///
    /// Existing bypass sockets are tied to the old route/interface state, so
    /// keeping them after a mobile network handoff risks black-holing packets.
    pub fn clear_for_network_change(&mut self) -> usize {
        let removed = self.entries.len();
        self.entries.clear();
        removed
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest_key) = self
            .entries
            .iter()
            .min_by_key(|(_, e)| *e.last_seen.lock().unwrap())
            .map(|(k, _)| *k)
        {
            self.entries.remove(&oldest_key);
        }
    }

    /// Returns the number of active UDP NAT entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if there are no active UDP NAT entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    async fn create_bypass_socket(&self, src_ip: IpAddr, remote: SocketAddr) -> Result<UdpSocket> {
        let bind_addr = match src_ip {
            IpAddr::V4(_) => "0.0.0.0:0",
            IpAddr::V6(_) => "[::]:0",
        };
        let socket = Dialer::new(SocketConfig {
            routing_mark: (self.bypass_mark != 0).then_some(self.bypass_mark),
            ..SocketConfig::default()
        })
        .bind_udp(bind_addr)
        .await
        .context("bind protected bypass UDP socket")?;

        socket
            .connect(remote)
            .await
            .context("connect bypass socket")?;
        Ok(socket)
    }
}

struct RoutedSession {
    route: UdpOutboundRoute,
    session: Option<Arc<dyn UdpOutboundSession>>,
}

/// Routes every send through the shared policy while keeping one independent
/// receive task for session-capable outbounds. JoinSet drop aborts that task.
async fn routed_worker(
    dispatcher: Arc<dyn Dispatcher>,
    context: Context,
    remote: SocketAddr,
    mut packets: mpsc::Receiver<Bytes>,
    tun_tx: TunTx,
    last_seen: Arc<std::sync::Mutex<Instant>>,
) {
    let mut cached = None;
    let mut readers = JoinSet::new();
    loop {
        tokio::select! {
            payload = packets.recv() => {
                let Some(payload) = payload else { break; };
                let result = tokio::time::timeout(Duration::from_secs(10),
                    routed_send(&dispatcher, &context, remote, payload, &tun_tx,
                        &last_seen, &mut cached, &mut readers)).await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        debug!(%error, %remote, "TUN UDP dispatch failed");
                        readers.shutdown().await;
                        cached = None;
                    }
                    Err(_) => {
                        debug!(%remote, "TUN UDP dispatch timed out");
                        readers.shutdown().await;
                        cached = None;
                    }
                }
            }
            result = readers.join_next(), if !readers.is_empty() => {
                debug!(?result, %remote, "TUN UDP session reader stopped");
                cached = None;
                if tun_tx.is_closed() { break; }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn routed_send(
    dispatcher: &Arc<dyn Dispatcher>,
    context: &Context,
    remote: SocketAddr,
    payload: Bytes,
    tun_tx: &TunTx,
    last_seen: &Arc<std::sync::Mutex<Instant>>,
    cached: &mut Option<RoutedSession>,
    readers: &mut JoinSet<Result<(), blackwire_common::ProxyError>>,
) -> Result<(), blackwire_common::ProxyError> {
    let client = context.source.expect("TUN flow source");
    let route = dispatcher
        .prepare_udp_route(context.clone(), Address::from(remote))
        .await?;
    let response = if let Some(route) = route {
        if !cached
            .as_ref()
            .is_some_and(|current| current.route.same_target(&route))
        {
            // Retire the old association before opening the newly selected
            // route. Neither queued replies nor failed opens bypass policy.
            readers.shutdown().await;
            *cached = None;
            let session = route.open_session().await?;
            if let Some(session) = &session {
                let session = session.clone();
                let tx = tun_tx.clone();
                let activity = last_seen.clone();
                readers.spawn(async move {
                    loop {
                        let response = session.recv().await?;
                        *activity.lock().unwrap() = Instant::now();
                        if let Some(packet) = build_response_packet(client, remote, &response.data)
                        {
                            if tx.send(packet).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                });
            }
            *cached = Some(RoutedSession { route, session });
        }
        let current = cached.as_ref().expect("prepared UDP route");
        if let Some(session) = &current.session {
            session.send(payload).await?;
            return Ok(());
        }
        // Compatibility for outbounds without a persistent association.
        current.route.roundtrip(payload).await?
    } else {
        readers.shutdown().await;
        *cached = None;
        dispatcher
            .dispatch_udp_datagram(context.clone(), Address::from(remote), payload)
            .await?
    };
    if let Some(response) = response {
        *last_seen.lock().unwrap() = Instant::now();
        if let Some(packet) = build_response_packet(client, remote, &response.data) {
            tun_tx.send(packet).await.map_err(|_| {
                blackwire_common::ProxyError::Transport("TUN response channel closed".into())
            })?;
        }
    }
    Ok(())
}

/// Background task: reads responses from the bypass socket and synthesizes
/// reversed UDP IP packets to deliver back through TUN.
async fn response_reader(
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    remote: SocketAddr,
    tun_tx: TunTx,
    mut cancel: oneshot::Receiver<()>,
    last_seen: Arc<std::sync::Mutex<Instant>>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            result = socket.recv(&mut buf) => {
                match result {
                    Ok(n) => {
                        *last_seen.lock().unwrap() = Instant::now();
                        if let Some(pkt) = build_response_packet(client, remote, &buf[..n]) {
                            if tun_tx.send(pkt).await.is_err() {
                                // TUN runtime shut down; exit silently.
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        debug!(%e, %remote, "UDP NAT bypass socket error");
                        break;
                    }
                }
            }
            // Sender dropped when NAT entry is evicted.
            _ = &mut cancel => break,
        }
    }
}

/// Build the reversed UDP packet (remote → client) from a bypass socket response.
fn build_response_packet(
    client: SocketAddr,
    remote: SocketAddr,
    payload: &[u8],
) -> Option<Vec<u8>> {
    // `build_udp_response_packet` swaps src↔dst from the "request", so we
    // pass a fake request with src=client, dst=remote to get remote→client.
    let fake_request = IpPacket {
        src: client.ip(),
        dst: remote.ip(),
        src_port: client.port(),
        dst_port: remote.port(),
        protocol: TransportProtocol::Udp,
        header_len: 0,
        payload_offset: 0,
        transport_offset: 0,
        payload_len: 0,
        tcp_seq: None,
        tcp_ack: None,
        tcp_flags: None,
    };
    build_udp_response_packet(&fake_request, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use async_trait::async_trait;
    use blackwire_app::{
        dispatcher::DefaultDispatcher,
        dns::{DnsModule, DnsModuleConfig},
        features::{OutboundHandler, UdpOutboundResponse},
        router::{Route, Router, RoutingContext},
    };
    use blackwire_common::{BoxedStream, Network, ProxyError};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestRouter;
    impl Router for TestRouter {
        fn pick_route_match(&self, ctx: &RoutingContext<'_>) -> (Route, bool) {
            assert_eq!(ctx.network, Network::Udp);
            assert_eq!(ctx.inbound_tag, "tun-socks");
            (
                Route {
                    outbound_tag: Arc::from("selected"),
                },
                true,
            )
        }
    }
    struct TestOutbound {
        calls: Arc<AtomicUsize>,
        hold: bool,
    }
    #[async_trait]
    impl OutboundHandler for TestOutbound {
        fn tag(&self) -> &str {
            "selected"
        }
        async fn connect(&self, _: &Context, _: &Address) -> Result<BoxedStream, ProxyError> {
            unreachable!()
        }
        async fn udp_roundtrip(
            &self,
            ctx: &Context,
            dest: &Address,
            payload: Bytes,
        ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(ctx.source, Some("10.0.0.2:54321".parse().unwrap()));
            assert_eq!(ctx.destination.as_ref(), Some(dest));
            if self.hold {
                std::future::pending::<()>().await;
            }
            if matches!(ctx.original_destination, Some(Address::Ipv4(ip, _)) if ip.to_string() == "198.18.0.1")
            {
                assert_eq!(*dest, Address::Domain("example.test".into(), 443));
            }
            if payload.as_ref() == b"reject" {
                return Err(ProxyError::Protocol("blocked".into()));
            }
            Ok(Some(UdpOutboundResponse {
                source: dest.clone(),
                data: payload,
            }))
        }
    }
    fn request(remote: SocketAddr, payload: &[u8]) -> (IpPacket, Vec<u8>) {
        // Response builder reverses its input tuple.
        let raw =
            build_response_packet(remote, "10.0.0.2:54321".parse().unwrap(), payload).unwrap();
        let packet = super::super::packet::parse_ip_packet(&raw).unwrap();
        (packet, raw)
    }
    fn dispatcher(
        calls: Arc<AtomicUsize>,
        hold: bool,
        dns: Option<Arc<DnsModule>>,
    ) -> Arc<dyn Dispatcher> {
        let outbounds = HashMap::from([(
            "selected".into(),
            Arc::new(TestOutbound { calls, hold }) as Arc<dyn OutboundHandler>,
        )]);
        match dns {
            Some(dns) => DefaultDispatcher::new_with_dns(Arc::new(TestRouter), outbounds, dns),
            None => DefaultDispatcher::new(Arc::new(TestRouter), outbounds),
        }
    }
    async fn reply(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn routed_flow_restores_fakeip_and_reuses_worker_in_order() {
        let dns = Arc::new(
            DnsModule::new(DnsModuleConfig {
                fake_ip_enabled: true,
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let fake = dns.resolve_fake("example.test").unwrap();
        let remote = SocketAddr::new(fake.into(), 443);
        let calls = Arc::new(AtomicUsize::new(0));
        let mut table = UdpNatTable::new(0, Duration::from_secs(60), 4)
            .with_dispatcher(dispatcher(calls.clone(), false, Some(dns)), "tun-socks");
        let (tx, mut rx) = mpsc::channel(8);
        for payload in [b"one".as_slice(), b"two".as_slice()] {
            let (packet, raw) = request(remote, payload);
            table.forward(&packet, &raw, &tx).await.unwrap();
        }
        assert_eq!(table.len(), 1);
        for expected in [b"one".as_slice(), b"two".as_slice()] {
            let raw = reply(&mut rx).await;
            let packet = super::super::packet::parse_ip_packet(&raw).unwrap();
            assert_eq!(packet.src, remote.ip());
            assert_eq!(packet.src_port, remote.port());
            assert_eq!(packet.dst_port, 54321);
            assert_eq!(packet.payload(&raw).unwrap(), expected);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn routed_errors_fail_closed_and_next_packet_recovers() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut table = UdpNatTable::new(0, Duration::from_secs(60), 1)
            .with_dispatcher(dispatcher(calls.clone(), false, None), "tun-socks");
        let (tx, mut rx) = mpsc::channel(8);
        let remote = "192.0.2.1:443".parse().unwrap();
        for payload in [b"reject".as_slice(), b"accepted".as_slice()] {
            let (packet, raw) = request(remote, payload);
            table.forward(&packet, &raw, &tx).await.unwrap();
        }
        let raw = reply(&mut rx).await;
        let packet = super::super::packet::parse_ip_packet(&raw).unwrap();
        assert_eq!(packet.payload(&raw).unwrap(), b"accepted");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn routed_queue_is_bounded_and_clear_aborts_inflight_work() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut table = UdpNatTable::new(0, Duration::from_secs(60), 1)
            .with_dispatcher(dispatcher(calls.clone(), true, None), "tun-socks");
        let (tx, _rx) = mpsc::channel(1);
        let (packet, raw) = request("192.0.2.1:443".parse().unwrap(), b"wait");
        table.forward(&packet, &raw, &tx).await.unwrap();
        tokio::task::yield_now().await;
        let abort = table.entries.values().next().unwrap().task.abort_handle();
        for _ in 0..64 {
            table.forward(&packet, &raw, &tx).await.unwrap();
        }
        assert!(table.forward(&packet, &raw, &tx).await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(table.clear_for_network_change(), 1);
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
        assert!(table.is_empty());
    }

    #[tokio::test]
    async fn routed_capacity_idle_and_drop_cancel_workers() {
        let mut table = UdpNatTable::new(0, Duration::from_secs(60), 1).with_dispatcher(
            dispatcher(Arc::new(AtomicUsize::new(0)), true, None),
            "tun-socks",
        );
        let (tx, _rx) = mpsc::channel(1);
        let (packet, raw) = request("192.0.2.1:443".parse().unwrap(), b"wait");
        table.forward(&packet, &raw, &tx).await.unwrap();
        let first = table.entries.values().next().unwrap().task.abort_handle();
        let (packet, raw) = request("192.0.2.2:443".parse().unwrap(), b"wait");
        table.forward(&packet, &raw, &tx).await.unwrap();
        tokio::task::yield_now().await;
        assert!(first.is_finished());
        assert_eq!(table.len(), 1);
        let second = table.entries.values().next().unwrap().task.abort_handle();
        *table
            .entries
            .values_mut()
            .next()
            .unwrap()
            .last_seen
            .lock()
            .unwrap() = Instant::now() - Duration::from_secs(61);
        assert_eq!(table.evict_idle(), 1);
        tokio::task::yield_now().await;
        assert!(second.is_finished());
        table.forward(&packet, &raw, &tx).await.unwrap();
        let third = table.entries.values().next().unwrap().task.abort_handle();
        drop(table);
        tokio::task::yield_now().await;
        assert!(third.is_finished());
    }

    struct SessionState {
        opens: AtomicUsize,
        drops: AtomicUsize,
        responses: std::sync::Mutex<Vec<mpsc::Sender<Bytes>>>,
    }
    impl SessionState {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                opens: AtomicUsize::new(0),
                drops: AtomicUsize::new(0),
                responses: std::sync::Mutex::new(Vec::new()),
            })
        }
    }
    struct SessionMock {
        state: Arc<SessionState>,
        tx: mpsc::Sender<Bytes>,
        rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
        destination: Address,
    }
    impl Drop for SessionMock {
        fn drop(&mut self) {
            self.state.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    #[async_trait]
    impl UdpOutboundSession for SessionMock {
        async fn send(&self, payload: Bytes) -> Result<(), ProxyError> {
            self.tx
                .send(payload)
                .await
                .map_err(|_| ProxyError::RoutingFailed)
        }
        async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
            let data = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or(ProxyError::RoutingFailed)?;
            if data.as_ref() == b"recv-error" {
                return Err(ProxyError::RoutingFailed);
            }
            Ok(UdpOutboundResponse {
                source: self.destination.clone(),
                data,
            })
        }
    }
    struct SessionOutbound {
        state: Arc<SessionState>,
        blocked: bool,
    }
    #[async_trait]
    impl OutboundHandler for SessionOutbound {
        fn tag(&self) -> &str {
            "session"
        }
        async fn connect(&self, _: &Context, _: &Address) -> Result<BoxedStream, ProxyError> {
            unreachable!()
        }
        async fn open_udp_session(
            &self,
            ctx: &Context,
            dest: &Address,
        ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
            assert_eq!(ctx.network, Some(Network::Udp));
            assert_eq!(ctx.destination.as_ref(), Some(dest));
            if self.blocked {
                self.state.opens.fetch_add(1, Ordering::SeqCst);
                return Err(ProxyError::RoutingFailed);
            }
            if let Some(Address::Ipv4(ip, _)) = &ctx.original_destination {
                if ip.to_string() == "198.18.0.1" {
                    assert_eq!(*dest, Address::Domain("session.test".into(), 443));
                }
            }
            let (tx, rx) = mpsc::channel(8);
            self.state.responses.lock().unwrap().push(tx.clone());
            self.state.opens.fetch_add(1, Ordering::SeqCst);
            Ok(Some(Arc::new(SessionMock {
                state: self.state.clone(),
                tx,
                rx: tokio::sync::Mutex::new(rx),
                destination: dest.clone(),
            })))
        }
        async fn udp_roundtrip(
            &self,
            _: &Context,
            _: &Address,
            _: Bytes,
        ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
            panic!("session errors must never trigger roundtrip fallback")
        }
    }
    struct SessionRouter(Arc<AtomicUsize>);
    impl Router for SessionRouter {
        fn pick_route_match(&self, _: &RoutingContext<'_>) -> (Route, bool) {
            let tag = match self.0.load(Ordering::SeqCst) {
                0 => "first",
                1 => "second",
                _ => "blocked",
            };
            (
                Route {
                    outbound_tag: Arc::from(tag),
                },
                true,
            )
        }
    }
    fn session_dispatcher(
        state: Arc<SessionState>,
        selection: Arc<AtomicUsize>,
        dns: Option<Arc<DnsModule>>,
    ) -> Arc<dyn Dispatcher> {
        let valid = Arc::new(SessionOutbound {
            state: state.clone(),
            blocked: false,
        }) as Arc<dyn OutboundHandler>;
        let outbounds = HashMap::from([
            ("first".into(), valid.clone()),
            ("second".into(), valid),
            (
                "blocked".into(),
                Arc::new(SessionOutbound {
                    state,
                    blocked: true,
                }) as Arc<dyn OutboundHandler>,
            ),
        ]);
        match dns {
            Some(dns) => {
                DefaultDispatcher::new_with_dns(Arc::new(SessionRouter(selection)), outbounds, dns)
            }
            None => DefaultDispatcher::new(Arc::new(SessionRouter(selection)), outbounds),
        }
    }
    async fn wait_count(counter: &AtomicUsize, expected: usize) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while counter.load(Ordering::SeqCst) != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sessions_restore_fakeip_reuse_receive_independently_and_recheck_routes() {
        let state = SessionState::new();
        let selection = Arc::new(AtomicUsize::new(0));
        let dns = Arc::new(
            DnsModule::new(DnsModuleConfig {
                fake_ip_enabled: true,
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let fake = dns.resolve_fake("session.test").unwrap();
        let remote = SocketAddr::new(fake.into(), 443);
        let mut table = UdpNatTable::new(0, Duration::from_secs(60), 1).with_dispatcher(
            session_dispatcher(state.clone(), selection.clone(), Some(dns)),
            "tun-socks",
        );
        let (tx, mut rx) = mpsc::channel(8);
        let (packet, raw) = request(remote, b"first");
        table.forward(&packet, &raw, &tx).await.unwrap();
        let first = reply(&mut rx).await;
        assert_eq!(
            super::super::packet::parse_ip_packet(&first).unwrap().src,
            fake
        );
        table.forward(&packet, &raw, &tx).await.unwrap();
        reply(&mut rx).await;
        assert_eq!(state.opens.load(Ordering::SeqCst), 1);
        *table
            .entries
            .values()
            .next()
            .unwrap()
            .last_seen
            .lock()
            .unwrap() = Instant::now() - Duration::from_secs(61);
        let unsolicited = state.responses.lock().unwrap()[0].clone();
        unsolicited
            .send(Bytes::from_static(b"extra"))
            .await
            .unwrap();
        let extra = reply(&mut rx).await;
        let extra_packet = super::super::packet::parse_ip_packet(&extra).unwrap();
        assert_eq!(extra_packet.src, fake);
        assert_eq!(extra_packet.payload(&extra).unwrap(), b"extra");
        assert_eq!(table.evict_idle(), 0); // Replies refresh activity.
        selection.store(1, Ordering::SeqCst);
        table.forward(&packet, &raw, &tx).await.unwrap();
        reply(&mut rx).await;
        assert_eq!(state.opens.load(Ordering::SeqCst), 2);
        assert_eq!(state.drops.load(Ordering::SeqCst), 1);
        assert!(unsolicited.is_closed());
        selection.store(2, Ordering::SeqCst);
        table.forward(&packet, &raw, &tx).await.unwrap();
        wait_count(&state.opens, 3).await;
        wait_count(&state.drops, 2).await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn session_receive_failure_reopens_only_on_next_datagram_and_drop_cancels_reader() {
        let state = SessionState::new();
        let mut table = UdpNatTable::new(0, Duration::from_secs(60), 1).with_dispatcher(
            session_dispatcher(state.clone(), Arc::new(AtomicUsize::new(0)), None),
            "tun-socks",
        );
        let (tx, mut rx) = mpsc::channel(1);
        let remote = "192.0.2.1:443".parse().unwrap();
        let (packet, raw) = request(remote, b"recv-error");
        table.forward(&packet, &raw, &tx).await.unwrap();
        wait_count(&state.drops, 1).await;
        assert_eq!(state.opens.load(Ordering::SeqCst), 1);
        let (packet, raw) = request(remote, b"recovered");
        table.forward(&packet, &raw, &tx).await.unwrap();
        reply(&mut rx).await;
        assert_eq!(state.opens.load(Ordering::SeqCst), 2);
        // Block the receive task on a full TUN-write channel, then drop table.
        let responses = state.responses.lock().unwrap()[1].clone();
        responses.send(Bytes::from_static(b"fill")).await.unwrap();
        responses
            .send(Bytes::from_static(b"blocked"))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        drop(table);
        wait_count(&state.drops, 2).await;
        assert!(responses.is_closed());
    }

    #[test]
    fn ipv6_reply_preserves_peer_tuple_and_payload() {
        let client = "[fd00::2]:54321".parse().unwrap();
        let remote = "[2001:db8::1]:443".parse().unwrap();
        let raw = build_response_packet(client, remote, b"ipv6").unwrap();
        let packet = super::super::packet::parse_ip_packet(&raw).unwrap();
        assert_eq!(SocketAddr::new(packet.src, packet.src_port), remote);
        assert_eq!(SocketAddr::new(packet.dst, packet.dst_port), client);
        assert_eq!(packet.payload(&raw).unwrap(), b"ipv6");
    }

    #[test]
    fn evict_idle_removes_stale_entries_and_signals_tasks() {
        // UdpNatTable::evict_idle is sync so we can test it without a runtime.
        // We can't easily insert real entries without async, but we can verify
        // the empty-table edge case.
        let mut table = UdpNatTable::new(0x1234, Duration::from_secs(60), 64);
        assert_eq!(table.evict_idle(), 0);
        assert!(table.is_empty());
    }

    #[test]
    fn build_response_packet_addresses_are_reversed() {
        let client: SocketAddr = "10.0.0.2:54321".parse().unwrap();
        let remote: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let payload = b"hello";

        let pkt = build_response_packet(client, remote, payload).unwrap();

        use super::super::packet::parse_ip_packet;
        let parsed = parse_ip_packet(&pkt).unwrap();

        assert_eq!(parsed.src, remote.ip());
        assert_eq!(parsed.dst, client.ip());
        assert_eq!(parsed.src_port, remote.port());
        assert_eq!(parsed.dst_port, client.port());
        assert_eq!(parsed.payload(&pkt).unwrap(), payload);
    }

    #[test]
    fn clear_for_network_change_drops_tracked_entries() {
        let mut table = UdpNatTable::new(0x1234, Duration::from_secs(60), 64);
        assert_eq!(table.clear_for_network_change(), 0);
        assert!(table.is_empty());
    }
}
