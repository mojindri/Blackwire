//! Bounded worker shared by destination-separated UDP inbounds.
use crate::{
    context::Context,
    dispatcher::{Dispatcher, UdpOutboundRoute},
    features::UdpOutboundSession,
    runtime_stats, wait_for_user_write_budget, UserBandwidthDirection,
};
use async_trait::async_trait;
use blackwire_common::{Address, ProxyError};
use bytes::Bytes;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::Instant,
};

pub const MAX_FLOWS: usize = 32;
pub const FLOW_QUEUE: usize = 16;
pub const FLOW_IDLE: Duration = Duration::from_secs(30);
const DISPATCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Wire-specific response delivery. Implementations own download limits and
/// accounting and preserve the original destination (including FakeIP).
#[async_trait]
pub trait UdpReplySink: Send + Sync + 'static {
    /// Authenticated UDP sessions may roam without replacing their outbound.
    fn routing_context(&self, context: &Context) -> Context {
        context.clone()
    }

    /// Completion includes failed/timed-out attempts, allowing a framed inbound
    /// to drain already-admitted packets when its sub-session ends.
    fn packet_processed(&self) {}

    /// Outbound submission succeeded; distinct from bounded queue admission.
    fn packet_sent(&self, _length: usize) {}

    async fn send(
        &self,
        context: &Context,
        destination: &Address,
        payload: Bytes,
    ) -> Result<(), ProxyError>;
}

pub struct Flow {
    pub packets: mpsc::Sender<Bytes>,
    pub task: JoinHandle<()>,
    pub activity: Arc<Mutex<Instant>>,
}
impl Drop for Flow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct RoutedSession {
    route: UdpOutboundRoute,
    session: Option<Arc<SessionOwner>>,
}

// Drop fields in this order: the outbound's final session reference must close
// before any admission permit held by its reply sink can become available.
struct SessionOwner {
    session: Arc<dyn UdpOutboundSession>,
    _replies: Arc<dyn UdpReplySink>,
}

pub async fn routed_worker(
    dispatcher: Arc<dyn Dispatcher>,
    context: Context,
    destination: Address,
    replies: Arc<dyn UdpReplySink>,
    mut packets: mpsc::Receiver<Bytes>,
    activity: Arc<Mutex<Instant>>,
) {
    let mut flow_context = context;
    let mut cached: Option<RoutedSession> = None;
    let mut readers = JoinSet::new();
    loop {
        tokio::select! {
            packet = packets.recv() => {
                let Some(packet) = packet else { break; };
                let context = replies.routing_context(&flow_context);
                let result = tokio::time::timeout(DISPATCH_TIMEOUT, async {
                    let route = dispatcher.prepare_udp_route_with_payload(context.clone(), destination.clone(), &packet).await?;
                    if let Some(route) = &route {
                        flow_context.sniffed_protocol = route.context.sniffed_protocol.clone();
                        flow_context.sniffed_domain = route.context.sniffed_domain.clone();
                    }
                    let length = packet.len();
                    wait_for_user_write_budget(context.user.as_deref(), UserBandwidthDirection::Upload, length).await;
                    let response = if let Some(route) = route {
                        if !cached.as_ref().is_some_and(|current| current.route.same_target(&route)) {
                            readers.shutdown().await;
                            cached = None;
                            let session = route.open_session().await?.map(|session| Arc::new(SessionOwner {
                                session,
                                _replies: replies.clone(),
                            }));
                            if let Some(session) = &session {
                                let session = session.clone();
                                let sink = replies.clone();
                                let context = context.clone();
                                let destination = destination.clone();
                                let activity = activity.clone();
                                readers.spawn(async move {
                                    loop {
                                        let response = session.session.recv().await?;
                                        sink.send(&context, &destination, response.data).await?;
                                        *activity.lock().unwrap() = Instant::now();
                                    }
                                    #[allow(unreachable_code)]
                                    Ok::<(), ProxyError>(())
                                });
                            }
                            cached = Some(RoutedSession { route, session });
                        } else {
                            // Keep per-packet metadata fresh for routed roundtrips
                            // even when the handler and destination stay unchanged.
                            cached.as_mut().expect("matched UDP route").route = route;
                        }
                        let current = cached.as_ref().expect("prepared UDP route");
                        if let Some(session) = &current.session {
                            session.session.send(packet).await?;
                            None
                        } else {
                            // Only an explicit unsupported session uses routed roundtrip.
                            current.route.roundtrip(packet).await?
                        }
                    } else {
                        readers.shutdown().await;
                        cached = None;
                        dispatcher.dispatch_udp_datagram(context.clone(), destination.clone(), packet).await?
                    };
                    replies.packet_sent(length);
                    runtime_stats::record_relay_traffic(&context.inbound_tag, context.user.as_deref(), length as u64, 0);
                    if let Some(response) = response {
                        replies.send(&context, &destination, response.data).await?;
                        *activity.lock().unwrap() = Instant::now();
                    }
                    Ok::<(), ProxyError>(())
                }).await;
                if !matches!(result, Ok(Ok(()))) {
                    // No direct fallback. A later packet may retry shared routing.
                    readers.shutdown().await;
                    cached = None;
                }
                replies.packet_processed();
            }
            _ = readers.join_next(), if !readers.is_empty() => {
                cached = None;
            }
        }
    }
}
