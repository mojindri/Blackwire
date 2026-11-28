//! Connection-owned persistent Hysteria2 UDP sessions and bounded reply scheduling.
use super::*;
use blackwire_app::udp_relay::{
    routed_worker, Flow, UdpReplySink, FLOW_IDLE, FLOW_QUEUE, MAX_FLOWS,
};
use blackwire_common::{Address, ProxyError};
use bytes::Bytes;
use std::{
    collections::HashMap,
    sync::{atomic::AtomicU16, Mutex as StdMutex},
};
use tokio::sync::OwnedSemaphorePermit;

pub(super) struct Limits {
    pub sessions: usize,
    pub flows: usize,
    pub request_bytes: usize,
    pub reply_bytes: usize,
    pub flow_idle: Duration,
    pub session_idle: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            sessions: MAX_UDP_WORKERS_PER_CONN,
            flows: MAX_UDP_WORKERS_PER_CONN,
            request_bytes: 2 * 1024 * 1024,
            reply_bytes: 2 * 1024 * 1024,
            flow_idle: FLOW_IDLE,
            session_idle: Duration::from_secs(60),
        }
    }
}
struct OwnedFlow {
    flow: Flow,
    lifetime: CancellationToken,
}
impl Drop for OwnedFlow {
    fn drop(&mut self) {
        self.lifetime.cancel();
    }
}
struct Session {
    flows: HashMap<Address, OwnedFlow>,
    sequence: Arc<AtomicU16>,
    activity: Arc<StdMutex<Instant>>,
}
struct ReservedRequest {
    payload: Bytes,
    _permit: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for ReservedRequest {
    fn as_ref(&self) -> &[u8] {
        &self.payload
    }
}
struct ReservedWire {
    wire: Bytes,
    _reservation: Arc<OwnedSemaphorePermit>,
}
impl AsRef<[u8]> for ReservedWire {
    fn as_ref(&self) -> &[u8] {
        &self.wire
    }
}

struct ReplySink {
    conn: Connection,
    state: Hysteria2UdpServeState,
    id: u32,
    sequence: Arc<AtomicU16>,
    lifetime: CancellationToken,
    activity: Arc<StdMutex<Instant>>,
    encoder: Arc<StdMutex<FecEncoder>>,
    scheduled: mpsc::Sender<ScheduledUdpDatagram>,
    policy: super::super::udp::DatagramPolicy,
    reply_bytes: Arc<Semaphore>,
    reply_capacity: usize,
    _slot: OwnedSemaphorePermit,
}
#[async_trait::async_trait]
impl UdpReplySink for ReplySink {
    fn routing_context(&self, base: &Context) -> Context {
        let mut context = base.clone();
        context.source = Some(self.conn.remote_address());
        context
    }
    async fn send(
        &self,
        context: &Context,
        destination: &Address,
        data: Bytes,
    ) -> Result<(), ProxyError> {
        if self.lifetime.is_cancelled() {
            return Ok(());
        }
        *self.activity.lock().unwrap() = Instant::now();
        let size = data.len();
        tokio::select! {
            _ = self.lifetime.cancelled() => return Ok(()),
            _ = wait_for_user_write_budget(context.user.as_deref(), UserBandwidthDirection::Download, size) => {},
        }
        let dest = address_to_destination(destination.clone());
        let lane = self.policy.lane_for(&dest, size);
        let response = UdpDatagram {
            session_id: self.id,
            packet_id: self.sequence.fetch_add(1, Ordering::Relaxed),
            frag_id: 0,
            frag_num: 1,
            dest: dest.clone(),
            data,
        };
        let limit = self
            .conn
            .max_datagram_size()
            .ok_or_else(|| ProxyError::Protocol("peer does not support QUIC datagrams".into()))?
            .min(crate::quic::STABLE_UDP_DATAGRAM_LIMIT);
        let mut fragments = super::super::udp::fragment_udp_datagram(&response, limit)
            .map_err(|error| ProxyError::Protocol(error.to_string()))?;
        let primary = fragments.remove(0);
        let parity = if fragments.is_empty() && matches!(lane, DatagramLane::Priority) {
            self.encoder
                .lock()
                .unwrap()
                .protect(&response, &primary)
                .filter(|packet| packet.len() <= limit)
        } else {
            None
        };
        if let Some(parity) = parity {
            fragments.push(parity);
        }
        let bytes = primary.len() + fragments.iter().map(Bytes::len).sum::<usize>();
        if bytes > self.reply_capacity {
            record_hysteria2_udp_event(&self.state.inbound_tag, "reply_byte_oversize_drop");
            return Ok(());
        }
        let reservation = tokio::select! {
            _ = self.lifetime.cancelled() => return Ok(()),
            permit = self.reply_bytes.clone().acquire_many_owned(bytes as u32) => permit.map_err(|_| ProxyError::Transport("Hysteria2 reply budget closed".into()))?,
        };
        let reservation = Arc::new(reservation);
        let primary = Bytes::from_owner(ReservedWire {
            wire: primary,
            _reservation: reservation.clone(),
        });
        let mut packet = InnerFlowPacket::new(
            super::super::udp::packet_class_for(&dest, size),
            super::super::udp::flow_key_for(&dest, self.id),
            primary,
        );
        packet.followups = fragments
            .into_iter()
            .map(|wire| {
                Bytes::from_owner(ReservedWire {
                    wire,
                    _reservation: reservation.clone(),
                })
            })
            .collect();
        packet.cancellation = Some(self.lifetime.clone());
        tokio::select! {
            _ = self.lifetime.cancelled() => return Ok(()),
            result = self.scheduled.send(ScheduledUdpDatagram { packet }) => result.map_err(|_| {
                self.state.diagnostics.stats.inc_udp_schedule_closed();
                record_hysteria2_udp_event(&self.state.inbound_tag, "schedule_closed");
                ProxyError::Transport("Hysteria2 reply scheduler closed".into())
            })?,
        }
        *self.activity.lock().unwrap() = Instant::now();
        record_datagram_packet(lane.class(), "tx");
        self.state.diagnostics.stats.inc_udp_tx();
        runtime_stats::record_relay_traffic(
            &context.inbound_tag,
            context.user.as_deref(),
            0,
            size as u64,
        );
        Ok(())
    }
}

pub(super) struct Sessions {
    conn: Connection,
    state: Hysteria2UdpServeState,
    entries: HashMap<u32, Session>,
    slots: Arc<Semaphore>,
    requests: Arc<Semaphore>,
    replies: Arc<Semaphore>,
    encoder: Arc<StdMutex<FecEncoder>>,
    scheduled: mpsc::Sender<ScheduledUdpDatagram>,
    policy: super::super::udp::DatagramPolicy,
    limits: Limits,
}
impl Sessions {
    pub(super) fn new(
        conn: Connection,
        state: Hysteria2UdpServeState,
        encoder: Arc<StdMutex<FecEncoder>>,
        scheduled: mpsc::Sender<ScheduledUdpDatagram>,
        policy: super::super::udp::DatagramPolicy,
        limits: Limits,
    ) -> Self {
        Self {
            conn,
            state,
            entries: HashMap::new(),
            slots: Arc::new(Semaphore::new(limits.flows)),
            requests: Arc::new(Semaphore::new(limits.request_bytes)),
            replies: Arc::new(Semaphore::new(limits.reply_bytes)),
            encoder,
            scheduled,
            policy,
            limits,
        }
    }
    pub(super) fn expire(&mut self, now: Instant) {
        for session in self.entries.values_mut() {
            session.flows.retain(|_, flow| {
                !flow.flow.task.is_finished()
                    && flow.flow.activity.lock().unwrap().elapsed() < self.limits.flow_idle
            });
        }
        self.entries.retain(|_, session| {
            !session.flows.is_empty()
                || now.saturating_duration_since(*session.activity.lock().unwrap())
                    < self.limits.session_idle
        });
    }
    pub(super) fn handle(&mut self, packet: UdpDatagram) {
        self.expire(Instant::now());
        if !self.entries.contains_key(&packet.session_id) {
            if self.entries.len() >= self.limits.sessions {
                self.drop_packet("session_limit_drop");
                return;
            }
            self.entries.insert(
                packet.session_id,
                Session {
                    flows: HashMap::new(),
                    sequence: Arc::new(AtomicU16::new(0)),
                    activity: Arc::new(StdMutex::new(Instant::now())),
                },
            );
        }
        let destination = destination_to_address(&packet.dest);
        let Ok(reservation) = self
            .requests
            .clone()
            .try_acquire_many_owned(packet.data.len().max(1) as u32)
        else {
            self.drop_packet("request_byte_limit_drop");
            return;
        };
        let session = self.entries.get_mut(&packet.session_id).unwrap();
        if !session.flows.contains_key(&destination) {
            if session.flows.len() >= MAX_FLOWS {
                self.drop_packet("destination_limit_drop");
                return;
            }
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                self.drop_packet("worker_limit_drop");
                return;
            };
            let lifetime = CancellationToken::new();
            let sink: Arc<dyn UdpReplySink> = Arc::new(ReplySink {
                conn: self.conn.clone(),
                state: self.state.clone(),
                id: packet.session_id,
                sequence: session.sequence.clone(),
                lifetime: lifetime.clone(),
                activity: session.activity.clone(),
                encoder: self.encoder.clone(),
                scheduled: self.scheduled.clone(),
                policy: self.policy,
                reply_bytes: self.replies.clone(),
                reply_capacity: self.limits.reply_bytes,
                _slot: slot,
            });
            let context = Context {
                source: Some(self.conn.remote_address()),
                inbound_tag: Arc::from(self.state.inbound_tag.as_str()),
                user: self.state.user.as_deref().map(Arc::from),
                ..Context::default()
            };
            let (tx, rx) = mpsc::channel(FLOW_QUEUE);
            let activity = Arc::new(StdMutex::new(tokio::time::Instant::now()));
            let task = tokio::spawn(routed_worker(
                self.state.dispatcher.clone(),
                context,
                destination.clone(),
                sink,
                rx,
                activity.clone(),
            ));
            session.flows.insert(
                destination.clone(),
                OwnedFlow {
                    flow: Flow {
                        packets: tx,
                        task,
                        activity,
                    },
                    lifetime,
                },
            );
        }
        let flow = session.flows.get(&destination).unwrap();
        let data = Bytes::from_owner(ReservedRequest {
            payload: packet.data,
            _permit: reservation,
        });
        if flow.flow.packets.try_send(data).is_ok() {
            *flow.flow.activity.lock().unwrap() = tokio::time::Instant::now();
            *session.activity.lock().unwrap() = Instant::now();
        } else {
            self.drop_packet("request_queue_drop");
        }
    }
    fn drop_packet(&self, event: &'static str) {
        self.state.diagnostics.stats.inc_udp_worker_drop();
        record_hysteria2_udp_event(&self.state.inbound_tag, event);
    }
}

#[cfg(test)]
#[path = "udp_relay_tests.rs"]
mod tests;
