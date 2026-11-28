//! Connection-owned, routed Mux.Cool/XUDP destination flows and serialized replies.
use super::*;
use crate::udp_relay::{routed_worker, Flow, UdpReplySink, FLOW_IDLE, FLOW_QUEUE, MAX_FLOWS};
use async_trait::async_trait;
use bytes::Bytes;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch, Notify, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::Instant,
};

pub(super) type Writer = Arc<tokio::sync::Mutex<tokio::io::WriteHalf<BoxedStream>>>;
const PENDING_BYTES: usize = 2 * 1024 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

struct Life(watch::Sender<bool>);
impl Life {
    fn new() -> Self {
        Self(watch::channel(false).0)
    }
    fn retire(&self) {
        self.0.send_replace(true);
    }
    fn retired(&self) -> bool {
        *self.0.borrow()
    }
    async fn cancelled(&self) {
        let mut receiver = self.0.subscribe();
        let _ = receiver.wait_for(|retired| *retired).await;
    }
}

pub(super) struct Reply {
    life: Arc<Life>,
    context: Context,
    wire: Vec<u8>,
    payload_len: usize,
}
/// A scope retirement may discard queued replies, but never cancel an in-flight
/// frame write. Only ending the whole connection aborts this writer.
pub(super) async fn write_replies(
    mut replies: mpsc::Receiver<Reply>,
    writer: Writer,
) -> Result<(), ProxyError> {
    while let Some(reply) = replies.recv().await {
        if reply.life.retired() {
            continue;
        }
        tokio::select! {
            _ = reply.life.cancelled() => continue,
            _ = wait_for_user_write_budget(reply.context.user.as_deref(), UserBandwidthDirection::Download, reply.payload_len) => {},
        }
        let mut guard = tokio::select! {
            _ = reply.life.cancelled() => continue,
            guard = writer.lock() => guard,
        };
        if reply.life.retired() {
            continue;
        }
        guard.write_all(&reply.wire).await?;
        guard.flush().await?;
        runtime_stats::record_relay_traffic(
            &reply.context.inbound_tag,
            reply.context.user.as_deref(),
            0,
            reply.payload_len as u64,
        );
    }
    Ok(())
}
pub(super) struct WriterTask(pub tokio::task::JoinHandle<Result<(), ProxyError>>);
impl Drop for WriterTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Completion {
    processed: AtomicU64,
    changed: Notify,
}
struct Sink {
    life: Arc<Life>,
    replies: mpsc::Sender<Reply>,
    session_id: u16,
    xudp: bool,
    completion: Arc<Completion>,
    _slot: OwnedSemaphorePermit,
}
#[async_trait]
impl UdpReplySink for Sink {
    fn packet_processed(&self) {
        self.completion.processed.fetch_add(1, Ordering::Release);
        self.completion.changed.notify_one();
    }
    async fn send(
        &self,
        context: &Context,
        destination: &Address,
        payload: Bytes,
    ) -> Result<(), ProxyError> {
        if self.life.retired() {
            return Ok(());
        }
        let metadata = if self.xudp {
            encode_keep_metadata_udp(self.session_id, destination, OPT_DATA)?
        } else {
            encode_keep_metadata(self.session_id, OPT_DATA)
        };
        let wire = encode_frame(&metadata, Some(&payload))?;
        let reply = Reply {
            life: self.life.clone(),
            context: context.clone(),
            wire,
            payload_len: payload.len(),
        };
        tokio::select! {
            _ = self.life.cancelled() => Ok(()),
            result = self.replies.send(reply) => result.map_err(|_| ProxyError::Transport("mux UDP response writer closed".into())),
        }
    }
}
struct Slot {
    flow: Flow,
    submitted: u64,
    completion: Arc<Completion>,
}
impl Slot {
    async fn drain(self) {
        while self.completion.processed.load(Ordering::Acquire) < self.submitted {
            self.completion.changed.notified().await;
        }
        // Drop aborts the idle worker and its owned reader after admitted sends.
    }
}
struct Scope {
    destination: Address,
    life: Arc<Life>,
    xudp: bool,
    flows: HashMap<Address, Slot>,
}
impl Drop for Scope {
    fn drop(&mut self) {
        self.life.retire();
    }
}
impl Scope {
    fn new(destination: Address, xudp: bool) -> Self {
        Self {
            destination,
            life: Arc::new(Life::new()),
            xudp,
            flows: HashMap::new(),
        }
    }
    fn expire(&mut self) {
        self.flows.retain(|_, slot| {
            !slot.flow.task.is_finished()
                && slot.flow.activity.lock().unwrap().elapsed() < FLOW_IDLE
        });
    }
    fn drain(mut self, retirement: &mut JoinSet<()>) {
        self.life.retire();
        if self.flows.is_empty() {
            return;
        }
        let slots = std::mem::take(&mut self.flows);
        retirement.spawn(async move {
            let _ = tokio::time::timeout(
                DRAIN_TIMEOUT,
                futures::future::join_all(slots.into_values().map(Slot::drain)),
            )
            .await;
        });
    }
}
struct Reserved {
    payload: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for Reserved {
    fn as_ref(&self) -> &[u8] {
        &self.payload
    }
}

pub(super) struct Sessions {
    normal: HashMap<u16, Scope>,
    xudp: Option<([u8; 8], Scope)>,
    dispatcher: Arc<dyn Dispatcher>,
    context: Context,
    replies: mpsc::Sender<Reply>,
    slots: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    retirement: JoinSet<()>,
}
impl Sessions {
    pub(super) fn new(
        dispatcher: Arc<dyn Dispatcher>,
        context: Context,
        replies: mpsc::Sender<Reply>,
    ) -> Self {
        Self {
            normal: HashMap::new(),
            xudp: None,
            dispatcher,
            context,
            replies,
            slots: Arc::new(Semaphore::new(MAX_FLOWS)),
            bytes: Arc::new(Semaphore::new(PENDING_BYTES)),
            retirement: JoinSet::new(),
        }
    }
    pub(super) fn expire(&mut self) {
        for scope in self.normal.values_mut() {
            scope.expire();
        }
        if let Some((_, scope)) = &mut self.xudp {
            scope.expire();
        }
        while self.retirement.try_join_next().is_some() {}
    }
    pub(super) fn remove(&mut self, id: u16) {
        self.normal.remove(&id);
        if id == XUDP_SESSION_ID {
            self.xudp = None;
        }
    }
    pub(super) fn open(
        &mut self,
        metadata: &FrameMetadata,
        payload: Option<Vec<u8>>,
    ) -> Result<(), ProxyError> {
        let Some((TargetNetwork::Udp, destination)) = &metadata.target else {
            return Err(ProxyError::Protocol(
                "mux UDP New without destination".into(),
            ));
        };
        self.remove(metadata.session_id);
        if self.normal.len() + usize::from(self.xudp.is_some()) >= MAX_FLOWS {
            return Ok(());
        }
        if is_xudp_metadata(metadata) {
            // Keep frames carry no GlobalID: preserve the one-active-GlobalID rule.
            self.xudp = Some((
                metadata.global_id.expect("XUDP New GlobalID"),
                Scope::new(destination.clone(), true),
            ));
        } else {
            self.normal
                .insert(metadata.session_id, Scope::new(destination.clone(), false));
        }
        self.send(metadata.session_id, Some(destination.clone()), payload);
        Ok(())
    }
    pub(super) fn contains(&self, id: u16) -> bool {
        self.normal.contains_key(&id) || id == XUDP_SESSION_ID && self.xudp.is_some()
    }
    pub(super) fn send(&mut self, id: u16, destination: Option<Address>, payload: Option<Vec<u8>>) {
        let Some(payload) = payload else {
            return;
        };
        let scope = match (id, self.xudp.as_mut()) {
            (XUDP_SESSION_ID, Some((_, scope))) => {
                // Unaddressed XUDP Keep cannot be attributed to a destination.
                if destination.is_none() {
                    return;
                }
                scope
            }
            _ => {
                let Some(scope) = self.normal.get_mut(&id) else {
                    return;
                };
                scope
            }
        };
        let destination = destination.unwrap_or_else(|| scope.destination.clone());
        scope.expire();
        let Ok(reservation) = self
            .bytes
            .clone()
            .try_acquire_many_owned(payload.len().max(1) as u32)
        else {
            return;
        };
        if !scope.flows.contains_key(&destination) {
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                return;
            };
            let completion = Arc::new(Completion {
                processed: AtomicU64::new(0),
                changed: Notify::new(),
            });
            let sink: Arc<dyn UdpReplySink> = Arc::new(Sink {
                life: scope.life.clone(),
                replies: self.replies.clone(),
                session_id: id,
                xudp: scope.xudp,
                completion: completion.clone(),
                _slot: slot,
            });
            let (tx, rx) = mpsc::channel(FLOW_QUEUE);
            let activity = Arc::new(Mutex::new(Instant::now()));
            let task = tokio::spawn(routed_worker(
                self.dispatcher.clone(),
                self.context.clone(),
                destination.clone(),
                sink,
                rx,
                activity.clone(),
            ));
            scope.flows.insert(
                destination.clone(),
                Slot {
                    flow: Flow {
                        packets: tx,
                        task,
                        activity,
                    },
                    submitted: 0,
                    completion,
                },
            );
        }
        let slot = scope.flows.get_mut(&destination).unwrap();
        let Some(next) = slot.submitted.checked_add(1) else {
            return;
        };
        if slot
            .flow
            .packets
            .try_send(Bytes::from_owner(Reserved {
                payload,
                _permit: reservation,
            }))
            .is_ok()
        {
            slot.submitted = next;
            *slot.flow.activity.lock().unwrap() = Instant::now();
        }
    }
    pub(super) fn end(&mut self, id: u16, payload: Option<Vec<u8>>) {
        // Ordinary mux permits a final payload on End; drain already-admitted
        // packets before dropping workers. GlobalID replacement instead cancels.
        if self.normal.contains_key(&id) {
            self.send(id, None, payload);
        }
        if let Some(scope) = self.normal.remove(&id) {
            scope.drain(&mut self.retirement);
        }
        if id == XUDP_SESSION_ID {
            if let Some((_, scope)) = self.xudp.take() {
                scope.drain(&mut self.retirement);
            }
        }
    }
}

#[cfg(test)]
#[path = "mux_udp_tests.rs"]
mod tests;
