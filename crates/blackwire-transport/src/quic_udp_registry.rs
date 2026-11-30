//! Connection-generation ownership for protocol-independent UDP associations.
//! Protocol readers decode wire fragments and route them here. This module owns
//! no sockets or tasks; leases read bounded queues without polling a connection.
use blackwire_app::features::UdpOutboundResponse;
use blackwire_common::{Address, ProxyError};
use bytes::Bytes;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU16, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};
use tokio::sync::Notify;

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Identity belonging to exactly one connection generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AssociationKey {
    generation: u64,
    wire_id: u32,
}
impl AssociationKey {
    /// Owning connection generation.
    pub fn generation(self) -> u64 {
        self.generation
    }
    /// Protocol association/session ID. Registered IDs are nonzero and never reused.
    pub fn wire_id(self) -> u32 {
        self.wire_id
    }
}

/// Why a complete reply could not enter a live association queue.
#[derive(Debug, PartialEq, Eq)]
pub enum DropReason {
    /// Unknown, retired, failed or foreign-generation association.
    UnknownAssociation,
    /// The association's packet-count bound was reached.
    QueueFull,
    /// The association's retained-byte bound was reached.
    AssociationBytes,
    /// The connection's aggregate retained-byte bound was reached.
    ConnectionBytes,
}
/// Outcome of routing a decoded wire fragment.
#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    /// A complete reply is queued.
    Queued,
    /// More fragments are required (also includes identical duplicates).
    Incomplete,
    /// A whole reply was discarded.
    Dropped(DropReason),
}

#[derive(Clone, Copy)]
struct Limits {
    associations: usize,
    packets: usize,
    association_bytes: usize,
    connection_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            associations: 256,
            packets: 32,
            association_bytes: 256 * 1024,
            connection_bytes: 8 * 1024 * 1024,
        }
    }
}
struct Queued {
    response: UdpOutboundResponse,
    charge: usize,
}
struct Entry {
    queue: VecDeque<Queued>,
    bytes: usize,
    notify: Arc<Notify>,
}
struct State {
    next_id: u64,
    entries: HashMap<u32, Entry>,
    bytes: usize,
    failed: Option<Arc<str>>,
    fragments: crate::udp_fragment::Reassembler<Address>,
}
struct Inner {
    generation: u64,
    max_wire_id: u32,
    limits: Limits,
    state: Mutex<State>,
}
impl Inner {
    fn unregister(&self, key: AssociationKey) {
        let mut state = self.state.lock().unwrap();
        if key.generation != self.generation {
            return;
        }
        if let Some(entry) = state.entries.remove(&key.wire_id) {
            state.bytes -= entry.bytes;
            state.fragments.remove_association(key.wire_id);
            entry.notify.notify_waiters();
        }
    }
    fn fail(&self, reason: Arc<str>) {
        let mut state = self.state.lock().unwrap();
        if state.failed.is_some() {
            return;
        }
        state.failed = Some(reason);
        state.bytes = 0;
        state.fragments.clear();
        for entry in state.entries.values_mut() {
            entry.queue.clear();
            entry.bytes = 0;
            entry.notify.notify_waiters();
        }
    }
}

fn own_address(address: Address) -> Address {
    match address {
        Address::Domain(host, port) => Address::Domain(host.clone(), port),
        address => address,
    }
}

/// One connection's registry owner. Dropping it fails every surviving lease.
/// Share the owner through `Arc` when the pool and its reader need joint access;
/// leases retain only the inner state and cannot keep this owner alive.
pub struct AssociationRegistry {
    inner: Arc<Inner>,
}
impl Drop for AssociationRegistry {
    fn drop(&mut self) {
        self.inner.fail(Arc::from("UDP registry owner dropped"));
    }
}

/// Bounded connection accounting, suitable for pool metrics and diagnostics.
#[derive(Debug, PartialEq, Eq)]
pub struct RegistryUsage {
    /// Associations still eligible to receive replies.
    pub active_associations: usize,
    /// Monotonic registrations in this generation, including retired leases.
    pub registrations: u64,
    /// Queued complete replies.
    pub queued_packets: usize,
    /// Retained queue bytes, including source-address accounting.
    pub queued_bytes: usize,
    /// Incomplete packets (bounded globally and per association).
    pub incomplete_packets: usize,
    /// Retained fragment payload bytes.
    pub fragment_bytes: usize,
    /// No new wire IDs remain; existing leases can continue.
    pub draining: bool,
    /// The connection generation has failed.
    pub terminal: bool,
}

impl AssociationRegistry {
    /// Create a generation with the protocol's maximum wire ID (`u16::MAX` for
    /// TUIC, `u32::MAX` for Hysteria2). Allocation starts at one.
    pub fn new(max_wire_id: u32) -> Result<Self, ProxyError> {
        Self::with_limits(max_wire_id, Limits::default())
    }
    // Atomic::try_update is unavailable at the Rust 1.85 minimum.
    #[allow(deprecated)]
    fn with_limits(max_wire_id: u32, limits: Limits) -> Result<Self, ProxyError> {
        if max_wire_id == 0 {
            return Err(ProxyError::Protocol(
                "UDP registry ID space is empty".into(),
            ));
        }
        let generation = NEXT_GENERATION
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| ProxyError::Transport("UDP connection generations exhausted".into()))?;
        Ok(Self {
            inner: Arc::new(Inner {
                generation,
                max_wire_id,
                limits,
                state: Mutex::new(State {
                    next_id: 1,
                    entries: HashMap::new(),
                    bytes: 0,
                    failed: None,
                    fragments: crate::udp_fragment::Reassembler::with_association_limit(8),
                }),
            }),
        })
    }
    /// Attach this connection's generation to an ID decoded by its reader.
    /// This does not register the ID; unknown IDs are discarded before buffering.
    pub fn wire_key(&self, wire_id: u32) -> AssociationKey {
        AssociationKey {
            generation: self.inner.generation,
            wire_id,
        }
    }
    /// Register a destination-bound flow. IDs never return to the free pool.
    pub fn register(&self, destination: Address) -> Result<AssociationLease, ProxyError> {
        let mut state = self.inner.state.lock().unwrap();
        if let Some(reason) = &state.failed {
            return Err(ProxyError::Transport(reason.to_string()));
        }
        if matches!(&destination, Address::Domain(host, _) if host.len() > 2048) {
            return Err(ProxyError::Protocol(
                "UDP destination domain exceeds address bound".into(),
            ));
        }
        if state.next_id > u64::from(self.inner.max_wire_id) {
            return Err(ProxyError::Transport(
                "UDP association ID space exhausted; generation draining".into(),
            ));
        }
        if state.entries.len() >= self.inner.limits.associations {
            return Err(ProxyError::Transport(
                "UDP association capacity reached".into(),
            ));
        }
        // Do not retain spare caller allocation capacity in a domain string.
        let destination = own_address(destination);
        let id = state.next_id as u32;
        state.next_id += 1;
        let notify = Arc::new(Notify::new());
        state.entries.insert(
            id,
            Entry {
                queue: VecDeque::new(),
                bytes: 0,
                notify: Arc::clone(&notify),
            },
        );
        Ok(AssociationLease {
            inner: Arc::clone(&self.inner),
            key: self.wire_key(id),
            destination,
            sequence: AtomicU16::new(0),
            notify,
        })
    }
    /// Route a decoded fragment. Protocol drivers normalize their single-packet
    /// fragment index and optional destination before calling this method.
    /// Queue admission never waits for a receiver; overflow drops a whole packet.
    #[allow(clippy::too_many_arguments)]
    pub fn push_fragment(
        &self,
        key: AssociationKey,
        packet_id: u16,
        count: u8,
        index: u8,
        source: Option<Address>,
        payload: Bytes,
        now: Instant,
    ) -> Result<Delivery, ProxyError> {
        let mut state = self.inner.state.lock().unwrap();
        if key.generation != self.inner.generation
            || state.failed.is_some()
            || !state.entries.contains_key(&key.wire_id)
        {
            return Ok(Delivery::Dropped(DropReason::UnknownAssociation));
        }
        if matches!(&source, Some(Address::Domain(host, _)) if host.len() > 2048) {
            state.fragments.remove_association(key.wire_id);
            return Err(ProxyError::Protocol(
                "UDP source domain exceeds address bound".into(),
            ));
        }
        let source = source.map(own_address);
        // Own only the bounded payload, rather than a slice retaining a larger
        // caller buffer. Reject oversized fragments through the shared validator.
        let payload = if payload.len() <= crate::udp_fragment::MAX_UDP_SIZE {
            Bytes::copy_from_slice(&payload)
        } else {
            payload
        };
        let Some((source, data)) =
            state
                .fragments
                .push((key.wire_id, packet_id), count, index, source, payload, now)?
        else {
            return Ok(Delivery::Incomplete);
        };
        let address_charge = match &source {
            Address::Domain(host, _) => host.len(),
            _ => 16,
        };
        let charge = data.len().max(1) + address_charge;
        let entry = &state.entries[&key.wire_id];
        let limits = self.inner.limits;
        if entry.queue.len() >= limits.packets {
            return Ok(Delivery::Dropped(DropReason::QueueFull));
        }
        if charge > limits.association_bytes.saturating_sub(entry.bytes) {
            return Ok(Delivery::Dropped(DropReason::AssociationBytes));
        }
        if charge > limits.connection_bytes.saturating_sub(state.bytes) {
            return Ok(Delivery::Dropped(DropReason::ConnectionBytes));
        }
        state.bytes += charge;
        let entry = state.entries.get_mut(&key.wire_id).unwrap();
        entry.bytes += charge;
        entry.queue.push_back(Queued {
            response: UdpOutboundResponse { source, data },
            charge,
        });
        entry.notify.notify_one();
        Ok(Delivery::Queued)
    }
    /// Reclaim expired incomplete packets from a reader's periodic timer.
    pub fn expire_fragments(&self, now: Instant) {
        self.inner.state.lock().unwrap().fragments.expire(now);
    }
    /// Fail this generation permanently, discard retained packets, and wake all
    /// receivers. The first failure reason wins; new registrations are rejected.
    pub fn fail(&self, reason: impl Into<Arc<str>>) {
        self.inner.fail(reason.into());
    }
    /// Atomically retire an empty generation. Registration either wins first or
    /// observes the terminal state, so an idle timer cannot close a new lease.
    pub fn fail_if_empty(&self, reason: impl Into<Arc<str>>) -> bool {
        let mut state = self.inner.state.lock().unwrap();
        if state.failed.is_some() || !state.entries.is_empty() {
            return false;
        }
        state.failed = Some(reason.into());
        state.bytes = 0;
        state.fragments.clear();
        true
    }
    /// Snapshot retained state and admission status.
    /// Check admission before retaining protocol-specific receive state.
    pub(crate) fn contains(&self, wire_id: u32) -> bool {
        let state = self.inner.state.lock().unwrap();
        state.failed.is_none() && state.entries.contains_key(&wire_id)
    }

    /// Return a snapshot of association, fragment and memory usage.
    pub fn usage(&self) -> RegistryUsage {
        let state = self.inner.state.lock().unwrap();
        let (incomplete_packets, fragment_bytes) = state.fragments.usage();
        RegistryUsage {
            active_associations: if state.failed.is_some() {
                0
            } else {
                state.entries.len()
            },
            registrations: state.next_id - 1,
            queued_packets: state.entries.values().map(|entry| entry.queue.len()).sum(),
            queued_bytes: state.bytes,
            incomplete_packets,
            fragment_bytes,
            draining: state.next_id > u64::from(self.inner.max_wire_id),
            terminal: state.failed.is_some(),
        }
    }
}

/// A flow lease. Final drop or explicit close unregisters its ID, replies and
/// fragments without closing any other flow or the owning connection.
pub struct AssociationLease {
    inner: Arc<Inner>,
    key: AssociationKey,
    destination: Address,
    sequence: AtomicU16,
    notify: Arc<Notify>,
}
impl Drop for AssociationLease {
    fn drop(&mut self) {
        self.inner.unregister(self.key);
    }
}
impl AssociationLease {
    /// Generation and wire ID used by the protocol sender.
    pub fn key(&self) -> AssociationKey {
        self.key
    }
    /// Original restored destination associated with the flow.
    pub fn destination(&self) -> &Address {
        &self.destination
    }
    /// Reserve the next outgoing 16-bit packet ID (wire counters wrap).
    /// Closed leases and failed generations return a transport error.
    pub fn next_packet_id(&self) -> Result<u16, ProxyError> {
        let state = self.inner.state.lock().unwrap();
        if let Some(reason) = &state.failed {
            return Err(ProxyError::Transport(reason.to_string()));
        }
        if !state.entries.contains_key(&self.key.wire_id) {
            return Err(ProxyError::Transport("UDP association closed".into()));
        }
        Ok(self.sequence.fetch_add(1, Ordering::Relaxed))
    }
    /// Retire this lease immediately; pending receivers wake with an error.
    pub fn close(&self) {
        self.inner.unregister(self.key);
    }
    /// Receive one whole reply. Cancelling this wait leaves queued packets and
    /// reassembly intact. Concurrent receivers share this queue without loss.
    pub async fn recv(&self) -> Result<UdpOutboundResponse, ProxyError> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register before inspecting the queue, avoiding check/wait races.
            notified.as_mut().enable();
            {
                let mut state = self.inner.state.lock().unwrap();
                if let Some(reason) = &state.failed {
                    return Err(ProxyError::Transport(reason.to_string()));
                }
                let entry = state
                    .entries
                    .get_mut(&self.key.wire_id)
                    .ok_or_else(|| ProxyError::Transport("UDP association closed".into()))?;
                if let Some(packet) = entry.queue.pop_front() {
                    entry.bytes -= packet.charge;
                    state.bytes -= packet.charge;
                    return Ok(packet.response);
                }
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::task::Poll;
    use std::time::Duration;
    use tokio::time::timeout;

    fn address() -> Address {
        Address::Ipv4("127.0.0.1".parse().unwrap(), 53)
    }
    fn complete(
        registry: &AssociationRegistry,
        lease: &AssociationLease,
        data: &'static [u8],
    ) -> Delivery {
        registry
            .push_fragment(
                lease.key(),
                7,
                1,
                0,
                Some(address()),
                Bytes::from_static(data),
                Instant::now(),
            )
            .unwrap()
    }
    async fn poll_pending<F: Future>(future: std::pin::Pin<&mut F>) {
        let mut future = future;
        std::future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    fn transport_error<T>(result: Result<T, ProxyError>) -> String {
        match result {
            Err(ProxyError::Transport(message)) => message,
            _ => panic!("expected transport failure"),
        }
    }

    #[tokio::test]
    async fn interleaved_fragment_ids_keep_flows_and_restored_destinations_separate() {
        let registry = AssociationRegistry::new(u16::MAX.into()).unwrap();
        let first = registry
            .register(Address::Domain("first.test".into(), 443))
            .unwrap();
        let second = registry
            .register(Address::Ipv6("::1".parse().unwrap(), 53))
            .unwrap();
        let now = Instant::now();
        for lease in [&first, &second] {
            assert_eq!(
                registry
                    .push_fragment(lease.key(), 7, 2, 1, None, Bytes::from_static(b"last"), now)
                    .unwrap(),
                Delivery::Incomplete
            );
        }
        assert_eq!(registry.usage().incomplete_packets, 2);
        for (lease, data) in [(&second, b"two".as_slice()), (&first, b"one".as_slice())] {
            assert_eq!(
                registry
                    .push_fragment(
                        lease.key(),
                        7,
                        2,
                        0,
                        Some(address()),
                        Bytes::copy_from_slice(data),
                        now
                    )
                    .unwrap(),
                Delivery::Queued
            );
        }
        assert_eq!(
            first.destination(),
            &Address::Domain("first.test".into(), 443)
        );
        assert_eq!(first.recv().await.unwrap().data.as_ref(), b"onelast");
        assert_eq!(second.recv().await.unwrap().data.as_ref(), b"twolast");
        assert_eq!(registry.usage().queued_bytes, 0);
        assert_eq!(registry.usage().fragment_bytes, 0);
        // Wire sequences remain association-local and wrap at the protocol width.
        assert_eq!(first.next_packet_id().unwrap(), 0);
        assert_eq!(second.next_packet_id().unwrap(), 0);
        first.sequence.store(u16::MAX, Ordering::Relaxed);
        assert_eq!(first.next_packet_id().unwrap(), u16::MAX);
        assert_eq!(first.next_packet_id().unwrap(), 0);
    }

    #[tokio::test]
    async fn stalled_flow_packet_and_byte_bounds_do_not_block_other_flows() {
        let registry = AssociationRegistry::with_limits(
            100,
            Limits {
                packets: 1,
                association_bytes: 1024,
                connection_bytes: 2048,
                ..Limits::default()
            },
        )
        .unwrap();
        let stalled = registry.register(address()).unwrap();
        let other = registry.register(address()).unwrap();
        assert_eq!(complete(&registry, &stalled, b"first"), Delivery::Queued);
        assert_eq!(
            complete(&registry, &stalled, b"overflow"),
            Delivery::Dropped(DropReason::QueueFull)
        );
        assert_eq!(complete(&registry, &other, b"other"), Delivery::Queued);
        assert_eq!(other.recv().await.unwrap().data.as_ref(), b"other");
        assert_eq!(stalled.recv().await.unwrap().data.as_ref(), b"first");
        assert_eq!(registry.usage().queued_bytes, 0);

        let registry = AssociationRegistry::with_limits(
            100,
            Limits {
                association_bytes: 20,
                connection_bytes: 30,
                ..Limits::default()
            },
        )
        .unwrap();
        let first = registry.register(address()).unwrap();
        let second = registry.register(address()).unwrap();
        assert_eq!(complete(&registry, &first, b"four"), Delivery::Queued);
        assert_eq!(registry.usage().queued_bytes, 20);
        assert_eq!(
            complete(&registry, &first, b"more"),
            Delivery::Dropped(DropReason::AssociationBytes)
        );
        assert_eq!(
            complete(&registry, &second, b"four"),
            Delivery::Dropped(DropReason::ConnectionBytes)
        );
        first.recv().await.unwrap();
        assert_eq!(complete(&registry, &second, b"four"), Delivery::Queued);
        drop(second);
        assert_eq!(registry.usage().queued_bytes, 0);
    }

    #[tokio::test]
    async fn canceled_receive_and_concurrent_waiters_keep_whole_packets() {
        let registry = AssociationRegistry::new(100).unwrap();
        let lease = registry.register(address()).unwrap();
        let mut canceled = Box::pin(lease.recv());
        poll_pending(canceled.as_mut()).await;
        assert_eq!(complete(&registry, &lease, b"retained"), Delivery::Queued);
        // Cancel a notified waiter before it can dequeue its packet.
        drop(canceled);
        assert_eq!(lease.recv().await.unwrap().data.as_ref(), b"retained");
        let mut first = Box::pin(lease.recv());
        let mut second = Box::pin(lease.recv());
        poll_pending(first.as_mut()).await;
        poll_pending(second.as_mut()).await;
        complete(&registry, &lease, b"one");
        complete(&registry, &lease, b"two");
        let (first, second) = timeout(Duration::from_secs(1), async {
            tokio::join!(first, second)
        })
        .await
        .unwrap();
        let mut data = [first.unwrap().data, second.unwrap().data];
        data.sort();
        assert_eq!(
            data,
            [Bytes::from_static(b"one"), Bytes::from_static(b"two")]
        );
        assert_eq!(registry.usage().queued_bytes, 0);
    }

    #[tokio::test]
    async fn terminal_failure_discards_buffers_wakes_every_waiter_and_keeps_first_reason() {
        let registry = AssociationRegistry::new(100).unwrap();
        let first = registry.register(address()).unwrap();
        let second = registry.register(address()).unwrap();
        let queued = registry.register(address()).unwrap();
        let mut wait1 = Box::pin(first.recv());
        let mut wait2 = Box::pin(second.recv());
        poll_pending(wait1.as_mut()).await;
        poll_pending(wait2.as_mut()).await;
        complete(&registry, &queued, b"discard on failure");
        registry
            .push_fragment(
                first.key(),
                3,
                2,
                0,
                Some(address()),
                Bytes::from_static(b"fragment"),
                Instant::now(),
            )
            .unwrap();
        registry.fail("connection lost");
        registry.fail("later error");
        for result in [wait1.await, wait2.await, queued.recv().await] {
            assert_eq!(transport_error(result), "connection lost");
        }
        assert!(registry.register(address()).is_err());
        assert!(first.next_packet_id().is_err());
        assert_eq!(
            complete(&registry, &first, b"late"),
            Delivery::Dropped(DropReason::UnknownAssociation)
        );
        let usage = registry.usage();
        assert!(usage.terminal);
        assert_eq!(usage.active_associations, 0);
        assert_eq!(usage.queued_packets, 0);
        assert_eq!(usage.queued_bytes, 0);
        assert_eq!(usage.fragment_bytes, 0);
        assert_eq!(usage.incomplete_packets, 0);
    }

    #[tokio::test]
    async fn owner_drop_and_explicit_close_wake_receivers_without_closing_other_flows() {
        let registry = AssociationRegistry::new(100).unwrap();
        let first = registry.register(address()).unwrap();
        let second = registry.register(address()).unwrap();
        let mut wait = Box::pin(first.recv());
        poll_pending(wait.as_mut()).await;
        first.close();
        assert_eq!(transport_error(wait.await), "UDP association closed");
        assert!(first.next_packet_id().is_err());
        complete(&registry, &second, b"still alive");
        assert_eq!(second.recv().await.unwrap().data.as_ref(), b"still alive");
        let mut wait = Box::pin(second.recv());
        poll_pending(wait.as_mut()).await;
        drop(registry);
        assert_eq!(transport_error(wait.await), "UDP registry owner dropped");
    }

    #[test]
    fn admission_ids_and_generations_prevent_late_delivery_or_id_reuse() {
        assert!(AssociationRegistry::new(0).is_err());
        let registry = AssociationRegistry::with_limits(
            3,
            Limits {
                associations: 1,
                ..Limits::default()
            },
        )
        .unwrap();
        let first = registry.register(address()).unwrap();
        let old = first.key();
        assert!(registry.register(address()).is_err());
        drop(first);
        let second = registry.register(address()).unwrap();
        assert_eq!(second.key().wire_id(), 2);
        assert_eq!(
            registry
                .push_fragment(
                    old,
                    1,
                    2,
                    0,
                    Some(address()),
                    Bytes::from_static(b"late"),
                    Instant::now()
                )
                .unwrap(),
            Delivery::Dropped(DropReason::UnknownAssociation)
        );
        assert_eq!(registry.usage().fragment_bytes, 0);
        let other_registry = AssociationRegistry::new(3).unwrap();
        drop(other_registry.register(address()).unwrap());
        let foreign = other_registry.register(address()).unwrap();
        assert_eq!(foreign.key().wire_id(), second.key().wire_id());
        assert_ne!(foreign.key().generation(), old.generation());
        assert_eq!(
            registry
                .push_fragment(
                    foreign.key(),
                    1,
                    1,
                    0,
                    Some(address()),
                    Bytes::new(),
                    Instant::now()
                )
                .unwrap(),
            Delivery::Dropped(DropReason::UnknownAssociation)
        );
        drop(second);
        let last = registry.register(address()).unwrap();
        assert_eq!(last.key().wire_id(), 3);
        assert!(registry.usage().draining);
        drop(last);
        assert!(registry.register(address()).is_err());
    }

    #[test]
    fn fragment_fairness_expiry_drop_and_maximum_size_release_all_accounting() {
        let registry = AssociationRegistry::new(100).unwrap();
        let first = registry.register(address()).unwrap();
        let second = registry.register(address()).unwrap();
        let now = Instant::now();
        for id in 0..8 {
            assert_eq!(
                registry
                    .push_fragment(
                        first.key(),
                        id,
                        2,
                        0,
                        Some(address()),
                        Bytes::from_static(b"one"),
                        now
                    )
                    .unwrap(),
                Delivery::Incomplete
            );
        }
        assert!(registry
            .push_fragment(first.key(), 9, 2, 0, Some(address()), Bytes::new(), now)
            .is_err());
        assert_eq!(
            registry
                .push_fragment(
                    second.key(),
                    9,
                    2,
                    0,
                    Some(address()),
                    Bytes::from_static(b"other"),
                    now
                )
                .unwrap(),
            Delivery::Incomplete
        );
        assert_eq!(registry.usage().incomplete_packets, 9);
        drop(first);
        assert_eq!(registry.usage().incomplete_packets, 1);
        registry.expire_fragments(now + Duration::from_secs(5));
        assert_eq!(registry.usage().fragment_bytes, 0);
        assert_eq!(
            registry
                .push_fragment(
                    second.key(),
                    1,
                    1,
                    0,
                    Some(address()),
                    Bytes::from(vec![0; 65507]),
                    now
                )
                .unwrap(),
            Delivery::Queued
        );
        assert!(registry
            .push_fragment(
                second.key(),
                2,
                1,
                0,
                Some(address()),
                Bytes::from(vec![0; 65508]),
                now
            )
            .is_err());
        drop(second);
        assert_eq!(registry.usage().queued_bytes, 0);
        assert_eq!(registry.usage().fragment_bytes, 0);
    }

    #[tokio::test]
    async fn empty_and_invalid_packets_preserve_boundaries_and_cannot_poison_other_flows() {
        let registry = AssociationRegistry::new(100).unwrap();
        let first = registry.register(address()).unwrap();
        let second = registry.register(address()).unwrap();
        assert_eq!(complete(&registry, &first, b""), Delivery::Queued);
        assert!(registry.usage().queued_bytes > 0);
        assert!(first.recv().await.unwrap().data.is_empty());
        let mut host = String::with_capacity(1024 * 1024);
        host.push_str("small.test");
        registry
            .push_fragment(
                first.key(),
                3,
                1,
                0,
                Some(Address::Domain(host, 53)),
                Bytes::new(),
                Instant::now(),
            )
            .unwrap();
        match first.recv().await.unwrap().source {
            Address::Domain(host, _) => assert!(host.capacity() <= 2048),
            _ => panic!("domain reply source lost"),
        }
        let now = Instant::now();
        registry
            .push_fragment(
                first.key(),
                1,
                2,
                0,
                Some(address()),
                Bytes::from_static(b"old"),
                now,
            )
            .unwrap();
        assert!(registry
            .push_fragment(
                first.key(),
                1,
                3,
                1,
                Some(address()),
                Bytes::from_static(b"conflict"),
                now
            )
            .is_err());
        assert_eq!(registry.usage().fragment_bytes, 0);
        assert!(registry
            .push_fragment(
                first.key(),
                1,
                1,
                0,
                Some(Address::Domain("x".repeat(2049), 53)),
                Bytes::new(),
                now
            )
            .is_err());
        complete(&registry, &second, b"unaffected");
        assert_eq!(second.recv().await.unwrap().data.as_ref(), b"unaffected");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_retirement_and_registration_have_one_atomic_winner() {
        for _ in 0..32 {
            let registry = Arc::new(AssociationRegistry::new(100).unwrap());
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let first = Arc::clone(&registry);
            let gate = Arc::clone(&barrier);
            let registration = tokio::spawn(async move {
                gate.wait().await;
                first.register(address())
            });
            let second = Arc::clone(&registry);
            let retirement = tokio::spawn(async move {
                barrier.wait().await;
                second.fail_if_empty("idle")
            });
            let (lease, retired) = tokio::join!(registration, retirement);
            if retired.unwrap() {
                assert!(lease.unwrap().is_err());
                assert!(registry.usage().terminal);
            } else {
                let lease = lease.unwrap().unwrap();
                assert!(!registry.usage().terminal);
                assert_eq!(complete(&registry, &lease, b"live"), Delivery::Queued);
                assert_eq!(lease.recv().await.unwrap().data.as_ref(), b"live");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn register_drop_and_delivery_races_preserve_capacity_and_no_reused_ids() {
        let registry = Arc::new(
            AssociationRegistry::with_limits(
                1000,
                Limits {
                    associations: 4,
                    ..Limits::default()
                },
            )
            .unwrap(),
        );
        let mut jobs = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let registry = Arc::clone(&registry);
            jobs.spawn(async move {
                let mut ids = Vec::new();
                for _ in 0..32 {
                    let lease = registry.register(address()).unwrap();
                    ids.push(lease.key().wire_id());
                    tokio::task::yield_now().await;
                    complete(&registry, &lease, b"reply");
                    assert_eq!(lease.recv().await.unwrap().data.as_ref(), b"reply");
                    drop(lease);
                }
                ids
            });
        }
        let mut ids = Vec::new();
        while let Some(result) = jobs.join_next().await {
            ids.extend(result.unwrap());
        }
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 128);
        assert_eq!(registry.usage().active_associations, 0);
        assert_eq!(registry.usage().queued_bytes, 0);
    }
}
