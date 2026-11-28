//! Bounded connection-local UDP reassembly. Protocol codecs own wire layouts.
use blackwire_common::ProxyError;
use bytes::{Bytes, BytesMut};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub(crate) const MAX_UDP_SIZE: usize = 65507;
const MAX_PACKETS: usize = 64;
const MAX_BUFFERED_BYTES: usize = 1024 * 1024;
const TTL: Duration = Duration::from_secs(5);

struct Assembly<A> {
    created: Instant,
    address: Option<A>,
    fragments: Vec<Option<Bytes>>,
    bytes: usize,
    received: usize,
}
pub(crate) struct Reassembler<A> {
    packets: HashMap<(u32, u16), Assembly<A>>,
    bytes: usize,
    per_association_limit: usize,
}
impl<A> Default for Reassembler<A> {
    fn default() -> Self {
        Self {
            packets: HashMap::new(),
            bytes: 0,
            per_association_limit: MAX_PACKETS,
        }
    }
}
impl<A: Clone + PartialEq> Reassembler<A> {
    pub(crate) fn with_association_limit(limit: usize) -> Self {
        Self {
            per_association_limit: limit,
            ..Self::default()
        }
    }
    pub(crate) fn usage(&self) -> (usize, usize) {
        (self.packets.len(), self.bytes)
    }
    pub(crate) fn clear(&mut self) {
        self.packets.clear();
        self.bytes = 0;
    }
    fn remove(&mut self, key: &(u32, u16)) {
        if let Some(packet) = self.packets.remove(key) {
            self.bytes -= packet.bytes;
        }
    }
    pub(crate) fn remove_association(&mut self, association: u32) {
        self.packets.retain(|(id, _), _| *id != association);
        self.bytes = self.packets.values().map(|packet| packet.bytes).sum();
    }
    pub(crate) fn expire(&mut self, now: Instant) {
        let before = self.packets.len();
        self.packets
            .retain(|_, packet| now.saturating_duration_since(packet.created) < TTL);
        let expired = before - self.packets.len();
        if expired != 0 {
            metrics::counter!("blackwire_udp_fragment_expirations_total").increment(expired as u64);
        }
        self.bytes = self.packets.values().map(|packet| packet.bytes).sum();
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push(
        &mut self,
        key: (u32, u16),
        total: u8,
        index: u8,
        address: Option<A>,
        data: Bytes,
        now: Instant,
    ) -> Result<Option<(A, Bytes)>, ProxyError> {
        self.expire(now);
        if total == 0 || index >= total || data.len() > MAX_UDP_SIZE {
            self.remove(&key);
            return Err(ProxyError::Protocol(
                "invalid UDP fragment dimensions".into(),
            ));
        }
        if total == 1 {
            self.remove(&key);
            return address
                .map(|address| Some((address, data)))
                .ok_or_else(|| ProxyError::Protocol("UDP packet missing address".into()));
        }
        if let Some(packet) = self.packets.get(&key) {
            let conflict = packet.fragments.len() != usize::from(total)
                || matches!((&packet.address, &address), (Some(a), Some(b)) if a != b)
                || packet.fragments[usize::from(index)]
                    .as_ref()
                    .is_some_and(|old| old != &data);
            if conflict {
                self.remove(&key);
                return Err(ProxyError::Protocol("conflicting UDP fragments".into()));
            }
            if packet.fragments[usize::from(index)].is_some() {
                return Ok(None);
            }
            if packet.bytes + data.len() > MAX_UDP_SIZE {
                self.remove(&key);
                return Err(ProxyError::Protocol(
                    "reassembled UDP packet too large".into(),
                ));
            }
        } else {
            if self.packets.len() >= MAX_PACKETS {
                return Err(ProxyError::Transport("UDP reassembly packet limit".into()));
            }
            if self
                .packets
                .keys()
                .filter(|(association, _)| *association == key.0)
                .count()
                >= self.per_association_limit
            {
                return Err(ProxyError::Transport(
                    "UDP association reassembly packet limit".into(),
                ));
            }
        }
        if self.bytes + data.len() > MAX_BUFFERED_BYTES {
            self.remove(&key);
            return Err(ProxyError::Transport("UDP reassembly byte limit".into()));
        }
        let packet = self.packets.entry(key).or_insert_with(|| Assembly {
            created: now,
            address: None,
            fragments: vec![None; usize::from(total)],
            bytes: 0,
            received: 0,
        });
        if address.is_some() {
            packet.address = address;
        }
        packet.bytes += data.len();
        self.bytes += data.len();
        packet.received += 1;
        packet.fragments[usize::from(index)] = Some(data);
        if packet.received != packet.fragments.len() {
            return Ok(None);
        }
        let packet = self.packets.remove(&key).unwrap();
        self.bytes -= packet.bytes;
        let address = packet.address.ok_or_else(|| {
            ProxyError::Protocol("UDP assembly missing first-fragment address".into())
        })?;
        let mut data = BytesMut::with_capacity(packet.bytes);
        for fragment in packet.fragments {
            data.extend_from_slice(&fragment.unwrap());
        }
        Ok(Some((address, data.freeze())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reordered_duplicates_and_associations_keep_packet_boundaries() {
        let mut buffer = Reassembler::<String>::default();
        let now = Instant::now();
        assert!(buffer
            .push((1, 7), 3, 1, None, Bytes::from_static(b"middle"), now)
            .unwrap()
            .is_none());
        assert!(buffer
            .push(
                (2, 7),
                2,
                0,
                Some("other".into()),
                Bytes::from_static(b"other"),
                now
            )
            .unwrap()
            .is_none());
        assert!(buffer
            .push((1, 7), 3, 1, None, Bytes::from_static(b"middle"), now)
            .unwrap()
            .is_none());
        assert!(buffer
            .push((1, 7), 3, 2, None, Bytes::from_static(b"last"), now)
            .unwrap()
            .is_none());
        assert_eq!(
            buffer
                .push(
                    (1, 7),
                    3,
                    0,
                    Some("target".into()),
                    Bytes::from_static(b"first"),
                    now
                )
                .unwrap(),
            Some(("target".into(), Bytes::from_static(b"firstmiddlelast")))
        );
        assert_eq!(
            buffer.push((2, 7), 2, 1, None, Bytes::new(), now).unwrap(),
            Some(("other".into(), Bytes::from_static(b"other")))
        );
        assert_eq!(buffer.bytes, 0);
        assert!(buffer.packets.is_empty());
    }
    #[test]
    fn conflicts_invalid_fragments_and_missing_address_cannot_emit_packets() {
        let now = Instant::now();
        let mut buffer = Reassembler::<u8>::default();
        for (count, index, address, data) in [
            (3, 1, Some(1), b"one".as_slice()),
            (2, 1, Some(2), b"one".as_slice()),
            (2, 0, Some(1), b"changed".as_slice()),
        ] {
            buffer
                .push((1, 1), 2, 0, Some(1), Bytes::from_static(b"one"), now)
                .unwrap();
            assert!(buffer
                .push(
                    (1, 1),
                    count,
                    index,
                    address,
                    Bytes::copy_from_slice(data),
                    now
                )
                .is_err());
            assert!(buffer.packets.is_empty());
            assert_eq!(buffer.bytes, 0);
        }
        assert!(buffer
            .push((1, 1), 0, 0, Some(1), Bytes::new(), now)
            .is_err());
        assert!(buffer
            .push((1, 1), 2, 2, Some(1), Bytes::new(), now)
            .is_err());
        buffer.push((1, 1), 2, 0, None, Bytes::new(), now).unwrap();
        assert!(buffer.push((1, 1), 2, 1, None, Bytes::new(), now).is_err());
    }
    #[test]
    fn size_capacity_and_expiry_are_bounded_without_partial_delivery() {
        let now = Instant::now();
        let mut buffer = Reassembler::<u8>::default();
        let first = Bytes::from(vec![1; 32754]);
        let second = Bytes::from(vec![2; 32753]);
        buffer
            .push((1, 1), 2, 0, Some(1), first.clone(), now)
            .unwrap();
        assert_eq!(
            buffer
                .push((1, 1), 2, 1, None, second, now)
                .unwrap()
                .unwrap()
                .1
                .len(),
            MAX_UDP_SIZE
        );
        buffer
            .push((1, 1), 2, 0, Some(1), first.clone(), now)
            .unwrap();
        assert!(buffer.push((1, 1), 2, 1, None, first, now).is_err());
        for packet in 0..MAX_PACKETS as u16 {
            buffer
                .push((1, packet), 2, 0, Some(1), Bytes::from_static(b"one"), now)
                .unwrap();
        }
        assert!(buffer
            .push((1, 500), 2, 0, Some(1), Bytes::new(), now)
            .is_err());
        // Duplicates do not extend the lifetime of an incomplete assembly.
        buffer
            .push(
                (1, 0),
                2,
                0,
                Some(1),
                Bytes::from_static(b"one"),
                now + TTL / 2,
            )
            .unwrap();
        assert!(buffer
            .push((1, 0), 2, 1, None, Bytes::from_static(b"last"), now + TTL)
            .unwrap()
            .is_none());
        assert_eq!(buffer.packets.len(), 1);
        buffer = Reassembler::default();
        for packet in 0..16 {
            buffer
                .push((1, packet), 2, 0, Some(1), Bytes::from(vec![0; 62000]), now)
                .unwrap();
        }
        assert!(buffer
            .push((1, 16), 2, 0, Some(1), Bytes::from(vec![0; 62000]), now)
            .is_err());
        assert!(buffer.bytes <= MAX_BUFFERED_BYTES);
        drop(buffer); // All incomplete packet ownership ends with the connection.
    }
}
