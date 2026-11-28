//! Shared bounded SIP022 packet-ID replay window.
const WINDOW_SIZE: u64 = 1024;

/// Fixed-size sliding window. Bits are indexed by packet ID modulo window size.
#[derive(Default)]
pub(crate) struct ReplayWindow {
    highest: Option<u64>,
    seen: [u64; 16],
}
impl ReplayWindow {
    pub(crate) fn accept(&mut self, packet: u64) -> bool {
        if let Some(highest) = self.highest {
            if packet <= highest && highest - packet >= WINDOW_SIZE {
                return false;
            }
            if packet > highest {
                let advance = packet - highest;
                if advance >= WINDOW_SIZE {
                    self.seen.fill(0);
                } else {
                    for step in 1..=advance {
                        let bit = ((highest + step) % WINDOW_SIZE) as usize;
                        self.seen[bit / 64] &= !(1 << (bit % 64));
                    }
                }
            }
        }
        let bit = (packet % WINDOW_SIZE) as usize;
        if self.seen[bit / 64] & (1 << (bit % 64)) != 0 {
            return false;
        }
        self.seen[bit / 64] |= 1 << (bit % 64);
        self.highest = Some(self.highest.map_or(packet, |highest| highest.max(packet)));
        true
    }
}
