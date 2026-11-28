# TUIC peer packet reordering threshold

Raising the isolated CUBIC peer packet threshold from three to eight greatly
reduces confirmed spurious cutbacks in combined delay/reordering. Every no-loss
case passes, including two candidate runs. Reply packing p95 improves from
375ms to 2.5/1.8ms. This remains a controlled-peer experiment, with fixed client
packet pacing and modified loss policy on both endpoints.

## Fixture and scope

The client is unchanged from the previous peer-loss experiment: private Quinn
0.11.14, time threshold two, packet threshold three, 2ms encrypted socket pacing,
normal 2MiB DATAGRAM queue, immediate sends, and a strict total 1000ms send/receive
budget. There is no fragment pacing, relay spacing or application replay.
Sixteen pooled flows each send eight 4096-byte requests.

Pinned sing-box 1.13.13 / sing-quic 0.6.1 / quic-go
v0.59.0-sing-box-mod.4 use the same CUBIC implementation and peer time threshold
two. Only the candidate peer packet threshold changes to eight. The builder now
accepts explicit private packet thresholds and records them in its manifest.
Source and binary hashes are retained in sources.json. Cases run sequentially;
no compilation or parallel benchmarks run during traffic. The candidate and its
repeat precede a fresh threshold-three baseline, so this is not a randomized
performance study.

Delay-only is 25ms each direction; reorder-only alternates 0/5ms; combined
alternates 20/30ms. The loss profile drops every 50th encrypted packet per direction
during measured traffic, then disables intentional drops for recovery. Delay and
reordering continue during recovery. Every case uses a fresh connection.

Loss and callback counts cover setup, measured traffic and recovery/lifecycle
in the application packet space. Reply packing p95 covers measured requests.
Spurious means the peer later received an ACK for a packet it declared lost.
The existing 64-entry, three-PTO tracker and non-reordered ACK checks make these
observed lower bounds. Window cuts join ordinary callbacks to later-ACKed packets
by handler, space and packet number. Counts do not cover ECN or extended-controller
callbacks; this CUBIC uses the ordinary path. Packet gap uses history Difference,
which accounts for skipped packet numbers. Both loss predicates are recorded
independently. Workload KiB/s is timely reply bytes divided by measured wall time,
including round waits/timeouts; it is not link capacity.

## Results

| Run | Profile | Timely /128 | Time-only losses | Packet-only losses | Both | Observed spurious | Window cuts | Spurious cuts | Reply packing p95 ms | Timely KiB/s |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| packet3-baseline | delay-only | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 2.55 | 238.1 |
| packet3-baseline | reorder-only | 128 | 92 | 74 | 8 | 104 | 54 | 27 | 27.86 | 290.3 |
| packet3-baseline | delay-jitter | 128 | 2 | 65 | 0 | 63 | 25 | 24 | 375.46 | 99.0 |
| packet3-baseline | delay-jitter-loss | 110 | 5 | 90 | 0 | 71 | 34 | 25 | 532.50 | 54.8 |
| packet8 | delay-only | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 1.83 | 236.3 |
| packet8 | reorder-only | 128 | 131 | 0 | 1 | 68 | 44 | 16 | 25.01 | 295.2 |
| packet8 | delay-jitter | 128 | 2 | 5 | 0 | 7 | 3 | 3 | 2.45 | 162.0 |
| packet8 | delay-jitter-loss | 106 | 9 | 14 | 0 | 6 | 13 | 1 | 114.90 | 52.8 |
| packet8-repeat | delay-only | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 2.05 | 232.4 |
| packet8-repeat | reorder-only | 128 | 136 | 3 | 0 | 66 | 43 | 18 | 24.67 | 295.4 |
| packet8-repeat | delay-jitter | 128 | 4 | 5 | 0 | 7 | 2 | 1 | 1.78 | 164.4 |
| packet8-repeat | delay-jitter-loss | 110 | 5 | 21 | 0 | 4 | 10 | 1 | 121.98 | 54.7 |

Combined packet-only loss declarations decrease from 65 to five in both
candidates. Observed spurious losses decrease from 63 to seven, and confirmed
spurious window cuts from 24 to three/one. No measured candidate reply wait
contains a peer congestion block. Combined timely workload goodput increases
from 99 to 162/164KiB/s. Remaining combined packet-loss declarations have gaps
of nine or more; eight is not complete reordering tolerance.

Reorder-only still has 68/66 observed spurious losses and 16/18 spurious window
cuts, mainly time-based at the shorter RTT. Its reply packing p95 is 25ms, versus
28ms baseline. This policy therefore addresses a large combined-case penalty,
not every false loss or the fixed socket-pacing throughput limit.

## Intentional loss and recovery

Timely delivery is 110/128 baseline and 106/110 in the candidate runs. Actual
upstream/downstream drops are 14/17 baseline, 12/16 and 11/16 candidates. Different
packet production changes drop positions and fragment completeness. The first
candidate delivers fewer replies despite fewer total drops; equal resilience or
an improvement under real loss is not established.

Peer application loss-age p95 in loss cases is 103.3ms baseline and 105.7/102.1ms
candidates. Those statistics mix false and genuine loss declarations; they do not
measure detection latency for individually proven dropped peer packets. Ordinary
window reductions still occur (34 baseline, 13/10 candidates); losses without a
later recorded ACK cannot automatically be classified as genuine. Recovery passes
with intentional loss disabled. Persistent-loss recovery and matched peer packet
loss latency remain open gates. A successful loss-case exit means recovery and
lifecycle pass, not complete UDP delivery.

All twelve cases pass warmup, full-concurrency recovery, survivor, association
release and local endpoint cleanup. There are zero history-floor drops, send
errors, accepted/transmitted frame gaps and relay resource/trace errors. Socket
ciphertext hashes match all no-loss upstream relay arrivals; unmatched loss-case
sends equal deliberate upstream drops. Successful-send spacing is at least 2ms.

## Validation and reproduction

The isolated Go build succeeds; its generated source explicitly contains peer
time threshold 2.0 and packet threshold eight. Fourteen Python relay/timeline
tests pass. All twelve case invariants are checked against raw results. Python
compilation and CRLF-aware diff checks pass. No production Rust suite or Go unit
test pass is claimed. Graph generation remains 2026-10-08T21:29:56Z; scripts/docs
are excluded, so exact source fallback is used.

```sh
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/tuic-peer-packet8 \
  --time-threshold 2 --packet-threshold 8
SING_BOX_BIN=/tmp/tuic-peer-packet8/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --include-loss --peer-congestion cubic \
  --probe /tmp/blackwire-tuic-packet2-time2-20261011/quic_udp_pool_probe \
  --output /tmp/tuic-peer-packet8-results
```

For the baseline use the same builder with packet threshold three. Build the
isolated client with build_quinn_trace_probe.py, packet-spacing-ms 2 and
time-threshold 2. Raw relay/client/socket/peer loss traces and per-request
correlations are preserved for all cases.

Production transport and defaults remain unchanged. The mitigation checkbox
stays open: stock-peer compatibility, pacing throughput/scalability, sustained
loss and real WAN validation remain necessary before changing policy. Next:
throughput and concurrency sweeps, with stock and controlled peer policies kept
explicit, plus matched real-loss detection evidence.
