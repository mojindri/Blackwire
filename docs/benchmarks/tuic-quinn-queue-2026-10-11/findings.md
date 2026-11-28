# TUIC client Quinn queue and congestion gates

Direct client instrumentation locates most of the remaining pre-relay wait inside
Quinn before DATAGRAM frames are packed. Congestion-window blocks are recorded
while payloads are queued. A higher packet-loss threshold alone does not clear
the traffic gate, so it remains an isolated rejected experiment.

## Isolation and fixture

The diagnostic builder snapshots workspace members, manifests/lockfile and
fingerprint assets into a new external directory. It copies pinned quinn-proto
0.11.14 from the Cargo cache and patches only this private copy. Original working
source, Cargo.lock, cache sources and normal target artifacts are not edited.
The isolated lockfiles retain all dependency name/version pairs. sources.json
records the crate revision and tested loss thresholds. The builder copies each
executable to a stable path, allowing private target-cache reuse across variants.

Quinn traces DATAGRAM enqueue, successful removal for packet packing and the
congestion/pacing blocking branches while DATAGRAM bytes remain queued. Headers
link these client frames to the limiting fragment previously matched across
relay encrypted packets and peer decoding. Packing is not kernel transmission.
Packing-to-relay-arrival includes subsequent encryption/batching, client/relay
host scheduling and loopback transport. Logging inside connection operations
changes timing, so these are bounded diagnostic observations, not benchmarks.

Each case opens 16 pooled flows, eight rounds of 4096-byte requests, 1000ms
receive timeout after send acceptance, then concurrent recovery and lifecycle
checks. The peer is an instrumented sing-box 1.13.13. Delay-only is 25ms each way;
reorder-only alternates 0/5ms; combined alternates 20/30ms. No intentional drops
or application replay. Client send calls still enqueue immediately; no extra
backpressure or production pacing has moved wait outside the receive deadline.

## Comparisons

Latency values are p95 milliseconds. Gate counts cover setup/traffic/recovery/
lifecycle with nonempty outgoing DATAGRAM queues; they are poll observations,
not blocked-duration measurements or independent congestion events.

| Client threshold | Peer | Spacing ms | Profile | Timely replies | Matched requests | Client queue-to-packed | Packed-to-relay | Congestion blocks | Pacing blocks | Suspected QUIC losses |
| ---: | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 | bbr | 2 | delay-only | 128/128 | 128/128 | 131.95 | 3.32 | 46 | 57 | 0 |
| 3 | bbr | 2 | reorder-only | 128/128 | 128/128 | 140.45 | 0.50 | 967 | 0 | 136 |
| 3 | bbr | 2 | delay-jitter | 118/128 | 128/128 | 990.86 | 2.50 | 1031 | 0 | 97 |
| 8 | bbr | 2 | delay-only | 128/128 | 128/128 | 119.97 | 5.01 | 33 | 97 | 0 |
| 8 | bbr | 2 | reorder-only | 128/128 | 128/128 | 137.38 | 0.38 | 904 | 0 | 116 |
| 8 | bbr | 2 | delay-jitter | 127/128 | 128/128 | 862.99 | 1.50 | 877 | 0 | 98 |
| 8 | cubic | 2 | delay-only | 128/128 | 128/128 | 118.77 | 2.48 | 71 | 60 | 0 |
| 8 | cubic | 2 | reorder-only | 128/128 | 128/128 | 138.27 | 0.52 | 828 | 0 | 145 |
| 8 | cubic | 2 | delay-jitter | 98/128 | 128/128 | 855.38 | 1.18 | 836 | 0 | 98 |
| 8 | cubic | 0 | delay-only | 128/128 | 128/128 | 119.15 | 1.61 | 23 | 70 | 0 |
| 8 | cubic | 0 | reorder-only | 91/128 | 91/128 | 79.69 | 0.80 | 614 | 0 | 202 |
| 8 | cubic | 0 | delay-jitter | 91/128 | 128/128 | 675.93 | 1.68 | 503 | 9 | 99 |

Baseline combined queue-to-packed p95 is 990.86ms, versus 2.50ms after packing
before relay arrival. Quinn records 1031 congestion blocks, queued-byte p95
63048 and congestion-window median 5239 bytes. The congestion window is small
relative to queued payload. No explicit pacing-gate blocks are logged in this
case. This confirms queue/window pressure contributes the pre-relay tail.
Congestion is checked before pacing, so zero pacing-gate logs do not establish
that pacing is irrelevant under other window conditions.

The threshold-eight BBR combined case still fails (127/128), retaining 98
suspected losses, 877 congestion blocks and 862.99ms queue-to-packed p95.
Threshold-eight CUBIC combined also fails (98/128). Without upstream spacing,
reorder-only gets 91/128 complete requests/replies and the peer logs 49
below-history-floor drops. Combined without spacing gets 91/128 timely replies
while every request is eventually complete upstream. Raising this threshold
alone solves neither the deadline problem nor unspaced peer reordering loss.

The change is an isolated quinn-proto default from packet_threshold 3 to 8,
not a production configuration option. Quinn also has an independent time-based
loss condition, and suspected losses are not proof of kernel packet loss.
Only branch/packet-level loss evidence can separate these mechanisms. Single
runs cannot establish an algorithm ranking from reply-count differences.

All 12 cases pass warmup, full-concurrency recovery, survivor, dissociation and
local cleanup. No relay resource/trace/intentional drops or measured send errors.
No default, production controller or replay change is made. Negative results
remain nonzero exits; the rollout gate remains open.

## Reproduce

```sh
python3 scripts/bench/build_quinn_trace_probe.py --output /tmp/quinn-trace-new
SING_BOX_BIN=/tmp/blackwire-tuic-request-peer-20261011/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --upstream-spacing-ms 2 --peer-congestion bbr \
  --probe /tmp/quinn-trace-new/quic_udp_pool_probe --output /tmp/quinn-queue-results
python3 scripts/bench/build_quinn_trace_probe.py --output /tmp/quinn-threshold-eight-new \
  --packet-threshold 8 --target-dir /tmp/quinn-trace-new/workspace/target
```

The peer can be rebuilt using build_tuic_trace_peer.py into a new directory.
Target paths inside the repository are rejected. Each diagnostic executable is
copied outside the shared target directory so later builds cannot replace it.

## Validation and next work

Both isolated release clients build; dependency versions are unchanged. Nine
relay/timeline tests, Python compilation and CRLF-aware diff checks pass.
Tests separate client queue residence from post-pack host delay, ignore repeated
heartbeat headers and reject packet-header reuse. No production Rust test rerun
is claimed for private dependency instrumentation. Graph coverage remains on
2026-10-08T21:29:56Z with excluded scripts checked from source.

Next: log packet-number and time-based loss decisions with ACK arrival timing
to identify why the window shrinks under reordering, then validate a bounded
mitigation under real loss, throughput and the receive/send deadline accounting.
WAN, broader peer and privileged platform/TUN gates remain open.
