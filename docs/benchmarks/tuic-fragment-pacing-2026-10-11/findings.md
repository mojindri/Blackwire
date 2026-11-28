# TUIC sender fragment enqueue pacing

A shared per-connection 2ms enqueue pacer does not solve unspaced peer reordering
loss. Combining it with an isolated Quinn time threshold of two clears this run's
combined deadline, but still fails reorder-only. Both candidates remain isolated;
no production policy or defaults change.

## Implementation and accounting

The isolated builder snapshots the workspace and pins private quinn-proto 0.11.14
instrumentation. With fragment-spacing-ms set, only the private pooled TUIC sender
gets a per-generation asynchronous mutex and last-enqueue instant. Each encoded
fragment acquires the mutex, sleeps until the previous successful enqueue plus
2ms, calls send_datagram, updates the instant and releases the mutex. Concurrent
flows share one limiter. Late scheduling never catches up by sending a burst.
No worker/channel or application replay is added. Control/ACK packets are not
paced by this code. It spaces application admission, not encrypted QUIC packets;
Quinn may hold queued DATAGRAMs behind its congestion window and later pack them
rapidly. Queue capacity and ordinary congestion controller remain unchanged.

Only workspace copies receive the experimental transport edit. The repository's
probe now enforces one deadline from exchange start through send and receive.
Stalled sends expire and cancel; pacing waits cannot move outside the receive
gate. Output explicitly records deadline_includes_send. A combined send/receive
budget test and a stalled-send test pass. Cancellation may leave already-enqueued
fragments on the wire; no retry is added, and pooled recovery/lifecycle is checked.

Each case has 16 flows, eight rounds of 4096-byte requests, a 1000ms total budget,
BBR peer and zero relay spacing. The first candidate uses standard packet/time
thresholds (3, 9/8); the second changes only the private time threshold to two.
Delay-only is 25ms each way, reorder-only alternates 0/5ms, combined alternates
20/30ms. Loss cases drop every 50th encrypted packet per direction only during
measured traffic; setup and recovery disable intentional loss. sources.json
records source revisions, variants, unchanged dependency versions and binary
hashes. The peer is instrumented sing-box 1.13.13. These are traced loopback
experiments; logging and scheduling affect results.

## Results

Send p95 includes pacing mutex/fragment waits. Queue p95 is enqueue-to-packing
for each complete request's limiting fragment; incomplete requests are omitted
from that statistic. Packing intervals cover all 545 TUIC packet fragments in
each case, including warmup/recovery/lifecycle, and do not measure kernel send.
KiB/s is timely reply bytes divided by measured workload wall time, including
round waits and timeouts; it is not link capacity.

| Candidate | Profile | Timely /128 | Send p95 ms | Queue p95 ms | First-seen floor drops | Incomplete fragment sets | Packing intervals <1ms | Timely KiB/s | Drops up/down |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| fragment2 | delay-only | 128 | 224.81 | 0.20 | 0 | 0 | 12 | 229.2 | 0/0 |
| fragment2 | reorder-only | 119 | 215.18 | 0.35 | 75 | 9 | 14 | 73.7 | 0/0 |
| fragment2 | delay-jitter | 119 | 240.13 | 764.54 | 0 | 0 | 323 | 74.6 | 0/0 |
| fragment2 | delay-jitter-loss | 88 | 235.90 | 810.58 | 0 | 10 | 327 | 43.9 | 12/14 |
| fragment2-time2 | delay-only | 128 | 221.99 | 0.16 | 0 | 0 | 12 | 231.3 | 0/0 |
| fragment2-time2 | reorder-only | 118 | 211.42 | 0.29 | 86 | 10 | 7 | 83.2 | 0/0 |
| fragment2-time2 | delay-jitter | 128 | 239.10 | 531.48 | 0 | 0 | 305 | 105.2 | 0/0 |
| fragment2-time2 | delay-jitter-loss | 109 | 243.50 | 465.75 | 0 | 8 | 308 | 54.4 | 13/15 |

Every candidate enqueues fragments more than 2ms apart. Standard-threshold
combined nevertheless has 323 packing intervals below 1ms, queue p95 765ms
and nine late replies. Its reorder-only case has 75 first-seen history-floor
drops and nine incomplete fragment sets. With time threshold two, combined
passes but reorder-only still has 86 floor drops and ten incomplete sets.
The low queue p95 for complete reorder-only requests does not conceal the
missing requests; those cases retain failed exits.

Both loss cases pass full-concurrency recovery with intentional drops disabled,
while preserving measured UDP delivery loss: 88/128 and 109/128. Their zero exits
mean recovery/lifecycle pass under an allowed-loss profile, not lossless delivery.
All eight cases pass warmup, survivor, association/socket release and cleanup.
No send errors, send timeouts, accepted/transmitted frame gaps or relay resource/
trace errors occur. Delay-only timely wall goodput is roughly 230KiB/s, below the
roughly 333KiB/s in the previous relay-spaced fixture; workload/spacing/accounting
and single-run differences prevent treating this as a controlled regression
estimate. The limiter adds 211–243ms send p95 in these runs and sets a real offered
load cap. It cannot be promoted solely because one deadline improves.

## Reproduce

```sh
python3 scripts/bench/build_quinn_trace_probe.py --output /tmp/tuic-fragment-pacer \
  --fragment-spacing-ms 2
SING_BOX_BIN=/tmp/blackwire-tuic-request-peer-20261011/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --include-loss --peer-congestion bbr \
  --probe /tmp/tuic-fragment-pacer/quic_udp_pool_probe --output /tmp/tuic-pacing-results
```

Add time-threshold 2 to the builder for the second candidate. The peer may be
rebuilt with build_tuic_trace_peer.py. Artifact directories retain raw events,
request correlations, per-space loss predicates and fragment cadence summaries.

## Validation and next step

Both isolated release clients build with unchanged dependency versions. Eleven
Python relay/timeline tests and two Rust probe deadline tests pass. The new
cadence test distinguishes spaced admission from burst packing, filters control
headers and rejects backward-clock traces. Python compilation, probe formatting
strict isolated probe Clippy and CRLF-aware diff checks pass. Graph coverage is stale/excluded and was checked
against source. No full production Rust test rerun is claimed.

The next experiment should bound Quinn's DATAGRAM admission queue and use
cancellable backpressure or pace closer to actual packet transmission. It must
preserve the total send/receive deadline, verify peer history drops and incomplete
requests, and measure offered load, throughput and packet-drop recovery. Enqueue
spacing alone is rejected as a complete fix. The mitigation and rollout gates
remain open.
