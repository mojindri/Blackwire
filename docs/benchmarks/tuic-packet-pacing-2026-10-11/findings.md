# TUIC encrypted QUIC packet transmission pacing

Pacing all encrypted UDP sends clears peer history-floor loss in every observed
reorder-only run. With private time threshold two, both BBR runs meet all no-loss
deadlines. The CUBIC peer still fails combined deadlines because reply packing
remains late. This is a useful isolated candidate, not a production fix.

## Socket boundary and fixture

The diagnostic Rust template is copied only into the isolated workspace's QUIC
module. The existing tuned/protected client socket is wrapped using Quinn's
AsyncUdpSocket API. A mutex serializes successful sends and records the next
eligible instant. An early send returns WouldBlock; each write-readiness poller
owns a cancellable timer and delegates kernel writability after the pacing
instant. Failed kernel sends do not advance the deadline. Receive operations,
local-address lookup and receive segmentation delegate to the original socket.

The wrapper handles every encrypted UDP datagram, including ACK/control traffic.
It permits only one UDP transmit segment and rejects a multi-datagram batch,
so GSO cannot bypass spacing. No worker, extra packet queue, replay or per-peer
map is added; Quinn retains its normal pending write state. The state is shared
per client endpoint/socket, so multiple connections on one socket would share
its limit. That broader case is not validated here.

Each successful send records its ciphertext hash, byte count and timestamp.
Hashes match relay arrivals across all no-loss cases. In intentional-loss cases,
unmatched hashes equal upstream intentional drops, with no unexplained misses.
The initial standard-threshold binary timestamped after send/hash formatting;
its reorder-only minimum recorded interval is 1.542ms, which does not measure
syscall-start spacing reliably under scheduling. The second binary timestamps
before the successful send attempt while holding the send mutex: observed
minimum intervals are above 2ms in every repeated/CUBIC case. Source and binary
hashes plus timestamp phases are in sources.json. Send success is matched with
relay ciphertext evidence; packing alone is not treated as transmission.

Both variants use 2ms socket spacing, ordinary 2MiB DATAGRAM queue, immediate
pooled send and no fragment enqueue pacer or relay spacing. Packet threshold
stays three. The first uses time threshold 9/8, the second privately sets two.
Each case has 16 flows, eight rounds of 4096-byte requests and a strict 1000ms
send/receive budget. Delay-only is 25ms each way, reorder-only alternates 0/5ms,
combined alternates 20/30ms. Intentional-loss cases drop every 50th encrypted
packet per direction during measured traffic only; setup/recovery disable those
drops. The peer is traced sing-box 1.13.13. Dependencies retain their pinned
versions. Logging, disabled batching and host scheduling affect these diagnostics.

## Results

Reply latency p95 covers timely replies only. KiB/s is timely bytes divided by
measured traffic wall time, including round waits/timeouts, not link capacity.
The fixed limiter allows at most 500 datagram sends per second per socket,
including ACK/control overhead, and therefore imposes a throughput cap. These
runs do not establish high-throughput or adaptive pacing behavior.

| Run | Peer | Profile | Timely /128 | Timely reply p95 ms | Timely KiB/s | First-seen floor drops | Drops up/down |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| packet2 | bbr | delay-only | 128 | 274.90 | 231.1 | 0 | 0/0 |
| packet2 | bbr | reorder-only | 128 | 220.07 | 290.4 | 0 | 0/0 |
| packet2 | bbr | delay-jitter | 119 | 915.83 | 63.9 | 0 | 0/0 |
| packet2 | bbr | delay-jitter-loss | 103 | 913.97 | 51.4 | 0 | 10/17 |
| packet2-time2 | bbr | delay-only | 128 | 284.80 | 223.4 | 0 | 0/0 |
| packet2-time2 | bbr | reorder-only | 128 | 212.04 | 300.3 | 0 | 0/0 |
| packet2-time2 | bbr | delay-jitter | 128 | 381.15 | 174.5 | 0 | 0/0 |
| packet2-time2 | bbr | delay-jitter-loss | 111 | 343.79 | 55.3 | 0 | 12/17 |
| packet2-time2-repeat | bbr | delay-only | 128 | 274.92 | 224.9 | 0 | 0/0 |
| packet2-time2-repeat | bbr | reorder-only | 128 | 208.14 | 300.0 | 0 | 0/0 |
| packet2-time2-repeat | bbr | delay-jitter | 128 | 424.88 | 158.0 | 0 | 0/0 |
| packet2-time2-repeat | bbr | delay-jitter-loss | 111 | 419.11 | 55.3 | 0 | 11/17 |
| packet2-time2-cubic | cubic | delay-only | 128 | 275.11 | 228.1 | 0 | 0/0 |
| packet2-time2-cubic | cubic | reorder-only | 128 | 220.68 | 285.5 | 0 | 0/0 |
| packet2-time2-cubic | cubic | delay-jitter | 111 | 985.53 | 61.3 | 0 | 0/0 |
| packet2-time2-cubic | cubic | delay-jitter-loss | 104 | 948.39 | 51.8 | 0 | 14/16 |

Every reorder-only case delivers 128/128 complete requests/replies and records
zero history-floor drops. This includes standard client thresholds and both peer
controllers, unlike fragment enqueue pacing or queue bounds tested earlier.
All 16 cases have zero observed history-floor drops and no accepted/transmitted
frame gap, send errors or relay resource/trace errors. Ciphertext matching covers
all successful no-loss socket sends; unmatched loss-case sends are accounted
for by intentional upstream drops.

Standard-threshold BBR combined still fails (119/128). With time threshold two,
BBR combined passes twice at 128/128, with timely latency p95 381/425ms and
workload goodput 175/158KiB/s. These are repeated local observations, not a
controller ranking, WAN guarantee or proof that all suspected losses are false.

CUBIC combined fails at 111/128 although all requests reach the peer. Request
delivery p95 is 346ms, but reply-created-to-packed p95 is 789ms, followed by
40ms packed-to-client-read p95. Eleven of 17 missed deadlines have their final
reply fragment packed after the timeout. Quantiles are not added to infer an
individual request's latency; raw per-request timeline rows support that count.
All 128 replies are eventually observed in this CUBIC no-loss case. Client-only
packet pacing and loss tuning therefore do not resolve peer reply queueing.

All 16 cases pass warmup, full-concurrency recovery, survivor, association/socket
release and cleanup. Intentional-loss profiles preserve measured UDP losses
(103/128, 111/128, 111/128, 104/128). Their zero exits mean recovery/lifecycle
success under allowed-loss policy, not lossless traffic. Failed no-loss cases
retain nonzero exits. No production source, thresholds, packet pacing, normal
lockfile/cache or default changes are made.

## Validation and reproduction

```sh
python3 scripts/bench/build_quinn_trace_probe.py --output /tmp/tuic-packet-pacer \
  --packet-spacing-ms 2 --time-threshold 2
SING_BOX_BIN=/tmp/blackwire-tuic-request-peer-20261011/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --include-loss --peer-congestion bbr \
  --probe /tmp/tuic-packet-pacer/quic_udp_pool_probe --output /tmp/tuic-packet-results
```

Use a fresh output directory for repeats; set peer-congestion cubic for the peer
gate. Omit time-threshold for the standard variant. The Go peer may be rebuilt
with build_tuic_trace_peer.py. Per-case socket JSONL records, raw relay/client/peer
traces and summaries are retained alongside source/binary manifests.

Two socket-pacer tests, three Rust probe deadline tests and twelve Python
relay/timeline tests pass. Socket tests cover cancelled poller wakeup, failed-send
spacing and rejection of batching; the Python test checks socket cadence and
upstream ciphertext matching independently of frame packing. Both isolated
release builds retain dependency versions. Strict isolated transport/probe Clippy,
Python compilation, template formatting and CRLF-aware diff checks pass. No full
production Rust suite rerun is claimed. Graph generation remains
2026-10-08T21:29:56Z with changed/excluded source inspected directly.

Next: trace the CUBIC peer's loss/ACK decisions and reply congestion window,
then test a mitigation that keeps its controller behavior and real-loss recovery
intact. Fixed packet pacing's throughput cap and interaction with batching,
multiple connections, protected sockets and WAN paths still need validation.
The shared-pool mitigation and rollout gates remain open.
