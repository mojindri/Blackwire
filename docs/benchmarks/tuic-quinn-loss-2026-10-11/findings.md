# TUIC Quinn loss predicates and ACK timing

Time-based loss decisions account for most baseline congestion events under
combined delay/reordering. Increasing the time threshold in an isolated client
passes two spaced no-loss runs, but this is a diagnostic candidate, not a
production fix. Production transport/defaults remain unchanged.

## Fixture and evidence

The builder copies quinn-proto 0.11.14 and the workspace into external directories.
It records non-MTU packet loss predicates independently (both may be true), packet
age, loss delay, acknowledged packet-number gap, ACK/timer origin, ACK-eliciting
status, and congestion-window values before/after the controller callback. ACK
arrival and RTT samples include the applied decoded ACK delay. Congestion callbacks
can leave the window unchanged while the controller is already in recovery.
MTU probe losses are excluded from these packet rows, matching Quinn's ordinary
loss counter. Counts cover setup, measured traffic, recovery and lifecycle.

The baseline uses packet threshold 3 and time threshold 9/8. The candidate changes
only the private time threshold to 2; packet threshold and client congestion
controller stay unchanged. The peer uses BBR. Each case has 16 pooled flows,
eight rounds of 4096-byte requests and a 1000ms receive timeout after immediate
send acceptance, with no application replay. All builds keep dependency versions
unchanged. sources.json records pinned sources, crate revision and executable
hashes. Logs change scheduling; these are bounded diagnostics, not WAN benchmarks.

Delay-only is 25ms each way; reorder-only alternates 0/5ms; combined alternates
20/30ms. Most runs space upstream encrypted packets by 2ms before jitter. That
spaces ACK/control as well as payload and is not a production fragment pacer.
Intentional-loss cases drop every 50th packet in each direction during measured
traffic; setup/recovery disable those drops. UDP delivery under intentional loss
is reported explicitly; a zero probe exit there is not 128/128 delivery.

## Spaced observations

Queue p95 is measured enqueue-to-packing for the limiting request fragment.
KiB/s is timely payload received divided by measured traffic wall time, including
round waits/timeouts. It is a workload metric, not link capacity. Packet predicates
and window reductions cover the entire case, not just the measured requests.

| Run | Profile | Timely /128 | Queue p95 ms | Time only | Packet only | Both | Window reductions | Timely KiB/s | Drops up/down |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| baseline | delay-only | 128 | 120.36 | 0 | 0 | 0 | 0 | 333.0 | 0/0 |
| baseline | reorder-only | 128 | 135.77 | 30 | 0 | 0 | 8 | 350.5 | 0/0 |
| baseline | delay-jitter | 109 | 1192.02 | 82 | 15 | 0 | 56 | 58.4 | 0/0 |
| time2 | delay-only | 128 | 118.40 | 0 | 0 | 0 | 0 | 330.1 | 0/0 |
| time2 | reorder-only | 128 | 90.69 | 3 | 1 | 0 | 0 | 290.3 | 0/0 |
| time2 | delay-jitter | 128 | 472.03 | 5 | 27 | 1 | 20 | 123.2 | 0/0 |
| baseline-repeat-loss | delay-only | 128 | 124.76 | 0 | 0 | 0 | 0 | 334.4 | 0/0 |
| baseline-repeat-loss | reorder-only | 128 | 133.40 | 79 | 0 | 0 | 31 | 391.1 | 0/0 |
| baseline-repeat-loss | delay-jitter | 124 | 882.84 | 80 | 19 | 1 | 49 | 67.9 | 0/0 |
| baseline-repeat-loss | delay-jitter-loss | 103 | 964.02 | 76 | 20 | 0 | 46 | 51.2 | 10/17 |
| time2-repeat-loss | delay-only | 128 | 111.86 | 0 | 0 | 0 | 0 | 332.7 | 0/0 |
| time2-repeat-loss | reorder-only | 128 | 91.88 | 2 | 1 | 0 | 0 | 293.5 | 0/0 |
| time2-repeat-loss | delay-jitter | 128 | 455.93 | 6 | 31 | 0 | 19 | 129.1 | 0/0 |
| time2-repeat-loss | delay-jitter-loss | 107 | 637.85 | 2 | 43 | 1 | 28 | 53.1 | 11/17 |

Baseline combined has 97 ordinary suspected losses: 82 time-only and 15
packet-only; 80 occur during timer processing and 17 while processing ACKs.
Quinn calls the congestion controller 89 times and the window decreases 56 times.
Eight lost packets are ACK-only and incur no congestion penalty. Loss age p95
is 67.06ms against a loss-delay p95 of 64.98ms; packet gap p95 is three.
RTT sample p95 is 91.42ms and applied ACK-delay p95 is 26ms, but the latest RTT
sample preceding each loss has an applied ACK delay below 20ms. These observations
support time-threshold sensitivity; they do not prove each suspected loss false
or establish excessive peer ACK delay as the cause. We do not track late ACKs
against forgotten lost packets, so no spurious-loss claim is made.

Baseline repeat retains 81 time-condition losses (80 time-only, one both), and
49 window reductions. The two spaced candidates reduce time-condition losses to
six each and yield all 128 timely replies. Packet-condition losses remain.
Queue p95 falls from 1192/883ms to 472/456ms. All 128 requests have a limiting fragment matched
across the client queue, ciphertext relay trace and peer in every spaced
no-loss case. All replies are eventually observed even in failed baseline cases.

Under intentional loss the candidate delivers 107/128 vs baseline 103/128, with
28 vs 46 window reductions. Actual injected counts differ with packet production.
Both recover with loss disabled. These single loss runs do not establish equal
loss resilience or a controller ranking. Reorder-only candidate wall goodput is
also lower than both baseline observations despite lower client queue p95;
throughput remains a validation concern. Delay-only workload goodput is similar.

## Unspaced gate and decision

The candidate without relay spacing passes delay-only and combined (128/128
each) but fails reorder-only: 103/128 complete requests/replies, 25 incomplete
fragment sets and 32 first-seen packets rejected below the peer history floor.
Quinn records 146 suspected losses there (34 time-only, 103 packet-only, nine
both) and 71 window reductions. Matching queue statistics cover only the 103
complete requests. Increasing the time threshold alone does not solve the peer's
reordering loss, so the general mitigation gate remains open.

All 17 cases pass warmup, full-concurrency recovery, survivor, association/socket
release and local cleanup. No measured send errors, accepted-versus-transmitted
frame gaps, relay resource errors, trace overflows or black holes are observed.
Failed no-loss cases retain nonzero exits; intentional-loss delivery counts are
not hidden by successful recovery. No production controller, threshold, pacing,
lockfile or default change is made.

## Reproduce and validation

```sh
python3 scripts/bench/build_quinn_trace_probe.py --output /tmp/quinn-loss-baseline
python3 scripts/bench/build_quinn_trace_probe.py --output /tmp/quinn-loss-time2 \
  --time-threshold 2 --target-dir /tmp/quinn-loss-baseline/workspace/target
SING_BOX_BIN=/tmp/blackwire-tuic-request-peer-20261011/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --include-loss --upstream-spacing-ms 2 --peer-congestion bbr \
  --probe /tmp/quinn-loss-time2/quic_udp_pool_probe --output /tmp/quinn-loss-results
```

Omit spacing to exercise the unspaced gate. Omit include-loss for the three
no-loss profiles. The Go peer can be rebuilt with build_tuic_trace_peer.py.
Artifact directories retain results, raw client/peer/relay events, request
correlations and per-space loss summaries. Client ACK/loss logging covers one
bounded pooled connection; it does not establish behavior for arbitrary workloads.

Both isolated release builds succeed with unchanged dependency versions. Ten
relay/timeline tests, Python compilation and CRLF-aware diff checks pass. The
new test covers overlapping loss predicates, timer-vs-ACK counts, ACK-only losses
and congestion callbacks that leave the window unchanged. No production Rust
test rerun is claimed. Graph generation remains 2026-10-08T21:29:56Z; excluded
scripts/docs and external dependency code were inspected directly.

Next: validate bounded sender-side fragment pacing against peer history-floor
loss, accounting for send time, measured throughput and actual packet-drop
recovery. The time-threshold experiment remains isolated until the unspaced
failure, throughput concern and broader interoperability are resolved.
