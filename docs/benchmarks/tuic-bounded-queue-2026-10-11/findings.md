# TUIC bounded DATAGRAM queue and cancellable admission

A 1100-byte DATAGRAM queue cap is enforced, and cancelled admission/pacing waits
leave the pool usable. The cap moves most combined delay into send admission;
with standard loss thresholds it still fails deadlines. A larger private time
threshold clears combined traffic but does not solve unspaced peer reordering
loss. Neither candidate is promoted to production.

## Implementation and fixture

The isolated builder changes only external workspace copies. Its shared QUIC
client endpoint config gets a 1100-byte DATAGRAM send buffer, and pooled TUIC
fragments use send_datagram_wait rather than immediate send_datagram. Quinn
waits for admission instead of evicting older queued DATAGRAMs. This cap counts
encoded DATAGRAM bytes including the TUIC header, excluding QUIC framing. It is
not a bound on total process memory or outstanding application payload.

Both variants retain the prior per-connection 2ms fragment enqueue pacer. The
pacing mutex is held while waiting for admission and released on future drop;
already-enqueued fragments remain in flight. No replay or background application
queue is added. Client control/ACK packets are not paced, and packing remains
separate from actual kernel transmission. The private shared-client cap would
also affect other callers of that helper; only pooled TUIC is validated here,
so this is not a general configuration recommendation.

The first variant uses ordinary packet/time thresholds (3, 9/8), the second uses
private time threshold two. Each case has 16 flows, eight rounds of 4096-byte
requests, 1000ms total send/receive budget, BBR peer and no relay spacing.
Delay-only is 25ms each way, reorder-only alternates 0/5ms, combined alternates
20/30ms. Loss cases drop every 50th encrypted packet per direction during
measured traffic only; setup/recovery disable those intentional drops. No
application replay. Pinned source revisions and binary hashes are in sources.json;
all dependency versions remain unchanged. Logging affects these loopback diagnostics.

The probe additionally rejects send completion over budget even when a future
returns ready without yielding, and rejects matching replies observed over
budget. A new non-yielding-send regression test verifies this. The first binary
predates that extra strict completion check, but its raw timeline contains no
over-budget reply classified successful in any case. The second binary includes
it. Both start the same deadline before send, so admission time counts in traffic
failures rather than disappearing outside the receive gate.

## Observations

Send p95 includes waits for pacing/admission. Queue p95 covers each complete
request's limiting fragment and omits incomplete requests. Send-timeout counts
are measured 4096-byte exchanges; packing intervals cover the whole connection,
including recovery. KiB/s is timely bytes divided by measured traffic wall time,
including timeouts, not link capacity. The observed maximum queue is 1100 bytes
in every case, across all enqueue events.

| Variant | Profile | Timely /128 | Send p95 ms | Queue p95 ms | Send timeouts | First-seen floor drops | Packing intervals <1ms | Timely KiB/s | Drops up/down |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| queue1100 | delay-only | 128 | 242.28 | 0.16 | 0 | 0 | 3 | 219.9 | 0/0 |
| queue1100 | reorder-only | 114 | 219.33 | 0.19 | 0 | 89 | 5 | 63.0 | 0/0 |
| queue1100 | delay-jitter | 80 | 990.54 | 44.51 | 12 | 0 | 141 | 42.7 | 0/0 |
| queue1100 | delay-jitter-loss | 70 | 982.10 | 43.92 | 17 | 0 | 144 | 34.9 | 12/15 |
| queue1100-time2 | delay-only | 128 | 250.81 | 0.16 | 0 | 0 | 4 | 218.2 | 0/0 |
| queue1100-time2 | reorder-only | 118 | 243.65 | 1.84 | 0 | 72 | 8 | 64.9 | 0/0 |
| queue1100-time2 | delay-jitter | 128 | 664.04 | 24.12 | 0 | 0 | 126 | 113.4 | 0/0 |
| queue1100-time2 | delay-jitter-loss | 111 | 652.69 | 15.90 | 0 | 0 | 82 | 55.3 | 16/17 |

Standard-threshold combined queue p95 is only 44.5ms, but send p95 rises to
990.5ms and 12 sends time out. Only 80 replies meet the total budget. Combined
intentional-loss traffic has 17 send timeouts and 70/128 timely replies. Pending
sends do cancel, and recovery remains successful; this is not a deadline fix.

With time threshold two, combined passes at 128/128 with send p95 664ms and
queue p95 24ms. Reorder-only still gets 118/128 complete requests/replies and
72 first-seen peer history-floor drops, leaving ten incomplete fragment sets.
The standard variant leaves 14 incomplete sets and 89 floor drops. Small queue
residence does not establish reliable delivery. Packet/control scheduling remains
outside the application-fragment limiter and needs direct examination.

All eight cases pass full-concurrency recovery, warmup, survivor, association
release and local endpoint cleanup. No actual send errors, accepted/transmitted
frame gaps, relay resource errors or trace overflows are observed. Timeout and
incomplete-request failures are retained. Intentional-loss zero exits mean
recovery/lifecycle success under allowed-loss policy, not lossless delivery:
70/128 and 111/128 are recorded explicitly. Single-run variant differences do
not establish a controller ranking or general loss-resilience improvement.

## Cancellation and validation

A generated test in the private pooled sender fills the queue on a current-thread
runtime, confirms the next Quinn send is pending, drops that future, then confirms
another send is pending behind the pacing lock and drops it. After releasing the
lock, a surviving flow completes a local UDP roundtrip through the
native QUIC peer. The test passes with the 1100-byte cap and time threshold two.
The test verifies pending-future cancellation and subsequent liveness, not a
claim that partially admitted application packets can be rolled back.

Three probe deadline tests and eleven Python relay/timeline tests pass. Both
isolated release clients build with unchanged dependency versions. Python
compilation, strict isolated transport/probe Clippy, probe formatting and
CRLF-aware diff checks pass. No full production
Rust test rerun is claimed. Graph metadata remains stale/excluded; changed and
external source was read directly.

## Reproduce and next step

```sh
python3 scripts/bench/build_quinn_trace_probe.py --output /tmp/tuic-bounded-queue \
  --fragment-spacing-ms 2 --datagram-queue-bytes 1100 --time-threshold 2
SING_BOX_BIN=/tmp/blackwire-tuic-request-peer-20261011/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --include-loss --peer-congestion bbr \
  --probe /tmp/tuic-bounded-queue/quic_udp_pool_probe --output /tmp/tuic-bounded-results
```

Omit time-threshold for the standard variant. The cancellation test is named
diagnostic_cancelled_backpressure_and_pacer_leave_pool_usable in the private
blackwire-transport library. The Go peer can be rebuilt with build_tuic_trace_peer.py.

Next: examine and pace encrypted QUIC packet transmission, including control/ACK
packets, to reproduce the benefit previously observed with relay packet spacing.
Validate total deadlines, fragment completeness, throughput, resource bounds and
actual-loss recovery. The queue bound is real, but is rejected as a complete
mitigation. Production transport/defaults and the dedicated default remain unchanged.
