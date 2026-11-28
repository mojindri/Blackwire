# TUIC bounded admission and stock-peer backlog recovery

At 32 open flows, admission limits four/eight restore small-payload recovery in
this fixture but do not deliver all requests within one second. Strict limit
four combined traffic gets 107/113 of 256 timely replies across two runs, with
113/111 admission cancellations. Limit eight gets 85/256. Higher limits retain
recovery failures. Excluding admission gives a misleading 256/256 combined pass:
only 128 replies arrive within one second of starting admission.

## Fixture and accounting

All 24 cases use the same newly built isolated client: Quinn 0.11.14, time
threshold two, packet threshold three, 2ms encrypted socket pacing, the normal
2MiB DATAGRAM queue and immediate sends. The instrumented CUBIC peer keeps stock
loss thresholds (time 9/8, packet three); it is not an unmodified-binary stock
compatibility certification. Pinned versions and source/binary hashes are in
sources.json. Production transport/defaults are unchanged.

Each fresh case opens 32 pooled flows and performs eight rounds of 4096-byte
requests (256 attempted). Diagnostic measured admission caps concurrent exchanges
at 4/8/16/32. Admission limits tasks currently waiting on send/reply, not underlying
QUIC packets or already accepted peer replies. Timed-out accepted work may remain
queued in QUIC. There is no production admission implementation or application
UDP replay. Runs are sequential, with no concurrent compilation or benchmarks.

The new optional --admission-deadline mode starts the 1000ms budget when the
measured task enters admission. Waiting for a permit, sending and receiving share
that budget. Expired waits are cancelled; a permit granted after budget expiry
is released without sending. Success latency includes admission. The runner
checks probe metadata and fails if an older probe silently ignores strict mode.
The compatibility default still starts the send/receive budget after admission.
Both modes log admission start/acquisition/expiry. Strict exchange_start is logged
before waiting, allowing existing per-request deadline correlation to stay valid.

Recovery launches all 32 flows simultaneously without the admission semaphore,
using recovery-N payloads (10–11 bytes), then checks survivor traffic, association
release and socket cleanup. Full concurrency here does not mean 4096-byte recovery
payloads, nor persistent-loss recovery. Recovery keeps delay/reordering but stops
intentional drops. Its send/receive budget remains 1000ms.

Delay-only is 25ms each direction; reorder-only alternates 0/5ms; combined
alternates 20/30ms. Loss cases drop every 50th encrypted packet in each direction
only during measured traffic. Order is strict limits 4/8/16/32, legacy limit four,
then a strict-four repeat. This is an instrumented local closed-loop workload,
not randomized capacity or WAN evidence.

## Results

Every delay-only and reorder-only case delivers all 256 requests, including
admission in the observed one-second limit. Combined results retain failures.
“Received” uses the mode's native accounting; “within 1s including queue” uses
admission-start to exact-reply timestamps. In strict cases the counts agree.
Admission expirations include both pending-wait cancellation and acquired-but-
already-expired rejection; they are not encrypted packet loss counts.

| Run | Profile | Received /256 | Within 1s including queue /256 | Admission expirations | Recovery failures /32 | Native timely KiB/s |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| admit4-strict | delay-jitter | 107 | 107 | 113 | 0 | 53.2 |
| admit4-strict | delay-jitter-loss | 103 | 103 | 115 | 0 | 51.2 |
| admit8-strict | delay-jitter | 85 | 85 | 109 | 0 | 42.5 |
| admit8-strict | delay-jitter-loss | 75 | 75 | 108 | 0 | 37.3 |
| admit16-strict | delay-jitter | 46 | 46 | 65 | 26 | 23.0 |
| admit16-strict | delay-jitter-loss | 35 | 35 | 32 | 32 | 17.3 |
| admit32-strict | delay-jitter | 49 | 49 | 0 | 32 | 24.4 |
| admit32-strict | delay-jitter-loss | 32 | 32 | 0 | 32 | 15.8 |
| admit4-legacy | delay-jitter | 256 | 128 | 0 | 0 | 64.3 |
| admit4-legacy | delay-jitter-loss | 219 | 111 | 0 | 0 | 43.6 |
| admit4-strict-repeat | delay-jitter | 113 | 113 | 111 | 0 | 56.2 |
| admit4-strict-repeat | delay-jitter-loss | 95 | 95 | 124 | 0 | 47.2 |

Strict limits four/eight pass recovery and survivor checks in all profiles.
Limit four confirms that result on repeat, including intentional loss. Strict
limits 16/32 fail recovery in both combined profiles (26/32 and 32/32 failures
at limit 16, 32/32 in both at limit 32). All negative exits remain preserved.
Recovery success under bounded admission is containment evidence, not a complete
mitigation: strict-four combined timely delivery is only 42–44%, even with no
injected loss. Waiting tasks are not all admitted before their deadline.

Legacy-four combined reports 256/256, but queue-inclusive delivery is 128/256,
with queue-to-reply p95 2012ms and maximum 2240ms. Its apparent pass therefore
cannot justify a one-second end-to-end policy. Legacy loss similarly reports
219/256 while only 111/256 meet a queue-inclusive deadline. Raw metrics keep both
counts and throughput values; native KiB/s for legacy is not strict-deadline
throughput. Strict-four throughput is 53/56KiB/s combined, versus 24KiB/s at
full concurrency in this run, but the remaining deadline misses stay explicit.

All measured admission traces respect the requested concurrency cap. Acquired
permit wait p95 can slightly exceed 1000ms due to scheduling; the explicit elapsed
check rejects those expired acquisitions before send. Percentiles for acquired
waits and observed replies exclude cancelled waits/missing replies; counts of
cancellations are reported separately. Cancellation changes offered network load,
so this is not an equal-load algorithm ranking. Intentional-loss delivery varies
with packet production and drop positions. Successful loss-case exits mean
recovery/lifecycle pass, not lossless delivery.

## Validation and limitations

Five isolated Rust deadline tests pass: the existing send/receive/ready-overrun
checks plus expired-admission cancellation without permit leakage and a shared
admission/send/receive budget. Fourteen Python relay/timeline tests pass (19 total).
The isolated release build succeeds with unchanged dependency versions.
Rust formatting, Python compilation and CRLF-aware diff checks pass. No full
production Rust suite rerun is claimed.

All 24 raw-case integrity checks pass: requested flow/admission/request counts,
strict-mode metadata, trace completeness and admission caps, warmup, association
release, socket cleanup, no client send/transmission gaps and no relay resource
or trace errors. There are no first-seen history-floor or peer inbound DATAGRAM
queue drops. Successful socket sends respect 2ms spacing, and unmatched ciphertext
sends equal deliberate upstream drops. These checks do not assert that every peer
reply was packed/read or that every recovery deadline passed.

Graph generation remains 2026-10-08T21:29:56Z with scripts/docs excluded and the
example freshness untracked. Exact source fallback is used. The example now has
an optional strict admission deadline; production pooling policy is unchanged.

## Reproduction and next gates

Build using scripts/bench/build_quinn_trace_probe.py with time-threshold 2 and
packet-spacing-ms 2; use a trace peer built with default thresholds. Commands,
probe paths and failed matrix exits are retained in runs.json. reproduce.py replays
all cases into a new directory using recorded temporary binary paths; replace
paths when rebuilding elsewhere. analyze.py retains native and queue-inclusive
metrics, admission cancellations and recovery failures.

```sh
SING_BOX_BIN=/tmp/blackwire-tuic-peer-loss-20261011/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --include-loss --flows 32 --max-in-flight 4 --admission-deadline \
  --probe /tmp/blackwire-tuic-admission-20261011/quic_udp_pool_probe \
  --output /tmp/tuic-admission-new
```

The admission experiment is complete, but general mitigation remains open.
Bounded admission trades overload for explicit expiry and does not establish
lossless, full-size recovery or a production rate policy. Next: individually
matched genuine-loss detection latency and recovery under sustained loss.
Full-size recovery, multiple connections, unmodified peer binaries and WAN/TUN
validation remain required before reconsidering defaults.
