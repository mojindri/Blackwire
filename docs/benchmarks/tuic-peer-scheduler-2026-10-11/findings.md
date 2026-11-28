# TUIC scheduler pacing and stricter admission

**Reject the tested 5ms scheduler limiter and admission two as complete deadline
mitigations.** Scheduler pacing removes the artificial socket wait from packet
accounting, but combined replies still miss the strict budget. Admission two
worsens timely delivery, including delay-only controls. Production transport,
admission and dedicated defaults remain unchanged.

## Scheduler integration

`build_tuic_trace_peer.py --scheduler-spacing-ms 0|2|5` changes private quic-go
copies only. The additional gate wraps the existing `SendMode` result: ordinary
`SendAny` becomes `SendPacingLimited` while its deadline remains pending. The
existing pacing timer uses the later of the congestion controller's deadline and
the diagnostic deadline. Waiting therefore precedes packing and sent-packet
accounting, with no socket sleep, new queue or worker.

Eligible admissions are ack-eliciting application-space packets, excluding MTU,
path and PTO probes. Each admission sets its next deadline from the current
monotonic time, so late wakes cannot catch up with a burst. ACK-only, handshake-
level, congestion-blocked and PTO modes preserve existing priority. Application-
space setup/control frames can also enter the gate. The 0ms control explicitly
leaves mode/deadline behavior unchanged, avoiding a timer side effect from stale
loop timestamps. Both variants use unpaced socket tracing and disable GSO.
Combining scheduler pacing with nonzero socket pacing is rejected before build.
Stock CUBIC, packet/time loss thresholds and the original bounded queues remain.

This limits scheduler admissions, not hardware transmission. The asynchronous
send queue can still emit previously admitted packets close together after a
worker stall, and ACK/probe exceptions deliberately remain unpaced. The first
5ms delay-only case has admitted-packet socket attempts only 0.057ms apart despite
admission spacing above 5ms. No physical packet-spacing guarantee is claimed.

## Workload and results

Twenty sequential cases use a 0ms control and 5ms scheduler at admission four
and two, plus a repeat of scheduler/admission two. Each uses 32 flows across four
private cap-eight generations, real routing reload, rotating submission, eight
4096-byte rounds and one 1000ms budget shared by queue wait, send and receive.
The existing client keeps its diagnostic 2ms socket pacing/time threshold two.
Recovery is four rounds of 32 concurrent 4096-byte exchanges, independent of
measured admission. Delay-only is 25ms per direction, reorder-only alternates
0/5ms and combined alternates 20/30ms. Loss drops every 50th encrypted packet per
direction during measurement and recovery, then disables drops for a final
32-flow recovery round. Setup/reload occur before deliberate loss.

| Variant | Delay-only /256 | Combined /256 | Combined KiB/s | Loss /256 | Recovery during loss, four rounds /32 |
| --- | ---: | ---: | ---: | ---: | --- |
| control, admission 4 | 256 | 215 | 114.8 | 135 | 26 / 27 / 29 / 29 |
| scheduler 5ms, admission 4 | 256 | 230 | 122.6 | 144 | 28 / 28 / 26 / 28 |
| control, admission 2 | 230 | 141 | 70.2 | 91 | 27 / 28 / 27 / 28 |
| scheduler 5ms, admission 2 | 176 | 152 | 75.7 | 83 | 29 / 28 / 27 / 27 |
| scheduler 5ms, admission 2 repeat | 177 | 152 | 75.7 | 71 | 28 / 27 / 26 / 27 |

Reorder-only timely counts are 256, 256, 255, 256 and 255 in table order. All
fifteen no-loss cases return 128/128 full-size recovery replies afterward, even
when measurement fails. All five sustained-loss cases have partial recovery
during drops, then return 32/32 after drops stop. Fifteen native failures remain
explicit. All twenty prepared-route and retained-old-lease full-size checkpoints,
warmups, cancelled setups and local/remote socket cleanup pass.

The stricter measured limit reduces throughput under the same queue-inclusive
budget. Delay-only goodput is 218.3KiB/s control/admission four and 114.7 at two;
scheduler values are 170.8 at four and 87.7/88.1 at two. Lower concurrency does
not automatically make a queued 32-flow workload meet its deadline. These small
loopback samples support rejecting the tested setting, not a universal scheduler
policy or statistical throughput estimate. Goodput counts timely reply bytes over
measured wall time, including timeouts; latency percentiles omit failures.

## Scheduler, ciphertext and congestion evidence

Twenty scheduler/ciphertext audits verify four handlers/connections per case.
All 47,116 successful peer ciphertext writes match relay reception exactly; no
downstream ciphertext is unmatched, and no socket failure or path-probe bypass
is observed. Scheduler traces record 27,845 admissions. At 5ms, per-case minimum
monotonic admission gaps range from 5.0250 to 5.0419ms.

Of those admissions, 27,765 join a unique whole-datagram socket write. Eighty
setup exceptions—four per case—are first 1-RTT packet zero, 123 bytes each. Their
short-header packet is coalesced with handshake packets, so its partial ciphertext
hash differs from the whole UDP datagram hash. They remain explicitly listed in
`scheduler-metrics.json` and excluded from per-packet socket timing. All whole
datagrams still join the relay; no exception is silently counted as a per-packet
match. The audit checks spacing using monotonic admission timestamps separately
from write timestamps.

Combined admission-four actual CUBIC window cuts are 157 control and 117 with
scheduler pacing; later observed spurious-loss joins identify 140 and 103 cuts.
At admission two, control has 129 observed spurious cuts and scheduler has 83/87.
Counts include setup, measurement and recovery and are finite observed evidence.
Congestion improves by these measures while deadline failures persist.

Combined packing-to-write p95 is 0.39ms control/admission four, 0.25ms scheduler/
four, 0.35ms control/two and 0.20/0.25ms scheduler/two. Thus the new limiter does
not impose the previous socket limiter's roughly 49ms combined packing-to-write
p95. The earlier socket experiment differs in ACK pacing and instrumentation;
cross-report reply counts are not a controlled ranking of the two designs.
The scheduler still retains the normal asynchronous queue and its timing effects.

The loss audit matches 2,547 of 2,556 eligible ordinary loss declarations to
unique ciphertext writes. Nine remain unmatched and excluded from timing claims.
No matched loss declaration precedes its socket attempt. All twenty routing,
admission and resource audits also pass, verifying actual active admission never
exceeds the selected two/four limit, per-flow/per-round counts, strict-budget reply
timing, accepted/transmitted client frames and unchanged failure accounting.

## Validation and reproduction

Both final private peers build from pinned sing-box 1.13.13, sing-quic 0.6.1
and quic-go 0.59.0-sing-box-mod.4. Three scheduler tests pass under the Go race
detector for both control and candidate: priority/deadline composition, late-wake
spacing and packet eligibility. Three socket contract tests, twenty-one relay
tests and five ciphertext/scheduler audit tests pass. Audit tests explicitly cover
partial coalesced hashes, exact handler/application-space joining, ambiguity and
invalid timing/cadence. Python compilation, Go template formatting and CRLF-aware
diff checks pass. Builds/tests do not overlap measurement. The client binary is
reused; no new Rust/full production suite pass is claimed. Source reads supplement
confirmed graph generation 2026-10-08, which excludes scripts/docs and the
external peer trees.

```sh
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/new-tuic-scheduler-peer --scheduler-spacing-ms 5
```

`sources.json` records manifests and source/binary hashes; `runs.json` retains
exact commands and failed exits. `reproduce.py NEW_OUTPUT_DIRECTORY` uses recorded
binaries; update paths after rebuilding. Copy the analysis scripts beside new
results and run `analyze.py` and `capture_peer.py` to preserve raw logs and
regenerate audits. `metrics.json`, `scheduler-metrics.json`, raw peer/relay logs
and native results retain the complete bounded experiment.

The admission decision is to reject a fixed global limit of two for this strict
queued workload, without introducing any production limiter. The tested scheduler
rate is also insufficient for rollout. The next independent roadmap task is
structural/database revision handover during active loss. The broader TUIC
mitigation gate stays open alongside unmodified-peer, WAN/path migration and
privileged TUN validation; these synthetic candidates do not close it.
