# TUIC packet-history tracing and relay-spacing experiments

Pinned peer instrumentation confirms first-arrival QUIC packets can be rejected
below retired receive history under reordering. Two-millisecond upstream spacing
eliminates these drops in the traced comparison while retaining reordering. It
does not clear the one-second combined delay/reordering gate. Dedicated remains
default; production senders, QUIC configuration and replay policy are unchanged.

## Experiment

Each case opens 16 pooled TUIC flows, eight rounds of 4096-byte uniquely tagged
payloads, followed by full-concurrency recovery, dissociation, survivor and local
socket cleanup checks. All use the previously implemented 1100-byte fragment
budget. Delay-only is 25ms per direction; reorder-only alternates 0/5ms; combined
alternates 20/30ms. No intentional drops or application replay. The peer is
sing-box 1.13.13; instrumented builds copy pinned sing-quic 0.6.1 and quic-go
v0.59.0-sing-box-mod.4 into isolated sources. sources.json records checksums and
revisions. Logging and the with_quic-only build affect timing; stock results are
kept separate and are single observations, not performance averages.

History logs record every duplicate-check packet number and its retired-history
floor, keyed by history-instance pointer, plus the below-floor return branch.
First-seen means no earlier check for the same history and packet number in that
process trace. This does not depend on the generic potentially-duplicate log text.
Collection preserves *.quic.jsonl alongside TUIC-stage JSONL and drop logs.

Relay spacing schedules upstream encrypted UDP packets at least 2ms apart before
adding the original jitter; downstream is unchanged. State is independent per
client. Jitter can still overtake spaced packets, and actual forwarding counters
record that overtaking. This spaces ACK/control packets as well as payloads;
it is not an implementation of production fragment pacing. It limits upstream
packet admission to roughly 500 packets/second and changes offered load.

## Results

| Peer / spacing | Deadline ms | Profile | Timely replies | Upstream requests | Recovery misses | Floor drops / first-seen | Reordered up/down | Exit |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Traced / 0ms | 1000 | delay-only | 128/128 | 128/128 | 0 | 0/0 | 0/0 | 0 |
| Traced / 0ms | 1000 | reorder-only | 111/128 | 111/128 | 0 | 19/19 | 312/298 | 1 |
| Traced / 0ms | 1000 | delay-jitter | 65/128 | 128/128 | 16 | 0/0 | 198/240 | 1 |
| Stock / 0ms | 1000 | delay-only | 128/128 | 128/128 | 0 | unobserved | 0/0 | 0 |
| Stock / 0ms | 1000 | reorder-only | 102/128 | 102/128 | 5 | unobserved | 300/346 | 1 |
| Stock / 0ms | 1000 | delay-jitter | 83/128 | 128/128 | 0 | unobserved | 221/254 | 1 |
| Stock / 2ms | 1000 | delay-only | 128/128 | 128/128 | 0 | unobserved | 0/0 | 0 |
| Stock / 2ms | 1000 | reorder-only | 128/128 | 128/128 | 0 | unobserved | 340/449 | 0 |
| Stock / 2ms | 1000 | delay-jitter | 96/128 | 128/128 | 0 | unobserved | 184/318 | 1 |
| Traced / 2ms | 1000 | delay-only | 128/128 | 128/128 | 0 | 0/0 | 0/0 | 0 |
| Traced / 2ms | 1000 | reorder-only | 128/128 | 128/128 | 0 | 0/0 | 417/476 | 0 |
| Traced / 2ms | 1000 | delay-jitter | 54/128 | 128/128 | 0 | 0/0 | 217/326 | 1 |
| Stock / 2ms | 5000 | delay-only | 128/128 | 128/128 | 0 | unobserved | 0/0 | 0 |
| Stock / 2ms | 5000 | reorder-only | 128/128 | 128/128 | 0 | unobserved | 454/476 | 0 |
| Stock / 2ms | 5000 | delay-jitter | 128/128 | 128/128 | 0 | unobserved | 214/325 | 0 |

Without spacing, traced reorder-only drops 19 packets below the history floor;
all 19 are first-seen. Quinn transmits 545 DATAGRAM frames, while the TUIC peer
decodes 526 fragments and delivers 111 complete measured requests. Seventeen
fragment sets remain incomplete. The generic duplicate log also counts 19 drops.
No peer DATAGRAM queue, unpack or TUIC channel drops are recorded. The equal
19-packet/19-fragment deficit is consistent with these transport drops, but this
trace does not map each rejected encrypted packet to its embedded TUIC fragment.

With spacing, traced reorder-only transmits/decodes all 545 fragments, has zero
history-floor drops or incomplete sets, and delivers all 128 measured replies.
Both the stock one-second comparison and stock five-second comparison also pass
reorder-only traffic and recovery. Hundreds of upstream/downstream overtakes
remain, so passing results do not come from disabling all reordering.

Combined delay/reordering has no traced floor drops and all 128 requests reach
upstream in every run. One-second reply counts still fail: stock 83/128 without
spacing, 96/128 with spacing; instrumented 65/128 and 54/128. The unspaced traced
case also misses all 16 recovery replies; the spaced cases recover every flow.
The five-second spaced stock comparison passes all 128 replies and recovery.
These observations establish a remaining deadline/timing problem, not a complete
latency fix or equivalent-throughput improvement. The history receiver can
legitimately retire old packet state; the experiment does not establish a peer
protocol violation or justify weakening duplicate defenses.

All 15 runs pass warmup, survivor, pooled remote dissociation and local socket
cleanup. Relay admission/queue drops, socket errors, measured send errors and
intentional drops are zero. Failed no-loss traffic/recovery gates intentionally
return nonzero and remain in raw results.

## Reproduce

```sh
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/blackwire-history-peer-new
SING_BOX_BIN=/tmp/blackwire-history-peer-new/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --output /tmp/blackwire-history-baseline
SING_BOX_BIN=/tmp/blackwire-history-peer-new/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --upstream-spacing-ms 2 --output /tmp/blackwire-history-spaced
python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --upstream-spacing-ms 2 --reply-timeout-ms 5000 --output /tmp/blackwire-stock-long
```

Use the previously built release quic_udp_pool_probe or rebuild it with cargo.
Output/build directories must be new. Default spacing remains zero.

## Validation and next work

Five relay/collector tests pass. They cover pacing-before-jitter while retaining
reordering, separate-client admission, unchanged downstream delay, state cleanup,
history-check interleaving/first-seen counts and existing loss/resource bounds.
The isolated Go peer build, Python compilation and CRLF-aware diff checks pass.
Production Rust is unchanged in this step; its previously recorded 187 standard
and 196 FEC tests are not claimed as rerun. Graph coverage remains on generation
2026-10-08T21:29:56Z; excluded script source was read directly.

Next: timestamp/correlate peer reply enqueue, transmission and client receipt;
compare congestion/pacing behavior while preserving throughput and the strict
one-second gate. A bounded production fragment scheduler would need separate
cancellation, queue, admission and performance validation. Real WAN, broader
peers and privileged cross-platform TUN capture remain open.
