# TUIC request-path tracing and partial mitigation

This investigation isolates two distinct losses: fragments accepted into Quinn but
absent from its transmitted DATAGRAM-frame count, and transmitted fragments absent
from the peer TUIC decoder under reordering. An 1100-byte encoded-fragment budget
removes the observed local transmission gap. It does not pass the pooled TUIC
reordering or combined delay/reordering traffic gates. Dedicated remains default.

## Fixture and evidence

The peer build script copies pinned sing-box 1.13.13 and sing-quic 0.6.1 sources into
an isolated directory and logs TUIC fragment reception, complete reassembly,
receive-channel drops and delivery. It leaves the installed binary and module
cache unchanged. sources.json records module checksums, revisions and the effective
quic-go version. The peer uses only the with_quic build tag; trace/debug I/O changes
timing, so stock-peer comparisons are recorded separately.

Each case opens 16 flows and sends eight rounds of uniquely tagged 4096-byte
requests. Reply timeout is 1000ms. Delay-only adds 25ms each way; reorder-only
alternates 0/5ms; combined alternates 20/30ms. No intentional drops or application
replays. Counters include warmup, recovery and survivor traffic; complete measured
requests are distinguished by their 4096-byte size. Observation continues through
cleanup, so complete delivery can exceed replies received before their deadline.
Packet IDs are unique within each association for this bounded fixture.

| Build | Profile | Enqueued frames | Quinn TX frames | Peer fragments | Measured peer delivery | Timely replies | Recovery misses |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Before limit | delay-only | 417 | 417 | 417 | 128 | 128/128 | 0 |
| Before limit | reorder-only | 513 | 490 | 477 | 109 | 109/128 | 0 |
| Before limit | delay-jitter | 529 | 505 | 505 | 120 | 94/128 | 0 |
| 1100-byte limit | delay-only | 545 | 545 | 545 | 128 | 128/128 | 0 |
| 1100-byte limit | reorder-only | 545 | 545 | 506 | 96 | 96/128 | 4 |
| 1100-byte limit | delay-jitter | 545 | 545 | 545 | 128 | 89/128 | 0 |
| Limit + peer debug | delay-only | 545 | 545 | 545 | 128 | 128/128 | 0 |
| Limit + peer debug | reorder-only | 545 | 545 | 517 | 107 | 107/128 | 0 |
| Limit + peer debug | delay-jitter | 545 | 545 | 545 | 128 | 68/128 | 0 |

Before the limit, reorder-only has 23 accepted-but-untransmitted frames and combined
has 24. All six limited traced cases have matching enqueued/TX counts. Quinn
0.11.14 source drops oversized queued datagrams when black-hole detection lowers
the path MTU (`connection/mod.rs` and `connection/datagrams.rs`). This is a plausible
mechanism for the earlier gap, not an instrumented proof of that cause: the earlier
runs did not record black-hole counts. The capped runs report zero black holes and
final MTU 1452. The cap leaves space within QUIC's minimum path MTU and applies to
all dedicated/pooled TUIC/Hysteria2 outbound sends and native server replies,
including the Hysteria2 parity size check. Public codec limit semantics stay intact.
Smaller fragments increase fragment counts and are not a performance fix.

The debug reorder-only peer logs 31 potentially duplicate QUIC-packet drops,
receives 517 of 545 transmitted TUIC fragments, and retains 21 incomplete fragment
sets. It logs no DATAGRAM receive-queue or unpack drops. Peer assembly/delivery
counts agree; there is no traced receive-channel drop. These observations locate
remaining loss before TUIC decoding, but do not uniquely map each missing fragment
to a dropped QUIC packet. The selected quic-go receive history classifies packet
numbers below its retired-history floor as potentially duplicate as well as true
duplicates. ACK confirmation advances this floor. Packet-number/floor tracing is
needed before claiming this mechanism caused every observed drop.

Combined cases deliver all 128 measured requests after the limit, but only 89 and
68 replies meet the deadline. Late/stale reply behavior and congestion/pacing
remain separate concerns. The first capped reorder run also misses four recovery
replies; the debug repeat misses none. Successful local cleanup or dissociation
must not be treated as a traffic/recovery pass.

## Reproduction

```sh
cargo build -p blackwire-transport --example quic_udp_pool_probe --release --locked
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/blackwire-tuic-trace-new
SING_BOX_BIN=/tmp/blackwire-tuic-trace-new/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --output /tmp/blackwire-tuic-trace-results
python3 scripts/bench/quic_udp_impairment.py matrix --isolate \
  --output /tmp/blackwire-tuic-stock-results
python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --max-in-flight 4 --output /tmp/blackwire-tuic-admission-results
```

Output directories must be new. Failed no-loss traffic/recovery gates intentionally
return nonzero. The collector preserves trace JSONL and transport-drop logs before
removing only the validated retained temporary peer directory. Tests verify missing
fragment zero, duplicate observations, per-association isolation, delivery counting,
drop categories and rejection of unrelated cleanup paths.

## Validation and remaining work

187 standard and 196 experimental-FEC transport tests pass, as do strict
transport/probe Clippy and four relay/collector tests. The release probe builds.
Graph coverage remains on generation 2026-10-08T21:29:56Z, with changed metadata
and excluded scripts checked from source. No fresh exhaustive graph claim is made.

Next: packet-number/history-floor tracing, fragment pacing and flow-admission
comparisons, longer-deadline reply correlation and repeated stock-peer validation.
Real WAN, broader peers, path migration, platform/TUN capture and the unrelated
intermittent native fixture timeout remain open. No production concurrency throttle
or UDP replay is introduced.

## Stock peer and offered-load comparisons

These use the installed, uninstrumented sing-box 1.13.13 peer. All flows stay open;
admission limits apply only to measured exchanges. Recovery deliberately remains
concurrent across all 16 flows. These are single runs, not performance averages.

| Mode | Max measured exchanges | Profile | Timely replies | Complete upstream requests | Recovery misses | Exit |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| dedicated | 16 | delay-only | 128/128 | 128/128 | 0 | 0 |
| pooled | 16 | delay-only | 128/128 | 128/128 | 0 | 0 |
| dedicated | 16 | reorder-only | 128/128 | 128/128 | 0 | 0 |
| pooled | 16 | reorder-only | 99/128 | 99/128 | 0 | 1 |
| dedicated | 16 | delay-jitter | 128/128 | 128/128 | 0 | 0 |
| pooled | 16 | delay-jitter | 50/128 | 128/128 | 11 | 1 |
| pooled | 4 | delay-only | 128/128 | 128/128 | 0 | 0 |
| pooled | 4 | reorder-only | 109/128 | 109/128 | 8 | 1 |
| pooled | 4 | delay-jitter | 128/128 | 128/128 | 0 | 0 |
| pooled | 1 | delay-only | 128/128 | 128/128 | 0 | 0 |
| pooled | 1 | reorder-only | 128/128 | 128/128 | 5 | 1 |
| pooled | 1 | delay-jitter | 128/128 | 128/128 | 0 | 0 |

All cases pass warmup, survivor traffic and local socket release; pooled remote
dissociation passes. Four-at-a-time admission still loses measured reordered
requests and misses eight recovery replies. One-at-a-time admission delivers all
128 measured requests/replies under reordering, but its subsequent full-concurrency
recovery misses five replies. Combined delay/reordering improves to 128/128 with
admission four or one in these runs. Lower offered load helps, but this is not a
validated production throttle or a complete recovery fix. More fragments and
lower traffic concurrency also change the workload, so they cannot establish
equivalent-throughput performance.
