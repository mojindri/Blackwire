# TUIC CUBIC peer loss/ACK decisions

The peer's own late-ACK tracker confirms spurious loss behind most baseline
combined CUBIC window reductions. An isolated larger peer time threshold passes
no-loss cases twice and lowers reply packing latency, but packet-number-driven
spurious cutbacks remain. This requires changing the controlled peer as well as
the client; it does not fix arbitrary stock peers or justify production defaults.

## Evidence and fixture

The isolated Go builder instruments pinned sing-box 1.13.13, sing-quic 0.6.1
and quic-go v0.59.0-sing-box-mod.4. ACK-handler events record handler identity,
packet space, ACK arrival/delay, RTT samples, both loss predicates, timer-vs-ACK
origin, packet age, controller callback window before/after, congestion gates
and the existing spurious-loss detection path. The packet gap is quic-go's
history Difference, which accounts for skipped packet numbers, not plain PN
subtraction. Independent predicates may both hold even though the original
branch gives time loss precedence. Path/MTU probe and ACK-eliciting flags preserve
which losses can invoke the normal congestion callback.

A spurious-loss record means quic-go later received an ACK for the packet it had
declared lost. Records join to loss/callback events by handler, application
packet space and packet number. 0-RTT/1-RTT share the application space. This
confirms observed false declarations without inferring them from missing
replies. The existing tracker retains at most 64 lost packets, prunes after
three PTO durations, and inspects non-reordered ACKs. Counts are observed lower
bounds, not an exhaustive classification of every lost packet. Normal-loss
callbacks are recorded; these statistics do not claim to cover ECN callbacks or
extended-controller aggregate callbacks. The selected CUBIC uses ordinary
callbacks.

Each fresh case has one pooled connection, 16 flows, eight rounds of 4096-byte
requests and a strict total 1000ms send/receive budget. The unchanged isolated
client uses 2ms encrypted-packet pacing and Quinn time threshold two. No fragment
pacer, small DATAGRAM queue, relay spacing or application replay. The peer remains
CUBIC: baseline time threshold 9/8, candidate privately changes it to two while
packet threshold remains three. The CUBIC implementation is unchanged; its loss
inputs/policy differ. These are instrumented local fixtures, not WAN benchmarks.

Delay-only is 25ms each direction; reorder-only alternates 0/5ms; combined
alternates 20/30ms. Loss cases intentionally drop every 50th encrypted packet per
direction during measured traffic only; setup/recovery disable intentional loss.
Source/binary hashes and selected threshold values are recorded in sources.json.

## Results

Loss/callback counts cover setup, measured traffic, recovery and lifecycle in the
application space. Reply packing p95 covers measured requests. A spurious cutback
is a callback that reduced the window for a packet later reported spuriously
lost. Concurrent reply waits can overlap the same congestion event and therefore
are not summed into independent loss counts. Workload KiB/s is timely bytes over
measured traffic wall time, including round waits/timeouts, not link capacity.

| Run | Profile | Timely /128 | Time-only losses | Packet-only losses | Both | Observed spurious | Window reductions | Spurious cutbacks | Reply packing p95 ms | Timely KiB/s |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline | delay-only | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 1.73 | 231.2 |
| baseline | reorder-only | 128 | 184 | 14 | 37 | 173 | 78 | 57 | 38.36 | 271.9 |
| baseline | delay-jitter | 122 | 100 | 56 | 11 | 147 | 51 | 44 | 745.76 | 69.0 |
| baseline | delay-jitter-loss | 107 | 104 | 51 | 9 | 130 | 48 | 40 | 686.98 | 53.3 |
| peer-time2 | delay-only | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 1.31 | 238.5 |
| peer-time2 | reorder-only | 128 | 124 | 52 | 16 | 89 | 62 | 23 | 16.51 | 308.7 |
| peer-time2 | delay-jitter | 128 | 9 | 73 | 0 | 74 | 30 | 30 | 409.26 | 93.2 |
| peer-time2 | delay-jitter-loss | 110 | 6 | 86 | 1 | 73 | 31 | 22 | 442.91 | 54.8 |
| peer-time2-repeat | delay-only | 128 | 0 | 0 | 0 | 0 | 0 | 0 | 1.16 | 238.7 |
| peer-time2-repeat | reorder-only | 128 | 99 | 70 | 8 | 104 | 56 | 27 | 15.11 | 312.7 |
| peer-time2-repeat | delay-jitter | 128 | 2 | 88 | 0 | 89 | 24 | 24 | 374.13 | 105.9 |
| peer-time2-repeat | delay-jitter-loss | 110 | 8 | 81 | 1 | 71 | 28 | 20 | 510.91 | 54.8 |

Baseline combined records 167 losses (100 time-only, 56 packet-only, 11 both),
147 later reported spurious. Of those, 93 were eligible for normal congestion
callbacks. Forty-four of 51 window reductions are tied to those later-ACKed
packets. The peer logs 904 congestion-gate observations with window median
3262 bytes. 110 measured reply creation-to-packing intervals contain a congestion
block; 102 contain a window reduction. Those are temporal overlap counts, not
proof that each overlapping loss uniquely caused an individual reply timeout.
The request-level correlation is only allowed with one peer handler.

Baseline combined gets 122/128 timely replies with reply packing p95 746ms.
Candidate combined passes twice at 128/128 and packing p95 409/374ms. Time-only
losses decrease to nine/two while packet-only losses remain 73/88. Every one of
its 30/24 combined window reductions is tied to a later-ACKed packet. The larger
time threshold therefore improves this fixture but leaves confirmed spurious
congestion penalties. It is not a complete or stock-peer-compatible mitigation.

Candidate intentional-loss delivery is 110/128 in both runs versus baseline
107/128. Recovery succeeds with loss disabled. Single runs with differing packet
production do not establish equal loss resilience or an algorithm ranking.
All twelve cases pass warmup, full-concurrency recovery, survivor, association
release and local endpoint cleanup, with no history-floor drops, send errors,
accepted/transmitted frame gaps or relay resource/trace errors. Intentional-loss
zero exits mean recovery/lifecycle passed, not lossless delivery. Failed no-loss
baseline traffic retains its nonzero exit.

## Validation and reproduction

Both isolated Go peer builds succeed. Fourteen Python relay/timeline tests pass,
including handler/space-safe spurious-loss joins, probe eligibility and reply-wait
interval correlation. Python compilation and CRLF-aware diff checks pass. The
pinned module archive contains no ACK-handler test files; go test of that package
only compiled it, so no Go unit-test pass is claimed. No production Rust suite
rerun is claimed. Graph generation remains 2026-10-08T21:29:56Z with excluded
scripts/docs and external Go sources inspected directly.

```sh
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/tuic-peer-loss-trace
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/tuic-peer-time2-trace \
  --time-threshold 2
SING_BOX_BIN=/tmp/tuic-peer-time2-trace/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --include-loss --peer-congestion cubic \
  --probe /tmp/blackwire-tuic-packet2-time2-20261011/quic_udp_pool_probe \
  --output /tmp/tuic-peer-loss-results
```

The isolated client is built with build_quinn_trace_probe.py using
packet-spacing-ms 2 and time-threshold 2. Artifact directories preserve peer
loss/ACK JSONL, ciphertext traces, client events and per-request reply/window
correlations. Source manifests distinguish peer and client loss settings.

Next: test packet-number reordering tolerance using the observed late ACKs and
measure its impact on throughput and real loss. Any candidate requiring modified
peer policy must remain separate from client-only compatibility claims. General
mitigation, throughput/scalability and WAN/platform rollout gates stay open;
production transport and defaults remain unchanged.
