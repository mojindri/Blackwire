# TUIC confirmed packet loss and full-size sustained-loss recovery

Every one of 182 deliberately dropped downstream ciphertexts matches the exact
peer application packet number. Of 100 ACK-eliciting, non-probe dropped packets,
96 have observed loss declarations; four have none before trace end. Larger peer
thresholds have later observed median declarations, while the modified peer keeps
full-size replies flowing through sustained loss and delivers 32/32 after drops
stop in both runs. Stock thresholds repeatedly miss recovery deadlines after the
first full-size round. This does not justify production defaults.

## Exact evidence and scope

The isolated Go builder now logs packet number, application space, handler identity,
SHA-256 ciphertext, byte count, ACK-eliciting/probe flags and time for packed
short-header packets. Normal/GSO append paths hash each individual packet slice;
ACK-only/direct and coalesced short-header paths are included. Packet packing is
not claimed to be kernel transmission. Matching the same ciphertext at the relay's
physical drop proves that specific encoded packet reached the relay and was
intentionally discarded. Downstream relay drops are logged with hash, direction,
ordinal, phase and timestamp before returning without forwarding.

Loss events join by handler, normalized application space and packet number.
0-RTT/1-RTT normalization prevents splitting one application namespace; ambiguity
in duplicate ciphertext or a hash both dropped and forwarded fails analysis.
Latency is loss-declaration time minus relay-drop time, not RTT, peer pack time,
application timeout or inferred missing reply. All clocks are on this loopback
host. The hash/packet mapping is independent of the peer's bounded late-ACK tracker.
No matched dropped packet is later observed as spuriously lost, no declaration
precedes the observed drop, and all downstream drops match in this fixture.

The 82 matched packets outside ordinary loss eligibility are ACK-only/probe-class
packets outside the ordinary loss-callback denominator. Of the 100 ordinary eligible
packets, 96 declarations are observed and four are right-censored by trace end.
Statistics describe those observed declarations; they do not prove eventual
non-detection, exhaustive recovery, or equal detection distributions under all
loads. Raw .confirmed-drops.jsonl retains each matched/eligible/declared state,
phase, predicates, packet gap and clock intervals. Both time and packet predicates
remain independently recorded. No inference from missing replies is required.

## Fixture

There are 24 cases, using one fresh pooled TUIC connection each. Thirty-two flows
send eight rounds of unique 4096-byte requests. Measured admission is four and
counts queue wait in a strict total 1000ms send/receive budget. Client policy stays
private Quinn 0.11.14, time threshold two, packet threshold three and 2ms encrypted
socket spacing, with the normal 2MiB DATAGRAM queue. No fragment pacer, relay
spacing or application UDP replay.

Pinned sing-box 1.13.13 / sing-quic 0.6.1 / quic-go
v0.59.0-sing-box-mod.4 retain CUBIC. Stock labels mean stock loss thresholds
(time 9/8, packet three) in an instrumented copy; modified uses time two, packet
eight. These are not unmodified-binary compatibility certificates. Source and
binary hashes are in sources.json. Cases run sequentially without simultaneous
builds/tests/benchmarks. Order is stopped stock/modified, sustained stock/modified,
then sustained repeats. Instrumentation and non-randomized local ordering limit
performance conclusions.

Delay-only is 25ms each direction; reorder-only alternates 0/5ms; combined
alternates 20/30ms. Loss cases drop every 50th encrypted packet per direction.
Setup never has deliberate loss. Stopped cases disable drops for recovery;
sustained cases keep the same drop counters active through four recovery rounds,
then stop drops for a fifth round. Delay/reordering continue throughout. Raw
phase-specific drop counts verify loss occurred during recovery and none during
the final post-loss round. “Sustained” here means four workload rounds over this
fixture interval, not hours of persistent WAN loss or burst-loss testing.

Recovery launches all 32 flows together, bypassing measured admission, and sends
4096-byte payloads for four rounds (128 attempts). Payloads use reserved ffffffff
flow-index tags plus round/index IDs; unique full-size requests cannot be mistaken
for measured traffic or replay. Measured timing excludes the recovery namespace.
A final 32-request round follows only sustained-loss cases. Every recovery
exchange has its own strict 1000ms send/receive budget. Survivor, association
release and local cleanup follow.

## Intentional-loss results

Recovery columns show timely exact replies out of 32 for each of four rounds.
Declaration latency covers eligible downstream drops across all recorded phases.
Packet production/drop positions differ between policies, so this is not an
equal-load resilience or algorithm ranking.

| Run | Measured timely | Full-size recovery rounds /32 | After drops stop | Declared / eligible dropped | Detection median ms | Detection p95 ms |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| stock-stopped | 90/256 | 9 / 0 / 0 / 0 | — | 9/10 | 56.57 | 63.70 |
| modified-stopped | 148/256 | 32 / 32 / 32 / 32 | — | 13/13 | 81.62 | 129.59 |
| stock-sustained | 96/256 | 12 / 0 / 0 / 0 | 0/32 | 16/16 | 60.58 | 105.15 |
| modified-sustained | 159/256 | 26 / 26 / 22 / 24 | 32/32 | 19/20 | 91.97 | 106.45 |
| stock-sustained-repeat | 98/256 | 9 / 0 / 0 / 0 | 0/32 | 12/14 | 58.24 | 116.02 |
| modified-sustained-repeat | 126/256 | 24 / 25 / 26 / 26 | 32/32 | 27/27 | 91.74 | 106.26 |

Stock sustained recovery gets 12/32 then zero in three rounds; the repeat gets
9/32 then zero. Its final round after intentional drops stop also gets zero.
This records repeated deadline failure over this observation interval, not proof
that the connection never recovers. Stock stopped-loss recovery also gets 9/32
then zero in all remaining rounds. The previous successful small-payload recovery
at admission four therefore did not establish full-size recovery.

Modified sustained recovery gets 26/26/22/24 and 24/25/26/26 replies out of 32
per round, with 32/32 after drops stop in both runs. Continuous delivery is
observed; lossless delivery is not expected or established for unreliable UDP.
The modified stopped-loss case gets all 128 full-size recovery replies.
Observed detection medians are about 58–61ms stock versus 92ms modified under
sustained loss. Stopped-loss medians are 57ms versus 82ms. p95 distributions vary
with packet production and phase; these medians do not isolate the packet versus
time threshold individually or establish a universal delay penalty.

## No-loss controls and retained failures

All delay-only and reorder-only cases deliver 256/256 measured requests and
128/128 full-size recovery replies. Combined no-loss stock cases get
110/120/111 of 256 measured replies and recovery rounds 9/0/0/0, 8/0/0/0 and
10/0/0/0. Modified combined no-loss cases get 256/254/256 measured replies and
all 128 recovery replies. The two missed modified replies remain a nonzero exit;
there is no claim of a universal no-loss fix.

Native probe exits remain nonzero whenever any recovery request misses deadline,
including intentional-loss recovery. The fixture has not been relaxed to turn
partial recovery green. Raw per-round counts distinguish continued delivery from
pool stall. Post-loss and survivor failures remain explicit. Association release
and local socket cleanup pass in every case.

## Validation and reproduction

Both isolated Go peer builds and the isolated release client build succeed.
Five Rust deadline tests and seventeen Python relay/timeline tests pass (22 total).
New tests cover exact handler/space/ciphertext joins, wrong-handler and ambiguous
hash rejection, recovery namespace separation, and continuous-drop control phases.
Formatting, Python compilation and CRLF-aware diff checks pass. No full production
Rust suite or Go unit-test pass is claimed.

All 24 integrity audits pass: full-size recovery traces have 128/160 unique reserved
tags, measured timing has exactly 256 request tags, actual recovery drop phases
match flags, post-loss drops are disabled, all downstream drop hashes match and
client socket unmatched sends equal deliberate upstream drops. Warmup, association
release and cleanup pass, with no client send/transmission or relay resource/trace
gaps. These audits preserve failed recovery/traffic gates; they are not 24 success
claims. Raw metrics, per-packet confirmation and failed exits are retained.

Graph generation remains 2026-10-08T21:29:56Z, scripts/docs are excluded and example
freshness untracked, so exact local/external source fallback is used. Production
transport/defaults remain unchanged.

```sh
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/tuic-confirmed-peer \
  --time-threshold 2 --packet-threshold 8
SING_BOX_BIN=/tmp/tuic-confirmed-peer/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --include-loss --flows 32 --max-in-flight 4 --admission-deadline \
  --full-size-recovery --recovery-rounds 4 --sustained-loss \
  --probe /tmp/blackwire-tuic-sustained-v2-20261011/quic_udp_pool_probe \
  --output /tmp/tuic-confirmed-new
```

Build the client with build_quinn_trace_probe.py, time-threshold two and
packet-spacing-ms two. Omit sustained-loss for stopped controls; use peer builder
defaults for stock thresholds. runs.json records all commands and binaries;
reproduce.py replays them sequentially into a new directory. Recorded temporary
paths must be replaced when rebuilding elsewhere. analyze.py retains recovery
rounds, final post-loss recovery, exact drop joins and finite-observation gaps.

Matched-loss and full-size sustained-loss experiments are complete. General
mitigation remains open. Next: multiple pooled connections and generation/reload
behavior under impairment, including cancellation and recovery. Unmodified peer
binaries, wider loss models, long-lived traffic and real WAN/TUN validation remain
necessary before changing default policy.
