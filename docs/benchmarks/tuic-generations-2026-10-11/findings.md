# TUIC multiple generations and handler replacement

This diagnostic compares 32 flows on one QUIC connection, two connections after
handler replacement, four generations in one pool, and four generations split
between old and replacement handlers. All topologies use eight measured rounds
of 4096-byte traffic, a global four-exchange admission limit and a queue-inclusive
1000ms deadline. Recovery launches all 32 flows concurrently for four full-size
rounds. The loss profile continues every-50th-packet drops through recovery and
then stops drops for one more full-size round.

Only copied diagnostic workspaces change the generation rollover cap from 256
to eight associations. The eight-generation resource cap remains unchanged.
Both clients use the earlier diagnostic 2ms encrypted-packet pacer and Quinn time
threshold 2, packet threshold 3. The pacer is per endpoint, so multiple endpoints
can increase aggregate packet rate. This is a topology experiment, not an
equal-packet-rate policy comparison or a production tuning recommendation.

Replacement opens half the measured flows on the original handler, cancels a
separate setup after observing its Initial at a local blackhole, checks release
of that endpoint, drops the original handler, verifies a retained lease with a
4096-byte exchange, and opens the remaining half on a replacement handler.
Per-flow measured reply counts distinguish the old and replacement halves.
The configured instance-replacement unit test separately exercises config policy
selection and the actual instance handover requirement. The impairment fixture
does not drive the application configuration reload API.

Both peers are isolated instrumented sing-box snapshots using CUBIC: stock loss
thresholds (time 1.125, packet 3) and modified thresholds (time 2, packet 8).
They are not an unmodified-stock interoperability certification. See
[sources.json](sources.json) for pinned source revisions and private client
policies, [runs.json](runs.json) for exact commands and retained exits, and each
run directory for the raw native result and relay resource counters.

Single-connection packet/reply correlation is deliberately unavailable in this
matrix. Its association IDs and packet contexts cannot safely join concurrent
connections. Guards reject use of that correlator with the rollover manifest or
handler handover. No multi-connection loss-declaration latency or spurious-loss
claim is made. Relay connection counts and local socket counts verify topology;
native counters verify queued TUIC frames actually reached Quinn transmission.

40 cases retain 16 nonzero native exits: ten sustained-loss recovery cases,
five stock-policy combined no-loss cases, and one stock-policy reorder-only
repeat (255/256 replies). No-loss modified-policy traffic is 256/256 in all
15 cases. Percentiles describe timely exact replies and exclude timeouts.

| Peer/topology | QUIC connections | Combined replies /256 | Goodput KiB/s | p95 ms | Recovery rounds /32 |
| --- | ---: | ---: | ---: | ---: | --- |
| stock-cap256-steady | 1 | 124 | 62.4 | 933.2 | 11/0/0/0 |
| stock-cap256-handover | 2 | 159 | 82.6 | 962.0 | 27/25/24/22 |
| stock-cap8-steady | 4 | 190 | 99.3 | 940.6 | 32/32/32/32 |
| stock-cap8-handover | 4 | 186 | 97.4 | 926.4 | 32/32/32/32 |
| modified-cap256-steady | 1 | 256 | 164.7 | 750.1 | 32/32/32/32 |
| modified-cap256-handover | 2 | 256 | 180.8 | 688.0 | 32/32/32/32 |
| modified-cap8-steady | 4 | 256 | 193.4 | 637.5 | 32/32/32/32 |
| modified-cap8-handover | 4 | 256 | 198.1 | 628.3 | 32/32/32/32 |
| stock-cap8-handover-repeat | 4 | 187 | 96.9 | 962.7 | 32/32/32/32 |
| modified-cap8-handover-repeat | 4 | 256 | 195.5 | 632.1 | 32/32/32/32 |

| Peer/topology | Sustained-loss replies /256 | Recovery rounds /32 | After drops stop /32 |
| --- | ---: | --- | ---: |
| stock-cap256-steady | 107 | 13/0/0/0 | 0 |
| stock-cap256-handover | 100 | 28/27/27/27 | 26 |
| stock-cap8-steady | 116 | 26/26/27/26 | 32 |
| stock-cap8-handover | 126 | 28/27/28/28 | 32 |
| modified-cap256-steady | 167 | 29/27/27/27 | 32 |
| modified-cap256-handover | 182 | 28/26/27/26 | 32 |
| modified-cap8-steady | 137 | 27/27/27/28 | 32 |
| modified-cap8-handover | 138 | 27/26/26/27 | 32 |
| stock-cap8-handover-repeat | 114 | 26/27/27/27 | 32 |
| modified-cap8-handover-repeat | 152 | 26/26/27/26 | 32 |

Four generations restore all full-size no-loss recovery rounds under stock
policy, and all 32 replies after drops stop, including the handover repeat.
They do not fix measured deadlines: stock four-generation combined traffic
returns 190/256 in one pool and 186/187 after handover. The single stock
connection stops returning full-size recovery replies, while the two-connection
handover retains only partial recovery. A surviving small exchange alone
would conceal these limits.

With modified peer policy, combined goodput rises from 164.7 KiB/s on one
connection to 193.4 on four generations in one pool and 198.1/195.5 after
handover. Different aggregate pacing capacity, ACK traffic and drop positions
prevent an equal-rate resilience ranking. Sustained-loss measured replies
range from 137 to 182 across these topologies, with incomplete recovery while
drops remain active; all modified-policy cases return 32/32 after drops stop.

Per-flow evidence also exposes uneven admission outcomes. Stock four-generation
handover gets 123/63 old/new timely replies in the combined case and 115/72 on
repeat; sustained-loss counts are 99/27 and 97/17. Modified no-loss halves each
return 128/128, but modified sustained-loss halves return 100/38 and 96/56.
Tasks are submitted in flow order each round through a global admission gate;
these measurements do not isolate handler age from submission order or prove
a fair scheduler. Throughput alone is insufficient for policy approval.

All 40 raw audits pass topology, warmup, send-error, frame-transmission, resource
and local/remote association-release checks. All 24 handover cases confirm
cancelled-handshake endpoint release and a full-size old-lease exchange after
handler drop. These checks do not convert recorded traffic failures into passes.
See [metrics.json](metrics.json) and [metrics.csv](metrics.csv).

Both isolated release clients build. Thirty-one scoped tests pass: six TUIC
pool lifecycle tests, one configured instance-replacement test covering both
TUIC and Hysteria2 policy variants, five deadline tests and nineteen Python
tests. Formatting, Python compilation and CRLF-aware diff checks pass. Tests
and compilation finish before measured traffic; no full production Rust suite
or new Go unit-test/build pass is claimed. The reused peer binaries were built
in the preceding confirmed-loss experiment. Binary and snapshot hashes are
retained in the provenance manifest.

The graph generation remains 2026-10-08T21:29:56Z; modified/untracked transport
paths and excluded scripts/docs use exact source fallback after coverage checks.
Next: application config reload API under impairment, fair admission evidence,
remaining congestion mitigation, unmodified peers and WAN/platform/TUN gates.

Reproduce with the binaries recorded in the manifests:

```sh
python3 docs/benchmarks/tuic-generations-2026-10-11/reproduce.py /tmp/tuic-generation-repeat
```

To rebuild the isolated clients, use `scripts/bench/build_quinn_trace_probe.py`
with a fresh external `--output`, `--time-threshold 2 --packet-spacing-ms 2`
and `--pool-associations-per-generation 256` or `8`. Rebuild the isolated peers
with `scripts/bench/build_tuic_trace_peer.py` at the manifest thresholds.
Reproducer exit is nonzero if any matrix fails, including intentional-loss
recovery failures; failures are never rewritten into passing cases.

This loopback fixture does not establish WAN, path migration, privileged TUN,
other platforms or indefinite loss recovery. Dedicated UDP remains the default.
