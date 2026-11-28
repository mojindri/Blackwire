# TUIC application routing reload and admission order

This fixture uses `Instance::from_config`, `Dispatcher::prepare_udp_route` and
the actual `ReloadState::apply` API. It configures two TUIC outbounds, opens the
old cohort, rejects a rule targeting an unknown outbound, checks that routing
still selects the old outbound, then applies a routing-only update targeting
the new outbound. The update correctly requires no instance handover. A route
selected before reload opens afterward and still carries full-size traffic on
the old outbound. Fresh routes select the new outbound.

Both old and new cohorts contain 16 flows. One old lease is replaced with the
prepared route so the extra probe does not create an idle fifth generation.
Only the copied diagnostic pool lowers the generation association cap from
256 to eight. Four physical QUIC connections remain live. The old instance and
both outbound handlers stay live during hot reload, as they do in the application
hot-reload path. This differs from the earlier handler-destruction fixture.

Eight measured rounds use 4096-byte payloads, a global four-exchange admission
limit and a 1000ms deadline including admission, send and receive. Recovery
launches all 32 flows concurrently for four full-size rounds. Intentional-loss
profiles keep every-50th-packet drops active through recovery, then stop drops
for one more full-size round. No application UDP replay is added.

The three submission orders are forward, reverse and rotating, with a rotating
repeat for each peer policy. Rotation starts each four-flow group first once
over eight rounds, balancing intended positions between old and new cohorts.
Tokio task polling and actual permit acquisition can differ from submission;
the artifacts retain client admission timestamps and per-round/per-flow exact
reply counts. The semaphore is an experimental offered-load control in the
probe. This experiment does not add a production scheduler or establish
production admission fairness.

The reply distribution index in the metrics is `(sum replies)^2 / (32 * sum
squared per-flow replies)`. One means equal counts across flows; it does not
prove equal latency or queue fairness. Timely reply counts and acquired permits
are distinct: an acquired permit can expire before sending. Trace timestamps
are wall-clock observations; native deadlines use `Instant`. The trace audit
allows 5ms logging tolerance while native pass/failure semantics remain 1000ms.

The impairment relay delays and reorders setup, including the reload itself.
Deliberate loss starts after reload and warmup, so this matrix does not apply
config revisions during active deliberate loss. A separate deterministic native
peer test holds a confirmed received UDP response across reload, then releases
it and checks both the old lease and the newly routed connection. Its payload
is small; full-size recovery is covered by the matrix.

The client uses the earlier isolated 2ms per-endpoint encrypted-packet pacer and
Quinn time threshold 2, packet threshold 3. Peers are reused instrumented
sing-box snapshots with CUBIC: stock loss policy (time 1.125, packet 3) and
modified policy (time 2, packet 8). They are not unmodified-stock certification.
Four paced endpoints increase aggregate packet capacity. There is no
multi-connection packet/reply congestion or loss-declaration correlation here.

All 32 route-selection/resource/admission audits pass. Twelve native exits
remain nonzero: four stock-policy combined no-loss measurements and all eight
sustained-loss recovery cases. All 16 delay-only/reorder-only controls return
256/256 measured replies and all 128 recovery replies. Modified policy returns
256/256 in all 12 no-loss cases. Production policies/defaults remain unchanged.

| Peer/order | Combined replies old/new (each /128) | Total /256 | First four admissions old/new (total 32) | Reply index | Goodput KiB/s |
| --- | --- | ---: | --- | ---: | ---: |
| stock-forward | 99/113 | 212 | 31/1 | 0.970 | 110.6 |
| stock-reverse | 106/107 | 213 | 3/29 | 0.987 | 113.1 |
| stock-rotate | 115/110 | 225 | 16/16 | 0.982 | 118.9 |
| stock-rotate-repeat | 105/105 | 210 | 16/16 | 0.983 | 111.4 |
| modified-forward | 128/128 | 256 | 30/2 | 1.000 | 201.7 |
| modified-reverse | 128/128 | 256 | 4/28 | 1.000 | 194.1 |
| modified-rotate | 128/128 | 256 | 18/14 | 1.000 | 194.4 |
| modified-rotate-repeat | 128/128 | 256 | 16/16 | 1.000 | 194.5 |

| Peer/order | Sustained-loss replies old/new | Recovery rounds /32 | After drops stop /32 |
| --- | --- | --- | ---: |
| stock-forward | 80/45 | 27/27/27/27 | 32 |
| stock-reverse | 69/66 | 28/28/27/27 | 32 |
| stock-rotate | 79/62 | 27/26/28/28 | 32 |
| stock-rotate-repeat | 65/62 | 28/27/27/27 | 32 |
| modified-forward | 85/82 | 27/25/27/26 | 32 |
| modified-reverse | 73/77 | 28/26/27/28 | 32 |
| modified-rotate | 76/70 | 28/26/28/28 | 32 |
| modified-rotate-repeat | 73/85 | 27/26/27/28 | 32 |

Forward/reverse submission changes early permit access: stock combined first
admissions are 31/1 old/new forward and 3/29 reverse. Rotation gets 16/16 in
both stock combined runs, with timely replies 115/110 and 105/105. It still
misses deadlines (225/210 of 256); its reply index remains about 0.982–0.983.
Forward stock no-loss replies actually favor the new cohort despite old-first
admission. The earlier old/new imbalance therefore cannot be attributed solely
to handler age or submission order. Network/congestion outcomes remain material.

Under deliberate loss, stock forward replies are 80/45, reverse 69/66, and
rotation 79/62 and 65/62. Modified replies are 85/82, 73/77, 76/70 and 73/85.
Rotation does not guarantee exact permit symmetry under concurrent task polling
or equal reply outcomes. Different encrypted packet counts/drop positions also
prevent equal-loss-rate policy ranking. All eight cases return 32/32 after drops
stop, but each retains partial recovery while drops are active.

Two full-size prepared-route checkpoints time out before intentional drops are
armed: stock reverse/loss-profile and modified rotating-repeat/loss-profile.
Both still select the old route, pass the subsequent small warmup and old-lease
full-size checkpoint, and retain full post-loss recovery. The prepared-route
4096-byte checkpoint passes in 30/32 cases, not all cases. Its failure stays
in the native exit and metrics; route-selection success is not a throughput pass.

All cases verify four physical connections, cancelled-setup endpoint release,
old-lease full-size checkpoint, local and remote association release, zero warmup
or send errors, and zero relay queue/socket/resource gaps. Native TUIC wire frame
counts equal transmitted Quinn frames. Admission traces match all 8192 measured
request results and never show more than four active admitted exchanges. Permit
acquisition and admission expiry may overlap for a request acquired at its
deadline; they must not be summed as disjoint outcomes. Raw per-round counts,
queue expiry, acquisition order and reply distribution remain available in
[metrics.json](metrics.json), [metrics.csv](metrics.csv) and extracted traces.

Twenty-nine scoped tests pass: seven example tests (reload rejection/prepared
context, balanced rotation and five deadline checks), two core native-peer
tests (in-flight routing reload and existing configured handover/policy variants)
and twenty Python checks. The new native test confirms the old packet has reached
the peer, holds its reply until after routing reload, then verifies the old reply,
a separate newly routed connection, and another old-lease exchange. The test
fixture uses the supported exact-domain rule syntax. The isolated release client,
formatting, Python compilation and CRLF-aware diff checks pass. Compilation/tests
finish before or after measured traffic, never during it. No full production
Rust suite or new Go build/unit-test pass is claimed; peer binaries are reused.

Graph evidence uses project Blackwire, generation 2026-10-08T21:29:56Z, with
exact source checks for the reload/dispatcher boundary and fallback for new
example and test sources and excluded script and documentation directories. No exhaustive graph completeness
claim is made. Next: remaining congestion/timing mitigation and a production
scheduling decision; structural/database reload under active loss, unmodified
peers and WAN/platform/TUN gates remain open.

See [sources.json](sources.json), [runs.json](runs.json), the raw results in each
run directory, and the extracted `admission-*.jsonl` traces. Reproduce using
the recorded external binaries:

```sh
python3 docs/benchmarks/tuic-reload-admission-2026-10-11/reproduce.py /tmp/tuic-reload-repeat
```

To rebuild the client, use `scripts/bench/build_quinn_trace_probe.py` with a fresh
external `--output`, `--application-reload --time-threshold 2 --packet-spacing-ms 2
--pool-associations-per-generation 8`. Failure exits remain nonzero, including
intentional-loss recovery misses. Production transport and defaults are unchanged.

Database revision reconciliation, structural prepared instance handover under
impairment, auth reload, WAN, path migration and privileged TUN/platform behavior
are outside this bounded routing experiment.
