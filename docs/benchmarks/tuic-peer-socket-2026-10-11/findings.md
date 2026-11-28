# TUIC encrypted peer socket pacing

**Verified socket pacing reduces observed spurious congestion cuts at 5ms, but
does not satisfy the deadline or sustained-loss recovery gate.** Neither tested
rate is promoted. Production transports, admission and dedicated defaults remain
unchanged; the broader mitigation task remains open.

## Isolated send path

`build_tuic_trace_peer.py --packet-spacing-ms 0|2|5` wraps the private peer's
`sconn.Write`, which handles the existing send queue and direct connection-close
writes. A per-connection mutex serializes normal writes. Each successful socket
write starts the next spacing interval; late scheduling cannot catch up with a
burst, and failed writes do not advance pacing. No new packet queue or worker is
added. The existing encrypted send queue remains eight entries; close retains its
drain contract and waits for those paced writes. Normal pacing includes ACK/control
and handshake datagrams. Path probes use `WriteTo`, bypass this pacing and receive
separate trace events; none occurred in these cases.

All three variants disable GSO and reject nonzero GSO sizes in the wrapper, so a
write cannot hide a segmented datagram burst. The 0ms peer is a matched tracing/
serialization/GSO-disabled control with stock loss policy, not unmodified stock
certification. TUIC fragment dequeue pacing is disabled in all three variants.
Source hashes confirm identical loss handlers, actual CUBIC sender and pacer
implementation; only the configured socket spacing differs. The normal send
queue and loss accounting are unchanged. Packet accounting still precedes the
socket wait, so this is not a scheduler-integrated congestion pacing design.

BW_SEND logs each socket attempt, completion, ciphertext hash, length, connection
identity and success. This instruments successful UDP write calls; it does not
provide hardware transmission timestamps. Raw relay arrival/drop events establish
that the ciphertext reached the next hop. `--relay-trace` retains these events for
multiple connections without invoking the single-connection association parser.

## Workload and results

Twenty sequential cases compare one fresh 0ms control and two repeats each at
2ms and 5ms. Each uses 32 flows, four private cap-eight generations, real routing
reload and rotating submission, eight 4096-byte rounds and at most four measured
exchanges. Admission, send and receive share a strict 1000ms budget. The reused
client retains diagnostic 2ms socket pacing and time threshold two. Each profile
starts in a fresh process. Delay-only is 25ms per direction, reorder-only alternates
0/5ms and combined alternates 20/30ms. The loss profile drops every 50th encrypted
packet per direction during measurement and four full-concurrency 4096-byte recovery
rounds. A final 32-flow round stops deliberate drops. Reload/setup precede drops.

| Peer socket spacing | Combined timely /256 | Combined KiB/s | Loss timely /256 | Recovery during loss, four rounds /32 |
| --- | ---: | ---: | ---: | --- |
| 0ms control | 231 | 123.3 | 117 | 29 / 28 / 27 / 27 |
| 2ms | 212 | 113.5 | 141 | 26 / 26 / 26 / 28 |
| 2ms repeat | 213 | 114.2 | 147 | 30 / 30 / 27 / 26 |
| 5ms | 250 | 134.0 | 142 | 25 / 28 / 28 / 25 |
| 5ms repeat | 248 | 128.6 | 127 | 28 / 27 / 28 / 27 |

All ten delay/reorder controls return 256/256 measured and 128/128 recovery
replies. All five combined no-loss cases recover 128/128 afterward. All five
sustained-loss cases recover 32/32 after drops stop, while recovery during drops
remains incomplete. Ten native failure exits are retained. The 5ms repeat's loss
case also misses its prepared-route full-size checkpoint before deliberate loss
is armed; that checkpoint passes 19/20 overall. Every old-lease full-size checkpoint,
warmup, cancelled setup and local/remote socket cleanup passes.

Delay-only goodput falls from 215.7KiB/s control to 202.4/200.5 at 2ms and
147.0/150.4 at 5ms. Reorder-only falls from 463.8 to 411.1/426.2 and 214.0/218.4.
Stronger spacing has a measurable offered-load cost in these samples. Small
loopback runs and logging/scheduling effects do not establish a statistically
general regression estimate. Goodput counts timely reply bytes over measured
wall time including timeouts; latency percentiles exclude failures.

## Ciphertext, cadence and loss accounting

All twenty cases have exactly four normal socket identities. All **49,547**
successful peer writes match relay reception by exact ciphertext hash; there are
zero unmatched downstream datagrams, failed socket writes or probe bypasses.
Minimum normal attempt gaps are 2.008–2.019ms across the 2ms cases and
5.014–5.020ms across the 5ms cases. No catch-up burst bypasses the configured
normal write interval. Relay reception is separately logged; user-space receive
batching is not a hardware send-cadence measurement.

Combined no-loss actual CUBIC window cuts are 171 control, 125/129 at 2ms and
54/55 at 5ms. Joining later observed spurious-loss events by handler, shared
application packet space and packet number identifies 145, 116/114 and 50/53
spurious cuts respectively. Counts include setup, measurement and recovery and
are finite observed evidence, not exhaustive loss classification. Thus 5ms reduces
observed spurious cuts and improves timely replies in these samples, yet does
not eliminate either failure.

The audit exactly matches 2,414 of 2,422 eligible ordinary loss declarations to
unique ciphertext writes. Eight remain unmatched and are excluded from timing
claims. None of the matched losses is declared before its socket attempt. This
does not support blaming the observed failures on a loss declaration while a
packet still waits for its first socket attempt. Packing-to-write p95 in combined
cases grows from 0.27ms control to 7.86/8.17ms at 2ms and 49.32/49.47ms at 5ms;
the largest sample across all cases is 92.06ms. Socket pacing adds queue delay
and can affect RTT/loss timing because accounting precedes emission. These
measurements do not establish that accounting change as the cause of a failure.

`metrics.json`, `socket-metrics.json`, raw peer logs and relay traces retain the
evidence. Twenty topology/reload/admission audits and twenty socket/ciphertext
audits pass. Strict-budget timing, per-round/per-flow counts, transmitted client
frames, resource bounds and failed exits remain independently checked. No
association-ID matching across multiple connections is used.

## Validation and reproduction

All three private release peers build with pinned sing-box 1.13.13, sing-quic
0.6.1 and quic-go 0.59.0-sing-box-mod.4. Three focused Go tests pass under the
race detector: concurrent write spacing/late wake, failed-write/GSO behavior and
bounded queue close/drain. Twenty-one relay/timeline tests and three ciphertext
audit tests pass: exact handler/space/ciphertext joining, ambiguous ciphertext
exclusion and rejection of impossible cadence/timing. Python compilation, Go
template formatting and CRLF-aware diff checks pass. Builds/tests do not overlap
measured traffic. The client binary is reused; no new Rust or full production
suite pass is claimed. Source reads supplement confirmed graph generation
2026-10-08, which excludes the diagnostic scripts/docs and external peer trees.

```sh
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/new-tuic-socket-peer --packet-spacing-ms 5
```

`sources.json` records manifests and source/binary hashes. `runs.json` records
all matrix commands and unchanged failing exits. `reproduce.py NEW_OUTPUT_DIRECTORY`
uses recorded binaries; update their paths when rebuilding. It retains peer files
with `QUIC_PROBE_KEEP_PEER=1`, and commands include `--relay-trace`. Copy analysis
scripts beside new results, then run `analyze.py` and `capture_peer.py` to preserve
raw logs and regenerate audits.

Next, evaluate pacing integrated with QUIC send scheduling/accounting and stricter
application admission under the same budget, rather than promoting this socket
delay. Structural/database revision handover during active loss, unmodified peer
certification, WAN/path migration and privileged TUN validation remain open.
