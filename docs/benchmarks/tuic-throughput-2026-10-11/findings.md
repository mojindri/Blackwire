# TUIC throughput and flow-count sweep

Modified peer thresholds with 2ms encrypted-packet spacing pass all no-loss
cases at 4, 16 and 32 flows, including a 32-flow repeat. Combined timely workload
throughput reaches about 163KiB/s at 16 flows and 162/171KiB/s at 32; latency
increases substantially rather than throughput doubling. Faster 1ms spacing
loses reordered requests with both peer policies. Stock loss thresholds suffer
severe reply backlog and fail recovery at 32 flows, confirmed on repeat.
Production transport and defaults remain unchanged.

## Fixture and limits

There are 48 core cases plus eight repeated 32-flow/2ms cases: 56 total.
Each uses one fresh pooled TUIC connection, 4/16/32 flows, eight rounds per flow,
4096-byte requests and a strict 1000ms total send/receive budget. Measured admission
and recovery both allow full flow concurrency. No fragment pacing, small queue,
relay spacing or application replay. The runner now accepts --flows (2..256),
automatically sets admission to the flow count, and rejects admission above it.
The default remains 16 flows and eight rounds. Explicit --max-in-flight continues
to support separately bounded admission.

Both clients use private Quinn 0.11.14, time threshold two and packet threshold
three; encrypted socket pacing is 1ms or 2ms. The same isolated builder creates
the new 1ms client. Both peers use pinned sing-box 1.13.13, sing-quic 0.6.1 and
quic-go v0.59.0-sing-box-mod.4 with CUBIC. Labels mean:

- stock: original peer time threshold 9/8 and packet threshold three.
- modified: peer time threshold two and packet threshold eight.

Both peers are instrumented copies, and both clients use modified policy.
“Stock” describes peer loss thresholds, not an unmodified-binary compatibility
certification. Hashes, pinned sources and selected policies are in sources.json.
Cases run sequentially without concurrent compilation or benchmarks. Core order
is ascending flows, then 2ms/1ms, then stock/modified; repeats follow. This is an
instrumented local workload sweep, not a randomized study or real WAN benchmark.

Delay-only is 25ms each direction; reorder-only alternates 0/5ms; combined
alternates 20/30ms. The loss profile drops every 50th encrypted packet per direction
only during measured traffic. Setup/recovery disable deliberate drops but retain
delay/reordering. Requests increase from 32 to 128 to 256 per case.

Timely KiB/s counts exact replies before deadline divided by measured traffic
wall time, including round waits and timeouts. This is closed-loop round workload
goodput, not saturated link capacity or an open-loop arrival-rate benchmark.
Latency percentiles exclude failed requests. Drops and failed exits remain in raw
results. Full per-case metrics are in metrics.csv and metrics.json.

## Results

All delay-only cases deliver every request. Other timely counts stay explicit.

| Run | Delay-only KiB/s | Reorder timely | Reorder KiB/s | Combined timely | Combined KiB/s | Intentional-loss timely |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| stock-packet2-flows4 | 133.9 | 32/32 | 251.0 | 32/32 | 70.9 | 28/32 |
| modified-packet2-flows4 | 135.1 | 32/32 | 263.9 | 32/32 | 123.1 | 29/32 |
| stock-packet1-flows4 | 161.2 | 27/32 | 25.6 | 32/32 | 71.1 | 29/32 |
| modified-packet1-flows4 | 159.6 | 28/32 | 26.7 | 32/32 | 88.4 | 27/32 |
| stock-packet2-flows16 | 232.2 | 128/128 | 293.9 | 112/128 | 63.7 | 93/128 |
| modified-packet2-flows16 | 226.2 | 128/128 | 291.1 | 128/128 | 163.1 | 106/128 |
| stock-packet1-flows16 | 315.8 | 108/128 | 53.8 | 123/128 | 68.4 | 106/128 |
| modified-packet1-flows16 | 323.6 | 104/128 | 57.7 | 128/128 | 113.0 | 107/128 |
| stock-packet2-flows32 | 259.3 | 256/256 | 297.9 | 44/256 | 21.8 | 41/256 |
| modified-packet2-flows32 | 255.8 | 256/256 | 291.5 | 256/256 | 162.5 | 213/256 |
| stock-packet1-flows32 | 411.8 | 214/256 | 106.0 | 31/256 | 15.4 | 31/256 |
| modified-packet1-flows32 | 386.8 | 201/256 | 99.8 | 243/256 | 128.9 | 151/256 |
| stock-packet2-flows32-repeat | 269.1 | 256/256 | 310.5 | 27/256 | 13.4 | 40/256 |
| modified-packet2-flows32-repeat | 271.5 | 256/256 | 310.1 | 256/256 | 171.4 | 194/256 |

Twelve of 42 no-loss cases miss replies. All six 1ms reorder-only cases fail,
with 4–61 first-arrival packets discarded below retained peer packet-number
history (171 total). At 16 flows, modified-policy reorder throughput falls from
291KiB/s with 2ms spacing to 58KiB/s with 1ms. A faster fixed limiter therefore
does not establish a safer or faster workload policy. The larger peer loss
threshold does not prevent this receive-history discard mechanism.

At 2ms with modified thresholds, combined throughput rises from 123KiB/s at four
flows to 163KiB/s at 16, then 162/171KiB/s at 32. Timely latency p95 rises from
138ms to 425ms to 792/766ms. Reorder-only throughput similarly levels near
291–310KiB/s, while p95 roughly doubles from 216ms to 422/401ms. These results
show workload saturation in this fixture; they do not locate a universal capacity
limit. The theoretical socket limits are 1000/500 encrypted datagrams per second,
including ACK/control traffic, and timer scheduling can reduce achieved rates.

## Stock-threshold reply backlog and recovery failure

At 32 flows and 2ms, stock combined delivery is 44/256 and 27/256 on repeat.
All 256 measured requests reach the peer in both no-loss cases, with no incomplete
fragment sets or receive-history drops. Reply creation-to-packing p95 is
3593/3523ms, beyond the 1000ms deadline. In the first run, accepted peer frames
still awaiting packing number 32 at observation end; 136 failed requests have
their final reply packed after deadline. This supports a reply backlog finding,
not missing upstream fragment delivery or proof of permanent connection failure.

Both no-loss and intentional-loss stock/2ms/32-flow cases miss all 32 recovery
replies and the survivor deadline, in both runs. Stock/1ms/32 flows also misses
all recovery replies in combined cases; reorder-only misses three recovery
replies. Seven of 56 cases fail recovery gates. The failure persists through
this fixture's recovery interval after intentional loss is disabled; no claim
about indefinite failure or sustained-loss recovery is made.

All modified-policy cases pass recovery and survivor checks, including cases
with measured traffic loss. Intentional-loss delivery at modified/2ms/32 flows
is 213/256 and 194/256. Different packet production/drop positions prevent an
equal-resilience claim. Successful loss-case exits mean recovery/lifecycle pass,
not lossless UDP delivery. Negative stock recovery exits are preserved.

## Integrity and validation

All 56 cases pass warmup, association release and local socket cleanup, with no
client send errors, client accepted/transmitted frame gaps, peer inbound DATAGRAM
queue drops or relay resource/trace errors. This does not assert that every peer
reply was packed or read. Ciphertext matches account for all upstream relay
arrivals; unmatched socket sends equal deliberate upstream drops. Observed socket
spacing respects each configured rate. metrics.json retains every failed recovery
or survivor gate separately from these integrity checks.

The new isolated release client builds with unchanged dependency versions.
Fourteen Python relay/timeline tests pass. CLI checks reject too few/many flows
and admission above the flow count before creating output. All 56 cases confirm
actual flow/admission/request counts and recorded deadline semantics. Python
compilation and CRLF-aware diff checks pass. No full production Rust suite rerun
is claimed. Graph generation is 2026-10-08T21:29:56Z, with scripts/docs excluded
and example freshness untracked; exact source fallback is used.

## Reproduction and remaining gates

Build clients using scripts/bench/build_quinn_trace_probe.py with time-threshold
2 and packet-spacing-ms 1 or 2. Build peers using
scripts/bench/build_tuic_trace_peer.py with defaults (stock thresholds), or
time-threshold 2 and packet-threshold 8 (modified). Recorded binary paths and
commands are in runs.json. reproduce.py reruns the sequential sweep into a new
directory; replace its recorded temporary binary paths if rebuilding elsewhere.
analyze.py extracts metrics from runs.json and reports failed gates without
suppressing them.

```sh
python3 docs/benchmarks/tuic-throughput-2026-10-11/reproduce.py /tmp/tuic-throughput-new
```

The throughput experiment is complete; general mitigation and default-policy
gates stay open. Next: test bounded admission and backlog recovery with stock
peer thresholds at 32 flows, preserving full-concurrency recovery. Individually
matched genuine-loss detection latency, sustained loss, multiple pooled
connections, unmodified peer binaries and WAN/platform validation remain open.
