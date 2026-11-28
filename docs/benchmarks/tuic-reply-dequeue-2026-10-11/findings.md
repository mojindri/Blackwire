# Bounded peer reply dequeue pacing

**Reject 2ms and 5ms DATAGRAM dequeue spacing as a complete TUIC mitigation.**
Neither clears combined-jitter deadlines or full-size recovery during sustained
loss. Production transports, loss thresholds and dedicated-connection defaults
remain unchanged; the broader mitigation gate stays open.

## Private implementation

The diagnostic peer builder adds `--reply-spacing-ms 0|2|5`. Only private quic-go
copies change. Each existing per-connection DATAGRAM queue retains its 32-frame
bound. `Peek` withholds the next frame until the preceding successful `Pop` plus
the selected interval, with one timer per queue to wake the connection. Late
wakes start the next interval from the current dequeue, preventing catch-up
bursts. Closing stops the timer and releases blocked queue writers through the
existing close channel. No application replay or additional frame queue is added.
ACK/control traffic and stock CUBIC loss thresholds remain unchanged. This paces
frame dequeue, **not kernel ciphertext transmission**; congestion can still hold
packed packets. It is a peer experiment, not a client rollout feature.

All peers use pinned sing-box 1.13.13, sing-quic 0.6.1 and quic-go
0.59.0-sing-box-mod.4. Source hashes confirm identical ACK/loss handler and actual
CUBIC sender files between stock, 2ms and 5ms builds. The 5ms build additionally
logs queue pointers/timestamps; the 2ms build predates that logging-only addition.
`sources.json` retains manifests and binary/source hashes.

## Workload and results

Twenty sequential cases compare one fresh stock baseline and two repeats of each
candidate. Each case uses 32 flows across four private cap-eight generations,
real routing-only reload, rotating submission, at most four measured exchanges,
eight 4096-byte rounds and a 1000ms queue-inclusive send/receive deadline. The
client keeps its existing diagnostic 2ms encrypted socket pacing and time
threshold two. Recovery uses four rounds of 32 concurrent 4096-byte exchanges.
Every 50th encrypted packet per direction is deliberately dropped in the loss
profile, including recovery; a final recovery round disables deliberate drops.
Delay-only is 25ms per direction, reorder-only alternates 0/5ms and combined
alternates 20/30ms. Reload/setup precede deliberate loss.

| Peer | Combined timely /256 | Combined KiB/s | Loss timely /256 | Recovery during loss, four rounds /32 |
| --- | ---: | ---: | ---: | --- |
| stock | 199 | 104.5 | 136 | 28 / 27 / 27 / 28 |
| dequeue 2ms | 220 | 117.6 | 152 | 27 / 27 / 26 / 28 |
| dequeue 2ms repeat | 221 | 117.6 | 136 | 26 / 27 / 26 / 27 |
| dequeue 5ms | 221 | 118.6 | 138 | 27 / 27 / 28 / 28 |
| dequeue 5ms repeat | 211 | 113.0 | 159 | 27 / 29 / 25 / 26 |

All ten delay/reorder controls return 256/256 measured and 128/128 recovery
replies. All five combined no-loss cases also recover 128/128 afterward. All five
loss cases recover 32/32 after intentional drops stop, while partial recovery
during drops remains a failed exit. Ten native failures are retained. The 5ms
repeat's combined case additionally misses its prepared-route 4096-byte reply
checkpoint before deliberate loss; that checkpoint is 19/20 overall. Every old
lease checkpoint, warmup, cancelled setup and local/remote socket cleanup passes.

Stronger pacing imposes a throughput cost without satisfying the deadline:
delay-only wall goodput falls from 219.4KiB/s stock to 205.0/203.6 at 2ms and
174.5/170.6 at 5ms. Reorder-only falls from 486.9 to 434.9/456.3 and 291.9/308.7.
These small loopback samples show a tradeoff, not a statistically established
regression estimate. Goodput counts timely reply bytes over total measured wall
time, including timeouts; latency percentiles omit failures.

## Cadence and congestion evidence

Raw peer logs are retained for all eight 5ms cases. Queue-specific audits find
exactly four queues and minimum dequeue intervals of 5.002–5.008ms. Combined
no-loss still records 111/119 actual CUBIC window reductions, of which 100/102
join later observed spurious-loss events by handler, packet space and packet
number. Those counts include setup, measured traffic and recovery. They are
finite observed counts, not complete loss classification. Thus the candidate
does apply spacing, yet congestion reductions and missed deadlines remain.
Packing/dequeue timestamps do not establish physical send cadence. No multi-
connection association-ID correlation or single-connection reply parser is used.

Twenty topology/reload/admission audits verify routing evidence, active admission
at most four, per-flow/per-round counts, queue-inclusive reply deadlines, accepted
versus transmitted client frames, resource bounds and retained failure exits.
Eight independent cadence audits pass. `metrics.json`, `peer-metrics.json`, raw
results and peer logs preserve the underlying evidence.

## Validation and reproduction

Both private release peers build. Three focused Go pacing tests pass under the
race detector: timer wake/close cleanup, bounded blocked-writer cancellation and
late-wake spacing. Twenty Python relay/timeline tests pass. Python compilation,
Go template formatting and CRLF-aware diff checks pass. Builds/tests do not overlap
measured traffic. The existing isolated client binary is reused; no new Rust or
full production test-suite pass is claimed. Graph generation 2026-10-08 is
confirmed; scripts/docs are excluded, so source reads supplement graph evidence.

Build a candidate with:

```sh
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/new-tuic-reply-peer --reply-spacing-ms 5
```

`runs.json` records all exact matrix commands and unchanged failing exits.
`reproduce.py NEW_OUTPUT_DIRECTORY` reruns them using the recorded binaries;
update binary paths when rebuilding. Retained-peer groups set
`QUIC_PROBE_KEEP_PEER=1`. Copy the analysis scripts beside new results and run
`analyze.py` and `capture_peer.py` to regenerate audits and preserve raw logs.

Next, test pacing closer to encrypted peer transmission and compare it with
application admission under the same strict budget. Queue dequeue spacing is
rejected as sufficient. Structural/database handover during active loss,
unmodified peers, WAN/path migration and privileged TUN validation remain open.
