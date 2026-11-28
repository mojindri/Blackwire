# Simulated network QUIC UDP validation

32 open flows, at most 4 concurrent measured exchanges, eight rounds; fresh process per case.
sing-box peer on loopback. Admission limits offered load; they do not pace individual fragments.
Admission wait shares the deadline: True.
Recovery: 4 rounds, 4096-byte payloads, full flow concurrency.
Handler handover: True; old/new halves share measured admission when enabled.
Application hot reload: True; submission order: reverse.
Upstream encrypted UDP spacing: 0ms per client, before jitter; downstream is unchanged.
TUIC peer congestion algorithm: cubic; client congestion policy unchanged.
Combined profiles use 25ms delay each direction with alternating +/-5ms jitter.
Delay-only disables jitter; reorder-only alternates 0/5ms forwarding delay.
Loss profiles drop every
50th encrypted QUIC packet per direction during measured traffic and recovery; a final full-concurrency round follows with drops disabled.
Setup has no intentional drops; delay/jitter continue. No application UDP replay.
Deadline: 1000ms; send and receive share one budget. Timeout failures are retained, including no-loss cases.

| Protocol | Mode | Profile | Bytes | Exact replies/sent | Packet p95 ms | Injected drops up/down | Exit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| tuic | pooled | delay-only | 4096 | 256/256 | 554.62 | 0/0 | 0 |
| tuic | pooled | reorder-only | 4096 | 256/256 | 270.83 | 0/0 | 0 |
| tuic | pooled | delay-jitter | 4096 | 213/256 | 958.83 | 0/0 | 1 |
| tuic | pooled | delay-jitter-loss | 4096 | 135/256 | 924.14 | 39/40 | 1 |

QUIC datagrams are unreliable and congestion-controlled; fragmented packets amplify losses.
See [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4).
Received counts include only exact replies before the deadline; percentiles exclude timeouts.
Injector counters do not detect kernel, peer, or transport drops. No-loss failures remain open findings.
Successful cases require warmup, continued traffic after loss, survivor traffic after
another flow drops, TUIC pooled dissociation and local socket cleanup. This fixture
does not establish real WAN, privileged TUN, path migration, or platform behavior.

Reproduce: build the release quic_udp_pool_probe, then run

```sh
python3 scripts/bench/quic_udp_impairment.py matrix --max-in-flight 4 --flows 32 --admission-deadline --sustained-loss --full-size-recovery --recovery-rounds 4 --handler-handover --application-reload --submission-order reverse --diagnostic --isolate --include-loss --output /tmp/quic-impairment
```
