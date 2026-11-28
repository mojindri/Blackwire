# Simulated network QUIC UDP validation

16 concurrent flows, eight rounds, fresh process per case; sing-box peer on loopback.
25ms delay each direction with alternating +/-5ms jitter. Loss profiles drop every
50th encrypted QUIC packet per direction during measured traffic only; setup and
recovery keep delay/jitter but disable intentional loss. No application UDP replay.
Reply deadline: 1000ms. Timeout failures are retained, including no-loss cases.

| Protocol | Mode | Profile | Bytes | Exact replies/sent | Packet p95 ms | Injected drops up/down | Exit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| tuic | dedicated | delay-jitter | 64 | 128/128 | 61.67 | 0/0 | 0 |
| tuic | dedicated | delay-jitter | 4096 | 128/128 | 109.15 | 0/0 | 0 |
| tuic | pooled | delay-jitter | 64 | 128/128 | 69.57 | 0/0 | 0 |
| tuic | pooled | delay-jitter | 4096 | 93/128 | 934.08 | 0/0 | 1 |
| tuic | dedicated | delay-jitter-loss | 64 | 122/128 | 67.19 | 5/6 | 0 |
| tuic | dedicated | delay-jitter-loss | 4096 | 109/128 | 117.26 | 13/16 | 0 |
| tuic | pooled | delay-jitter-loss | 64 | 124/128 | 64.06 | 3/3 | 0 |
| tuic | pooled | delay-jitter-loss | 4096 | 62/128 | 956.42 | 9/13 | 0 |
| hysteria2 | dedicated | delay-jitter | 64 | 128/128 | 70.55 | 0/0 | 0 |
| hysteria2 | dedicated | delay-jitter | 4096 | 128/128 | 69.11 | 0/0 | 0 |
| hysteria2 | pooled | delay-jitter | 64 | 128/128 | 66.56 | 0/0 | 0 |
| hysteria2 | pooled | delay-jitter | 4096 | 128/128 | 77.56 | 0/0 | 0 |
| hysteria2 | dedicated | delay-jitter-loss | 64 | 125/128 | 64.10 | 5/6 | 0 |
| hysteria2 | dedicated | delay-jitter-loss | 4096 | 111/128 | 92.50 | 13/15 | 0 |
| hysteria2 | pooled | delay-jitter-loss | 64 | 126/128 | 68.56 | 3/3 | 0 |
| hysteria2 | pooled | delay-jitter-loss | 4096 | 111/128 | 81.52 | 15/11 | 0 |

QUIC datagrams are unreliable and congestion-controlled; fragmented packets amplify losses.
See [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4).
Received counts include only exact replies before the deadline; percentiles exclude timeouts.
Injector counters do not detect kernel, peer, or transport drops. No-loss failures remain open findings.
Successful cases require warmup, continued traffic after loss, survivor traffic after
another flow drops, TUIC pooled dissociation and local socket cleanup. This fixture
does not establish real WAN, privileged TUN, path migration, or platform behavior.

Reproduce: build the release quic_udp_pool_probe, then run

```sh
python3 scripts/bench/quic_udp_impairment.py matrix --output /tmp/quic-impairment
```

### Findings and follow-up

All 16 main cases pass warmup, post-loss recovery of every flow, survivor traffic
and local endpoint cleanup. All pooled TUIC cases release the dissociated peer
upstream socket within two seconds. Injected-loss cases pass those lifecycle
gates while retaining measured UDP loss; an exit of zero does not mean zero loss.
There are no recorded relay queue/admission drops or socket errors. These counters
do not locate kernel/peer/transport drops.

Pooled TUIC's 16-flow, 4 KiB delay/jitter case fails the one-second traffic gate:
93/128 exact replies before the deadline, versus 128/128 in the dedicated case.
A separate [five-second diagnostic](longer-deadline/summary.md) still fails with
118/128 replies and a 1,149ms p95 among successful replies. Hysteria2 receives
128/128 in both delay-only modes/sizes and the five-second diagnostic. The runs
are single samples, not an estimate of repeatability or a located root cause.
Shared congestion, pacing, peer behavior and fragmentation expiry/drop telemetry
need investigation before drawing a causal conclusion or changing policy.

The dedicated default remains unchanged. A real WAN, migration/network-change
fixture, additional peer implementation and privileged platform TUN capture are
still required. This relay emulates delay/reordering/loss only, with no bandwidth
cap or system routing changes.
