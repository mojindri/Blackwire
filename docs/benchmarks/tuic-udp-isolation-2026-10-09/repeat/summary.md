# Simulated network QUIC UDP validation

16 concurrent flows, eight rounds, fresh process per case; sing-box peer on loopback.
Combined profiles use 25ms delay each direction with alternating +/-5ms jitter.
Delay-only disables jitter; reorder-only alternates 0/5ms forwarding delay.
Loss profiles drop every
50th encrypted QUIC packet per direction during measured traffic only; setup and
recovery keep delay/jitter but disable intentional loss. No application UDP replay.
Reply deadline: 1000ms. Timeout failures are retained, including no-loss cases.

| Protocol | Mode | Profile | Bytes | Exact replies/sent | Packet p95 ms | Injected drops up/down | Exit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| tuic | dedicated | delay-only | 4096 | 128/128 | 72.19 | 0/0 | 0 |
| tuic | pooled | delay-only | 4096 | 128/128 | 166.21 | 0/0 | 0 |
| tuic | dedicated | reorder-only | 4096 | 128/128 | 16.17 | 0/0 | 0 |
| tuic | pooled | reorder-only | 4096 | 99/128 | 159.07 | 0/0 | 1 |
| tuic | dedicated | delay-jitter | 4096 | 128/128 | 107.07 | 0/0 | 0 |
| tuic | pooled | delay-jitter | 4096 | 106/128 | 930.53 | 0/0 | 1 |

QUIC datagrams are unreliable and congestion-controlled; fragmented packets amplify losses.
See [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4).
Received counts include only exact replies before the deadline; percentiles exclude timeouts.
Injector counters do not detect kernel, peer, or transport drops. No-loss failures remain open findings.
Successful cases require warmup, continued traffic after loss, survivor traffic after
another flow drops, TUIC pooled dissociation and local socket cleanup. This fixture
does not establish real WAN, privileged TUN, path migration, or platform behavior.

Reproduce: build the release quic_udp_pool_probe, then run

```sh
python3 scripts/bench/quic_udp_impairment.py matrix --isolate --output /tmp/quic-impairment
```
