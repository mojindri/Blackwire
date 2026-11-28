# Simulated network QUIC UDP validation

16 concurrent flows, eight rounds, fresh process per case; sing-box peer on loopback.
25ms delay each direction with alternating +/-5ms jitter. Loss profiles drop every
50th encrypted QUIC packet per direction during measured traffic only; setup and
recovery keep delay/jitter but disable intentional loss. No application UDP replay.
Reply deadline: 5000ms. Timeout failures are retained, including no-loss cases.

| Protocol | Mode | Profile | Bytes | Exact replies/sent | Packet p95 ms | Injected drops up/down | Exit |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| tuic | pooled | delay-jitter | 4096 | 118/128 | 1149.07 | 0/0 | 1 |
| hysteria2 | pooled | delay-jitter | 4096 | 128/128 | 80.14 | 0/0 | 0 |

QUIC datagrams are unreliable and congestion-controlled; fragmented packets amplify losses.
See [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4).
Received counts include only exact replies before the deadline; percentiles exclude timeouts.
Injector counters do not detect kernel, peer, or transport drops. No-loss failures remain open findings.
Successful cases require warmup, continued traffic after loss, survivor traffic after
another flow drops, TUIC pooled dissociation and local socket cleanup. This fixture
does not establish real WAN, privileged TUN, path migration, or platform behavior.

Reproduce: build the release quic_udp_pool_probe, then run

```sh
python3 scripts/bench/quic_udp_impairment.py matrix --reply-timeout-ms 5000 --diagnostic --output /tmp/quic-impairment
```
