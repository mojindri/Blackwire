# TUIC fragmentation under reordering: isolation results

Two fresh-process comparisons, sing-box 1.13.13, 16 flows, eight rounds, 4,096-byte packets and a one-second reply deadline. No intentional loss. Delay-only uses 25ms each direction; reorder-only alternates 0/5ms; combined uses 20/30ms.

| Run | Mode | Profile | Replies by deadline | Complete requests observed upstream | Quinn reported lost packets | Recovery misses | p95 ms |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| first | dedicated | delay-only | 128/128 | 128/128 | n/a | 0 | 63.85 |
| first | pooled | delay-only | 128/128 | 128/128 | 0 | 0 | 165.37 |
| first | dedicated | reorder-only | 128/128 | 128/128 | n/a | 0 | 16.69 |
| first | pooled | reorder-only | 96/128 | 96/128 | 167 | 2 | 153.57 |
| first | dedicated | delay-jitter | 128/128 | 128/128 | n/a | 0 | 82.30 |
| first | pooled | delay-jitter | 77/128 | 117/128 | 67 | 0 | 983.44 |
| repeat | dedicated | delay-only | 128/128 | 128/128 | n/a | 0 | 72.19 |
| repeat | pooled | delay-only | 128/128 | 128/128 | 0 | 0 | 166.21 |
| repeat | dedicated | reorder-only | 128/128 | 128/128 | n/a | 0 | 16.17 |
| repeat | pooled | reorder-only | 99/128 | 99/128 | 155 | 0 | 159.07 |
| repeat | dedicated | delay-jitter | 128/128 | 128/128 | n/a | 0 | 107.07 |
| repeat | pooled | delay-jitter | 106/128 | 128/128 | 73 | 0 | 930.53 |

Delay alone passes in both modes in both runs. Reordering reproduces missing complete requests/replies for pooled TUIC, while dedicated mode receives all 128 replies in each case. In the pooled reorder-only cases, only 96 and 99 unique requests reach the echo server before cleanup, matching reply counts. This narrows those samples to request-path incompleteness. Combined cases also include late replies: upstream request observations exceed replies received before the deadline.

No local pooled decode, fragment-validation, reply-queue or fragment-expiry drops were recorded. Warmups, survivor traffic, local socket cleanup and pooled remote dissociation pass in all 12 cases. One pooled reorder-only run misses two recovery replies; the repeat recovers every flow. Reordering remains enabled during recovery, so this is not a recovery check on a clean network. The relay records no intentional/resource drops or socket errors; these counters do not observe kernel or peer drops. Final-generation control-send failures are separate from measured UDP send failures (zero); the early dissociation check passes.

Quinn loss statistics are packet-level loss-detector reports, not exact UDP-message loss counts. Reordering can cause suspected loss and congestion changes; congestion may delay or drop datagrams under [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4). The observations narrow the next investigation to transport/peer request delivery and shared congestion, but do not locate which component loses fragments. Two samples are not a general performance guarantee.

Next: instrument the peer's QUIC receive/defragmentation path and compare Quinn send pacing/congestion and flow admission before selecting a mitigation. No retry, protocol or default change was made. Dedicated remains the default.

Reproduce:

```sh
cargo build -p blackwire-transport --example quic_udp_pool_probe --release --locked
python3 scripts/bench/quic_udp_impairment.py matrix --isolate --output /tmp/tuic-isolate
```

The diagnostic command returns nonzero for missed replies. Raw runs are in results.jsonl and repeat/results.jsonl. Counters use QUIC_PROBE_DIAGNOSTICS=1. Upstream counts cover uniquely tagged payloads of at least eight bytes observed through final cleanup, not only before the reply deadline.
