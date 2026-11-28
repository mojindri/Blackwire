# TUIC request delivery: before relay versus relay residence

Encrypted-packet matching isolates most of the remaining combined-case delay
before the relay observes the limiting request fragment. Two runs reproduce the
pattern. This identifies a client-side/pre-relay interval, not its exact cause.
Production Rust and defaults are unchanged; the deadline gate remains open.

## Fixture and matching

Fresh instrumented sing-box 1.13.13 BBR peer, 16 pooled TUIC flows, eight rounds
of tagged 4096-byte requests. Upstream relay spacing is 2ms before jitter;
downstream is unchanged. Delay-only is 25ms each way; reorder-only alternates
0/5ms; combined alternates 20/30ms. No replay or intentional packet drops.
The receive timeout is 1000ms after send acceptance. Reported delivery times
begin at exchange start; acceptance times are recorded separately. Future
backpressured send experiments must account for send time rather than moving
queue wait outside the receive-timeout gate.

The relay logs SHA256 encrypted UDP hashes at arrival and actual forwarding.
The peer hashes short-header packet bytes before in-place decryption and brackets
the decoding context. TUIC frame headers emitted inside that context link the
encrypted packet to association/packet IDs; complete delivery tags link to client
exchanges. This analyzer is bounded to one traced QUIC connection and rejects
overlapping contexts or duplicate encrypted hashes rather than guessing.

For each complete request, the limiting fragment is the last decoded by the peer.
It may have arrived at the relay earlier than another fragment because of jitter.
The analyzer uses that exact encrypted packet, not the latest relay arrival.
All 128 requests match in every case, with zero unmatched complete requests.
Per-request component sums equal measured start-to-peer-delivery time.

Relay timestamps are application callbacks, not kernel ingress or wire egress.
The before-relay interval includes Quinn queue/pacing, client host scheduling,
loopback delivery and relay receive scheduling. Peer frame timestamps follow
QUIC decryption; delivery means the upstream packet consumer receives the payload.
All processes share one host clock. Trace logging affects timing. These results
do not alone prove congestion control is the cause, nor establish WAN behavior.

## Results

All latency cells are p95 milliseconds. Percentiles cannot be added to produce
a percentile decomposition; the additive assertion is checked per request.

| Run | Profile | Timely replies | Recovery misses | Start to limiting relay arrival | Accepted send to relay arrival | Relay residence | Forward to decoded peer frame | Frame to peer delivery |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| First | delay-only | 128/128 | 0 | 121.59 | 121.56 | 87.56 | 1.57 | 0.38 |
| First | reorder-only | 128/128 | 0 | 135.83 | 134.65 | 31.39 | 0.93 | 0.32 |
| First | delay-jitter | 102/128 | 0 | 1134.53 | 1133.81 | 39.66 | 2.04 | 1.57 |
| Repeat | delay-only | 128/128 | 0 | 117.49 | 116.80 | 90.14 | 0.39 | 0.19 |
| Repeat | reorder-only | 128/128 | 0 | 132.80 | 131.83 | 75.35 | 0.34 | 0.12 |
| Repeat | delay-jitter | 125/128 | 0 | 885.74 | 885.03 | 36.28 | 1.65 | 0.40 |

Combined traffic gets 102/128 and 125/128 timely replies. Its limiting fragment
reaches the relay at 1134.53ms and 885.74ms p95 after exchange start. Send
acceptance-to-arrival is almost the same (1133.81ms and 885.03ms p95), so the
long wait persists after the application has queued its request.

Relay residence is 39.66ms and 36.28ms p95, with maxima 55.21ms and 44.13ms.
Forward-to-decoded-peer-frame p95 is 2.04ms and 1.65ms; decoded frame-to-upstream
delivery is 1.57ms and 0.40ms. The observed relay/post-relay intervals cannot
explain the much larger before-relay tail. Earlier client/host scheduling needs
direct investigation; this is stronger evidence than subtracting aggregate RTTs.

All six cases pass warmup, full-concurrency recovery, survivor, remote dissociation
and local cleanup. Delay-only/reorder-only get all 128 timely replies in both
runs. All complete requests are observed upstream, and relay resource/trace drops
and measured send errors are zero. Failed combined traffic observations remain
nonzero exits. Dedicated stays default.

## Reproduce

```sh
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/blackwire-request-peer-new
SING_BOX_BIN=/tmp/blackwire-request-peer-new/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --upstream-spacing-ms 2 --peer-congestion bbr \
  --output /tmp/blackwire-request-path-results
```

Use the existing release quic_udp_pool_probe from the previous step. New output
directories are required. Each relay trace caps at 20000 records and reports
overflow as trace_dropped; the runner treats it as a failed evidence gate.

## Validation and next work

Isolated Go peer build, eight relay/timing tests, Python compilation and
CRLF-aware diff checks pass. New tests verify additive component accounting
when arrivals reorder, reject ambiguous hash/context matches and check trace
overflow reporting. No production Rust edits or new Rust test claims in this
step. Graph generation remains 2026-10-08T21:29:56Z; changed/excluded source
was read directly.

The pooled TUIC path builds a client TransportConfig with the shared defaults
and 2MiB DATAGRAM buffers. It does not install a custom congestion factory there.
Next: observe client Quinn datagram queue/packing and pacing/congestion state
to distinguish transport waits from host scheduling. Then validate a bounded
mitigation with send time, throughput and the receive deadline all accounted for.
Real WAN, broader peers and privileged platform/TUN gates remain open.
