# TUIC reply queue timing and peer congestion comparison

Correlated timestamps separate request delivery, upstream handling, peer reply
acceptance/packing and client application reads. The remaining one-second misses
include slow request delivery and, with the CUBIC peer, a reply-packing backlog.
A traced BBR peer has little reply-packing backlog but still misses the deadline
because requests can reach the peer after one second. No production policy changes.

## Fixture and observation limits

16 pooled TUIC flows, eight rounds of tagged 4096-byte payloads, 1000ms reply
deadline, followed by concurrent recovery/dissociation/survivor/socket cleanup.
All cases use 2ms upstream encrypted-packet spacing before the original jitter.
Delay-only is 25ms each way, reorder-only alternates 0/5ms, combined 20/30ms.
Spacing also affects ACK/control packets and changes offered load. It is a relay
experiment, not a production fragment scheduler or throughput equivalence claim.

The peer builder copies pinned sing-box 1.13.13, sing-quic 0.6.1 and quic-go
v0.59.0-sing-box-mod.4 sources. It logs reply creation and SendDatagram completion,
plus queue admission and removal for packing. Encoded-frame SHA256 hashes match
queue/packing events, and the TUIC header maps frames to associations/packet IDs.
Unique echoed payload tags connect complete replies with client exchanges.
All clocks run on this one host; these wall-clock differences are not suitable
for unsynchronized cross-host traces. No negative measured intervals were found.

Packed means removed from the peer DATAGRAM queue for packet construction; it
does not prove kernel transmission at that timestamp. Client read means the
outbound session returned a complete payload to the application; it does not
date kernel receipt or Quinn reassembly. Stale reads after a timeout are retained.
The collector runs through cleanup. No late read is inferred for packets not read.
Logging/trace build tags perturb timing; stock comparisons remain separate.

## Traffic comparisons

| Peer | Algorithm | Profile | Timely replies | Upstream requests | Recovery misses | Exit |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Traced | cubic | delay-only | 128/128 | 128/128 | 0 | 0 |
| Traced | cubic | reorder-only | 128/128 | 128/128 | 0 | 0 |
| Traced | cubic | delay-jitter | 111/128 | 128/128 | 0 | 1 |
| Stock | cubic | delay-only | 128/128 | 128/128 | 0 | 0 |
| Stock | cubic | reorder-only | 128/128 | 128/128 | 0 | 0 |
| Stock | cubic | delay-jitter | 106/128 | 128/128 | 0 | 1 |
| Stock | new_reno | delay-only | 128/128 | 128/128 | 0 | 0 |
| Stock | new_reno | reorder-only | 128/128 | 128/128 | 0 | 0 |
| Stock | new_reno | delay-jitter | 87/128 | 128/128 | 0 | 1 |
| Stock | bbr | delay-only | 128/128 | 128/128 | 0 | 0 |
| Stock | bbr | reorder-only | 128/128 | 128/128 | 0 | 0 |
| Stock | bbr | delay-jitter | 107/128 | 128/128 | 0 | 1 |
| Traced | bbr | delay-only | 128/128 | 128/128 | 0 | 0 |
| Traced | bbr | reorder-only | 128/128 | 128/128 | 0 | 0 |
| Traced | bbr | delay-jitter | 122/128 | 128/128 | 0 | 1 |

All 15 runs pass warmups, all-flow recovery, survivor, remote dissociation and
local socket cleanup; all measured send errors and relay resource/intentional
drops are zero. All delay-only and reorder-only cases get 128/128 timely replies.
Each combined case fails the strict traffic deadline. Stock combined counts
106/128, 87/128 and 107/128 are single fresh-process observations, not algorithm
rankings or averages. Failed no-loss observations remain recorded.

## Correlated stages

Each cell is p95 milliseconds for complete measured requests/replies. Quantiles
come from different samples and must not be added as a percentile decomposition.

| Traced peer | Profile | Start to peer delivery | Peer delivery to reply creation | Reply creation to accepted | Reply creation to packed | Packed to client read | Timed-out replies packed after deadline |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CUBIC | delay-jitter | 826.79 | 1.78 | 0.73 | 332.81 | 37.57 | 14 |
| CUBIC | delay-only | 163.01 | 0.51 | 0.57 | 1.97 | 27.69 | 0 |
| CUBIC | reorder-only | 139.25 | 0.77 | 17.12 | 84.81 | 8.15 | 0 |
| BBR | delay-jitter | 948.73 | 1.67 | 1.10 | 3.88 | 36.46 | 4 |
| BBR | delay-only | 174.94 | 1.04 | 0.76 | 2.38 | 32.28 | 0 |
| BBR | reorder-only | 144.35 | 0.53 | 0.48 | 1.64 | 6.88 | 0 |

In traced CUBIC combined traffic, 17 replies time out; 14 are not fully packed
until after their timeout. All 128 replies are eventually read, including stale
replies in later exchanges. Peer reply frame queue-to-packing p95 is 296.46ms
and reply creation-to-packing p95 is 332.81ms. Queue acceptance itself is fast
(0.73ms p95); this run does not establish enqueue blocking as the main delay.

Traced BBR combined reply creation-to-packing drops to 3.88ms p95, but request
delivery reaches 948.73ms p95 and 1114.71ms maximum. Six replies time out, four
are packed after their deadline, and all 128 are eventually read. Peer upstream
handling is below 2ms p95 in both combined traces. Packed-to-application-read
p95 is 37.57ms with CUBIC and 36.46ms with BBR. These measurements isolate
transport waits from echo handling, but do not distinguish client congestion
pacing from relay admission delay within the request-delivery interval.

The peer congestion choice is diagnostic configuration only. BBR is not a
complete deadline fix and requires control of the peer; no default change is
justified by these single-run comparisons. Client algorithms are unchanged.

## Reproduce

```sh
cargo build -p blackwire-transport --example quic_udp_pool_probe --release --locked
python3 scripts/bench/build_tuic_trace_peer.py --output /tmp/blackwire-reply-peer-new
SING_BOX_BIN=/tmp/blackwire-reply-peer-new/sing-box-trace QUIC_GO_LOG_LEVEL=debug \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --peer-trace --upstream-spacing-ms 2 --peer-congestion bbr --output /tmp/blackwire-reply-trace
python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --upstream-spacing-ms 2 --peer-congestion new_reno --output /tmp/blackwire-reply-stock
```

Build/output directories must be new. Choose cubic/new_reno/bbr for the peer.
Default remains cubic, matching the previous implicit sing-box default.

## Validation and next work

Isolated Go peer build, release Rust probe build, strict probe Clippy, six
relay/timing tests, Python compilation, Rust formatting and CRLF-aware diff
checks pass. Tests independently distinguish queue acceptance, packing and late
client reads, handle history-log interleaving, and preserve bounded relay behavior.
Production Rust is unchanged; previous transport unit results are not claimed
as rerun. Graph generation remains 2026-10-08T21:29:56Z; script/example coverage
is excluded/untracked and source fallback was used.

Next: instrument client send scheduling/congestion and relay admission times
to separate the remaining request-delivery tail, then validate a bounded pacing
mitigation under the one-second gate without lowering throughput. WAN, broader
peers and privileged TUN/platform rollout gates remain open.
