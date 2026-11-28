# Local QUIC UDP pool probe

Host: macOS-26.6.2-arm64-arm-64bit-Mach-O

Reproduce from the repository root (requires sing-box with QUIC, lsof and ps):

```sh
cargo build -p blackwire-transport --example quic_udp_pool_probe --release --locked
python3 scripts/bench/quic_udp_pool.py --output /tmp/quic-udp-pool
```

SING_BOX_BIN selects a peer executable; QUIC_PROBE_KEEP_PEER=1 retains peer logs/config.

Fresh release process per row; alternating mode order. Medians of three runs by default.
Loopback echo through sing-box; latency is per packet, no automatic retries.
RSS includes allocator/runtime noise. Constructor TCP prewarm is excluded from socket deltas.
Socket counts are local endpoints, not an independent packet-capture connection count.

| Protocol | Flows | Mode | UDP sockets | Open ms | RSS delta KiB | Packet p95 ms | Received/sent |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| tuic | 4 | dedicated | 4.000 | 28.360 | 3600.000 | 0.339 | 120/120 |
| tuic | 4 | pooled | 1.000 | 27.362 | 2448.000 | 0.331 | 120/120 |
| tuic | 32 | dedicated | 32.000 | 32.989 | 9520.000 | 0.975 | 960/960 |
| tuic | 32 | pooled | 1.000 | 28.070 | 2528.000 | 0.968 | 960/960 |
| tuic | 128 | dedicated | 128.000 | 50.278 | 27152.000 | 2.805 | 3840/3840 |
| tuic | 128 | pooled | 1.000 | 27.900 | 2736.000 | 2.019 | 3840/3840 |
| hysteria2 | 4 | dedicated | 4.000 | 30.489 | 3344.000 | 0.412 | 120/120 |
| hysteria2 | 4 | pooled | 1.000 | 30.745 | 2592.000 | 0.315 | 120/120 |
| hysteria2 | 32 | dedicated | 32.000 | 36.046 | 7088.000 | 0.927 | 960/960 |
| hysteria2 | 32 | pooled | 1.000 | 28.757 | 2944.000 | 0.911 | 960/960 |
| hysteria2 | 128 | dedicated | 128.000 | 57.164 | 18000.000 | 2.774 | 3840/3840 |
| hysteria2 | 128 | pooled | 1.000 | 29.034 | 3600.000 | 2.532 | 3840/3840 |

Supported-case probe runs: 46; failures: 0. Exact replies: 19800/19800.

Supported boundaries: empty and 4,096-byte packets for both protocols; 8,192 bytes for TUIC.
Every run checks a surviving flow after another is dropped, then local endpoint cleanup.
Pooled TUIC also requires the peer's dissociated upstream port to become bindable within two seconds.
The dedicated baseline records that check without requiring it; its peer upstream may remain bound.

sing-box 1.13.13 uses sing-quic v0.6.1, whose Hysteria2 MaxUDPSize is 4,096 bytes:
[peer source](https://github.com/SagerNet/sing-quic/blob/v0.6.1/hysteria2/internal/protocol/proxy.go).
The 8,192-byte Hysteria2 limit probes return mismatched 4,096-byte replies in both modes.
The 65,507-byte limit probes receive no replies in either mode. On this macOS host,
a default UDP socket rejects that size with Message too long; environment.json records the control.
Native protocol/reassembly tests cover the maximum size separately, without proving external support.

Boundary/limit rows and cleanup results are preserved in results.jsonl.
Limit failures are observations, not successful interop. No WAN, loss, privileged TUN
capture, or other-platform performance conclusion follows from this fixture.
