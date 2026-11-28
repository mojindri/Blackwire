# Ten-item batch evidence — 2026-10-28–29

All measured proxy/UDP peer traffic used loopback. No WAN, privileged TUN, client release or production-admission certification is implied. See peers.json and mysql.json for exact fixture identities.

## Stock TUIC baseline

| Peer | Received / sent | Remote association released | Survivor | Exit |
| --- | ---: | --- | --- | ---: |
| 1.13.13 | 32/32 | True | True | 0 |
| 1.14.4 | 32/32 | True | True | 0 |

Four flows, eight rounds, 4096-byte payloads and a 1000ms reply budget. Each row used a fresh release process and an uninstrumented packaged peer.

## Impairment and bounded-admission comparison

16 flows, four admitted exchanges, eight measured rounds, 4096-byte packets and a 1000ms queue-inclusive send/receive budget. Full-size recovery runs twice, with an additional post-loss pass where applicable. Builds and database startup were kept outside these measurements.

| Peer CC | Network | Received / sent | p95 ms (received only) | Goodput KiB/s | Recovery misses | Post-loss misses | Cleanup | Exit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| CUBIC | delay-only | 128/128 | 250.36 | 252.04 | 0 | 0 | True | 0 |
| CUBIC | reorder-only | 110/128 | 150.66 | 61.17 | 4 | 0 | True | 1 |
| CUBIC | delay-jitter | 89/128 | 938.14 | 47.53 | 15 | 0 | True | 1 |
| CUBIC | delay-jitter-loss | 92/128 | 958.17 | 45.92 | 13 | 4 | True | 1 |
| BBR | delay-only | 128/128 | 245.90 | 255.85 | 0 | 0 | True | 0 |
| BBR | reorder-only | 106/128 | 150.53 | 52.78 | 6 | 0 | True | 1 |
| BBR | delay-jitter | 128/128 | 850.83 | 76.75 | 1 | 0 | True | 1 |
| BBR | delay-jitter-loss | 107/128 | 910.75 | 53.40 | 4 | 0 | True | 1 |

Both congestion profiles pass the delay-only row. Reordering, combined jitter and loss cases fail strict reply/recovery gates. BBR improves some delivery counts but is not an admitted mitigation. All recorded remote association cleanup checks pass; this does not close the combined production deadline gate. No production pacing, congestion or pooling default changes were made.

Raw rows, generated impairment reports and stderr files are retained alongside this report. Successful-packet percentiles exclude timeouts; received/sent and recovery misses must be evaluated with latency.

## External protocol fixtures

The opt-in core tests cover stock Xray plain VLESS, TLS and Vision in both directions (six scenarios) and sing-box TUIC/Hysteria2 outbounds to native inbounds (two scenarios). Both request packets must share an upstream UDP source; delayed and extra replies arrive without another request. UDP reply ordering is deliberately not asserted. 4096-byte traffic exercises fragmentation.

The default run uses installed sing-box 1.13.13; the browser-feature run uses official sing-box 1.14.4 and Xray 26.10.21. The browser feature is selected on Blackwire TLS/Vision outbounds in that run. Xray fixtures use a loopback-only UDP final allow rule scoped to the test port, and the reverse TLS client pins its disposable server certificate. These are fixture settings, not changes to production security policy.

Primary Xray references: [TLS configuration](https://github.com/XTLS/Xray-core/blob/v26.10.21/infra/conf/transport_security.go), [final-rule implementation](https://github.com/XTLS/Xray-core/blob/v26.10.21/proxy/freedom/freedom.go).

## TLS and database evidence

Four TLS captures cover both profile aliases against TLS 1.2-only and TLS 1.3 peers. Random GREASE identifiers are normalized for profile-list comparisons; full public ClientHello bytes are retained. Certificate-chain and hostname rejection tests also pass. No private key or application secret is in these captures.

The disposable MySQL test verifies upgrade to schema 20, typed save/load, revision inheritance, omission preservation, explicit reset and cascading endpoint-detail deletion. Its container was removed after the test. No user database was modified.

## Reproduce

See [regression-baselines.md](../../regression-baselines.md) for functional checks. The native release probe is built with:

```sh
cargo build -p blackwire-transport --release --example quic_udp_pool_probe
SING_BOX_BIN=/path/to/stock/sing-box python3 scripts/bench/quic_udp_impairment.py matrix --output /tmp/blackwire-stock-cubic --isolate --diagnostic --flows 16 --max-in-flight 4 --admission-deadline --reply-timeout-ms 1000 --include-loss --sustained-loss --full-size-recovery --recovery-rounds 2
```

Repeat with `--peer-congestion bbr` and a separate output directory. Nonzero failure rows are expected in this baseline and must not be rewritten as success. Real WAN validation still needs authorized remote test hosts.


The measured native executable predates the final shared-worker/context and
capability followups; those paths are not used by the direct-outbound probe.
`implementation-sha256.json` distinguishes the measured executable hash from the
final source hashes. A route-only metadata/hot-reload regression is retained in
`route-only-before-fix.log`; the final functional suite passes after refreshing
cached route context when the handler and target remain unchanged.
