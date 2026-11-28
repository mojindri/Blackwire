# Regression and interoperability baseline — 2026-10-29

This document records the October baseline. For the current release, see
[release.md](release.md) and [native TUIC changes](quic-udp-sharing.md#native-tuic-outbound-recovery).
The November native-pool pacing and connection-spreading changes supersede
the historical statement below that no production pacing changes were made.

This baseline records the current implementation before later schema/security/
networking refactors. Client development, releases and privileged TUN work remain
deferred. Existing privilege-free packet fixtures are historical shared-core
regressions; running them does not certify client rollout.

## Required checks for relevant refactors

| Change | Required baseline |
| --- | --- |
| Shared socket / DNS / dispatcher API | Seven-package library suite, workspace compilation, scoped Clippy and relevant listener integrations |
| Socket policy or TLS profile persistence | Fresh isolated MySQL upgrade/save/load/fork/reset/delete test and structural-handover checks |
| Standard TLS / fingerprint changes | Native and browser-feature suites, captured profile lists, trusted-chain/name rejection and external TLS/Vision cases |
| UDP routing / metadata / framing | Inbound routing suite, QUIC v1/v2 vectors, unchanged-payload and metadata-retention tests, native peer integrations |
| Protocol capability changes | Admission matrix and proof rejection happens before listener/transport creation; supported XUDP/native-QUIC cases must stay valid |
| TUIC queue/pacing/congestion/pool changes | Fresh-process stock-peer baseline, queue-inclusive deadline/throughput/recovery matrix and cleanup/survivor checks |

Do not update a baseline merely to hide a regression. Record the old/new behavior,
exact peer/build identities, exclusions and changed acceptance criteria. Optional
features must be compiled and tested separately. A benchmark failure retained as
experimental evidence is not a passed production gate.

## Recorded functional baseline

- Default library suite: 674 passed across app (154), common (56), config (42),
  core (37), protocol (176), store (3) and transport (206). Six opt-in external/
  database tests remain ignored in this invocation.
- Browser-feature library suite additionally verifies captured, trusted TLS 1.2/
  TLS 1.3 profile handshakes and certificate/name rejection. Its normal repeated
  library tests must not be counted as new distinct tests.
- Hysteria2 UDP, TUIC and ordinary VLESS UDP integrations: seven passed.
- Explicit stock-peer suites: Xray VLESS plain/TLS/Vision in both directions,
  plus sing-box TUIC/Hysteria2 outbounds to native inbounds (eight scenarios per
  invocation). Native and browser-feature invocations pass; exact peers are
  recorded in the evidence folder.
- Disposable MySQL 8.4 upgrade/save/load/revision/reset/delete test: passed.
  The fixture container was removed; no user database was modified.
- Workspace compilation, browser-feature CLI compilation, default and feature
  scoped Clippy (warnings denied), targeted rustfmt and CRLF-aware diff checks
  are the build/style gates. No full workspace/production test-suite pass is claimed.

```sh
cargo test -p blackwire-common -p blackwire-config -p blackwire-app -p blackwire-transport -p blackwire-protocol -p blackwire-core -p blackwire-store --lib
cargo test -p blackwire-core -p blackwire-transport --features browser-tls --lib
cargo test -p integration-tests --test e2e_hysteria2_udp --test e2e_tuic --test e2e_vless_udp_outbound
cargo check --workspace
cargo check -p blackwire --features browser-tls
cargo clippy -p blackwire-common -p blackwire-config -p blackwire-app -p blackwire-transport -p blackwire-protocol -p blackwire-core -p blackwire-store --lib --tests --no-deps -- -D warnings
cargo clippy -p blackwire-core -p blackwire-transport --features browser-tls --lib --tests --no-deps -- -D warnings
```

Opt-in external tests require `BLACKWIRE_XRAY` and `BLACKWIRE_SING_BOX` pointing to
stock executables. Run the core `udp_external_tests` filter with `-- --ignored`;
repeat with `--features browser-tls`. `BLACKWIRE_TLS_CAPTURE_DIR` optionally retains
public ClientHello captures. Database tests require a **fresh disposable** database
in `BLACKWIRE_TEST_DATABASE_URL`; use the store `socket_profile_tests` filter with
`-- --ignored`. Never point that upgrade fixture at a user database.

## Recorded failed performance gates

[The raw evidence and reproduction commands](benchmarks/first-ten-2026-10-28/README.md)
retain CUBIC and BBR results against stock sing-box 1.14.4. Both pass the delay-only
row and all observed association cleanup checks. Both still fail reorder/jitter/
loss reply or recovery gates. BBR is not an admitted mitigation. Production pacing,
congestion and dedicated-connection/pooling defaults remain unchanged.

Real WAN validation still requires authorized remote test hosts. Local impairment
is not WAN evidence. Linux/Windows runtime certification, broader peer combinations
and the other roadmap validation items remain open. Codebase Memory tools were
unavailable; direct source checks and these bounded tests provide current evidence.
