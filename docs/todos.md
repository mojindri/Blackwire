# Full architecture TODO list — 2026-10-29

Blackwire client development and future client releases are deferred. Active scope:
server, shared core, protocols/transports, CLI/control plane, database and external
interoperability. Completed client integrations below are historical work.

This lists every checklist entry from [architecture-plan.md](architecture-plan.md).
Completed experiments mean evidence was recorded; rejected candidates and failed
traffic gates do not imply production readiness.

## Active pending (18)

- [ ] Mitigate remaining TUIC reply timing/congestion failures; validate bounded fragment pacing, throughput and recovery before changing policy.
- [ ] Certify cleanup against unmodified peers and close strict reply-deadline gates before production admission.
- [ ] Validate real WAN behavior and broader peers before reconsidering the dedicated-connection default; client/TUN rollout validation is deferred.
- [ ] Design one Blackwire schema with network, security, transport, and protocol concerns; specify migrations for existing configuration and stored revisions.
- [ ] Verify hot reload and revision behavior after configuration integration.
- [ ] Add ECH through the security layer.
- [ ] Add certificate and SPKI/public-key pinning.
- [ ] Extend interface and source-IP binding where supported.
- [ ] Complete TCP Fast Open platform coverage and configuration.
- [ ] Add MPTCP and network namespaces with platform validation.
- [ ] Improve Happy Eyeballs behavior.
- [ ] Verify security combinations, platform constraints, and failure behavior.
- [ ] Add DoQ through the shared resolver.
- [ ] Implement VLESS Encryption as a connection wrapper.
- [ ] Add X25519MLKEM768 where applicable and supported.
- [ ] Update REALITY behavior against explicitly targeted upstream versions.
- [ ] Add external interoperability evidence for each supported combination.
- [ ] Evaluate WireGuard, AnyTLS, and MASQUE after the core roadmap.

## Deferred client/TUN work (7)

- [ ] DEFERRED: verify privileged TUN capture and network changes across macOS/Linux/Windows for Blackwire client.
- [ ] DEFERRED: verify privileged TUN DNS capture and finish macOS IPv6/Windows capture for Blackwire client.
- [ ] Add process, UID, and package routing.
- [ ] Add interface inclusion/exclusion.
- [ ] Add route CIDR inclusion/exclusion.
- [ ] Add advanced UDP NAT policy.
- [ ] Verify shared routing and DNS behavior across supported client platforms.

## Completed (96)

- [x] Introduce shared `SocketConfig` and `Dialer` in `blackwire-common`.
- [x] Centralize existing outbound TCP deadlines, NODELAY, buffer tuning, Linux TCP Fast Open, and keepalive policy.
- [x] Preserve `tcp_connect` and `tcp_connect_to` as compatibility helpers.
- [x] Move `TcpClientTransport` to the shared dialer.
- [x] Share accepted-stream keepalive setup with the networking layer.
- [x] Apply inherited process-wide TUN protection before connect in migrated paths; explicit Linux routing marks override the inherited mark.
- [x] Move HTTPUpgrade onto the shared connector.
- [x] Add regression coverage for socket policy, byte relay, endpoint fallback, empty endpoint errors, IPv6, dynamic macOS TUN protection, and HTTPUpgrade buffered tunnel bytes.
- [x] Audit remaining in-tree TCP and UDP socket creation, distinguishing local sockets from external dials before migrating them.
- [x] Define the shared UDP policy boundary alongside QUIC socket tuning.
- [x] Migrate plain VLESS/Trojan TCP handlers and external UDP relays to shared helpers.
- [x] Apply shared protection to QUIC client sockets before starting the endpoint.
- [x] Correct macOS UDP protection to use the socket's address family.
- [x] Integrate shared protection into Hickory-managed TCP/UDP DNS sockets.
- [x] Integrate protection/policy for OS hostname bootstrap during resolver consolidation.
- [x] Add platform validation and schema mapping before exposing additional knobs.
- [x] Define one client/server security interface compatible with existing `BoxedStream` and Vision/direct-copy capabilities.
- [x] Adapt existing TLS, REALITY, and ShadowTLS wrappers incrementally.
- [x] Keep security implementations independent of proxy protocols.
- [x] Reuse the existing `FingerprintProfile`; separate profile selection and GREASE policy from REALITY-specific handling.
- [x] Integrate browser fingerprint selection with standard TLS using a backend that preserves verified handshake behavior.
- [x] Verify supported profile behavior with captured handshakes and interop tests.
- [x] Extend the existing connection context with destination/network metadata and optional platform identity fields; avoid creating a competing context.
- [x] Reconcile `RoutingContext` with the shared connection metadata.
- [x] Verify HTTP/TLS sniffing preserves stream bytes and FakeIP sniffing only looks up metadata; honor disabled/metadata-only and protocol override settings.
- [x] Add and verify bounded QUIC v1/v2 Initial metadata sniffing.
- [x] Connect client TUN UDP to the existing dispatcher used by socket inbounds.
- [x] Add a persistent UDP session interface and Freedom/direct implementation, with independent sending/receiving and shared TUN routing/FakeIP handling.
- [x] Add persistent Trojan outbound UDP sessions for plain and transport-wrapped connections, with cancellation-safe framing and TUN/FakeIP verification.
- [x] Expose Hysteria2/TUIC native UDP sessions through the shared outbound interface, with per-flow connections, association filtering and cleanup.
- [x] Add ordinary VLESS UDP sessions with fixed destinations, cancellation-safe length framing and TCP/TLS/WS/TLS+WS TUN/FakeIP verification.
- [x] Add VMess AEAD UDP sessions with packet-boundary preservation, delayed response parsing and TCP/TLS/WS/TLS+WS TUN/FakeIP verification.
- [x] Add native Shadowsocks 2022 AES-256-GCM outbound UDP sessions with authenticated replies, replay filtering, restart handling and TUN/FakeIP tests.
- [x] Harden SS2022 inbound UDP replay windows, minimum 60-second session retention and reply-task lifecycle; preserve UDP empty payloads and IPv6 support.
- [x] Implement persistent VLESS Vision/XUDP sessions and verify TUN/FakeIP behavior.
- [x] Verify ordinary/Vision REALITY UDP locally and outbound Vision/XUDP interoperability with sing-box over TLS and REALITY.
- [x] Broaden external UDP interoperability to Xray and reverse-direction test peers.
- [x] Add native Hysteria2/TUIC QUIC UDP fragmentation and bounded reassembly.
- [x] Evaluate shared-connection association demultiplexing after the isolated per-flow baseline; record [the design and rollout gates](quic-udp-sharing.md).
- [x] Add TUIC association owners, server `Dissociate` controls, hard socket admission and timer-driven cleanup before enabling shared connections.
- [x] Add a bounded association registry with generation-scoped IDs, receive queues, byte reservations, fragment cleanup and connection-failure fan-out.
- [x] Implement an opt-in TUIC UDP connection pool with one datagram reader.
- [x] Implement an opt-in Hysteria2 UDP pool with owned UDP-required auth/FEC.
- [x] Integrate pool policy with configuration, stored revisions and reload.
- [x] Validate simultaneous flows, cleanup and local sing-box interoperability; record dedicated-versus-pooled setup, sockets, memory, latency and loss.
- [x] Add bounded simulated delay/reordering/loss validation and flow recovery checks; retain failed traffic gates and measured loss in the report.
- [x] Isolate TUIC delay/reordering behavior with upstream packet observations, pool receive/drop counters and Quinn loss telemetry; repeat the comparison.
- [x] Trace TUIC queued/transmitted fragments and peer receive/reassembly; add MTU-safe fragmentation and preserve measured peer transport drops.
- [x] Verify first-arrival TUIC peer history-threshold drops and compare upstream packet spacing with reordering retained.
- [x] Correlate TUIC request delivery, peer reply acceptance/packing and client reads; compare supported peer congestion algorithms.
- [x] Link encrypted relay packets to peer TUIC frames and repeat request-delay decomposition to separate pre-relay waits from relay queueing.
- [x] Trace client Quinn datagram queue/packing and congestion/pacing gates; reject a packet-loss-threshold-only mitigation with retained evidence.
- [x] Trace Quinn packet/time loss predicates and ACK timing; test an isolated time-threshold candidate with repeats, intentional loss and unspaced gates.
- [x] Test shared sender fragment enqueue pacing with a total send/receive deadline; retain unspaced reordering, throughput and actual-loss evidence.
- [x] Test bounded Quinn DATAGRAM admission with cancellable backpressure; verify queue limits, cancellation recovery and total send/receive deadlines.
- [x] Test encrypted-packet pacing including ACK/control traffic; verify socket hashes, no-loss repeats, CUBIC peer compatibility and intentional-loss recovery.
- [x] Trace peer CUBIC ACK/loss/window decisions and observed spurious cutbacks; repeat an isolated peer time-threshold experiment with real-loss recovery.
- [x] Test isolated peer packet-number reordering tolerance; repeat no-loss and intentional-loss cases with workload throughput and congestion evidence.
- [x] Sweep pooled TUIC flow counts and encrypted-packet pacing rates against stock/modified peer loss policies; retain throughput and recovery failures.
- [x] Test bounded admission and stock-peer backlog recovery at 32 flows with full-concurrency recovery and queue-inclusive deadline accounting.
- [x] Match exact dropped peer ciphertext to packet loss declarations; measure detection latency and repeated full-size recovery under sustained loss.
- [x] Validate multiple pooled generations and handler replacement under impairment, including cancellation, full-size recovery and workload throughput in isolated fixtures.
- [x] Exercise application routing reload under impairment and audit submission-order effects across old/new flows, including a peer-confirmed in-flight reply.
- [x] Test bounded peer reply dequeue pacing at 2ms/5ms with repeated throughput, full-size recovery and per-queue cadence evidence; reject it as sufficient.
- [x] Test encrypted peer socket pacing at 2ms/5ms against a matched 0ms control; verify ciphertext delivery, cadence, congestion and full-size recovery tradeoffs.
- [x] Compare QUIC scheduler pacing with strict admission four/two; verify pre-accounting waits and reject the tested settings as sufficient mitigations.
- [x] Restore the last-known-good listener after runtime-service failure in exclusive handover; verify retained/restored SOCKS listeners and cleanup.
- [x] Exercise real MySQL/CLI structural handover during active loss, failed activation and rollback; retain packet/cleanup failures and add a no-loss control.
- [x] Route ordinary VLESS UDP through a pinned dispatcher session; verify it does not bypass the configured TUIC outbound.
- [x] Drain final TUIC Dissociate controls with bounded retirement, delivery acknowledgements, processing grace and retained endpoint admission slots.
- [x] Isolate the peer's pooled-message cleanup identity bug; validate its private fix with a failing/passing regression and real MySQL/CLI handover fixtures.
- [x] Exercise final-lease teardown with loss still armed; verify retired peer ports/local endpoints and targeted encrypted loss on retired sources.
- [x] Audit server UDP inbound routing; record direct bypasses and routed paths in [the bounded audit](udp-inbound-routing-audit.md).
- [x] Route SOCKS5 UDP through shared dispatch with bounded sessions, independent replies, route-change retirement and TCP-control cancellation.
- [x] Migrate Trojan UDP inbound to routed sessions while preserving framing, authentication, user limits and bounded cancellation.
- [x] Migrate VMess UDP inbound to routed sessions while preserving AEAD datagrams, authentication, user limits and bounded cleanup.
- [x] Migrate SS2022 UDP inbound with independent replay retention, authenticated roaming, synchronized reply IDs and listener-wide flow/request-byte limits.
- [x] Migrate Mux.Cool UDP/XUDP to bounded routed flows, preserving session IDs, one active GlobalID, reply framing and bounded End/cancellation behavior.
- [x] Migrate native TUIC UDP inbound while preserving Dissociate, reassembly, tombstones and pre-open routed/direct-socket admission limits.
- [x] Extend Hysteria2 UDP inbound to persistent routed sessions with independent replies and bounded ownership, replacing its one-reply roundtrip path.
- [x] Audit app/core/protocol resolver consumers and TUN DNS/FakeIP behavior; record policy gaps and remaining bootstrap/runtime verification.
- [x] Separate DNS upstream construction/socket transport from Blackwire resolver cache and FakeIP policy; retain a lookup transport interface.
- [x] Consolidate DNS caches and define bounded positive/negative TTL policy.
- [x] Make resolver construction and routing fallback choices explicit runtime policy; share foreground/prefetch lookup logic while preserving defaults.
- [x] Integrate fallback policy into configuration/stored revisions and verify reload classification and persistence.
- [x] Centralize audited real destination lookups while preserving outbound address selection and keeping server/upstream bootstrap separate.
- [x] Define upstream-selection/client-subnet policy: preserve adaptive defaults, offer ordered serial attempts, and explicitly keep ECS disabled.
- [x] Make the DNS module own FakeIP query/filter decisions; normalize names, enforce bypass on allocation, and define IPv4-only AAAA suppression.
- [x] Wire client intercepted address DNS on UDP/TCP, with TTL/non-address handling and startup/shutdown lifecycle.
- [x] Add generic DNS record forwarding and upstream error-code preservation.
- [x] Integrate DNS policy without a competing outbound-selection engine.
- [x] Preserve DNS upstream ports and separate encrypted server names from endpoint authorities. UDP/TCP/bare-address lookups verified with local DNS responders; TLS/HTTPS configuration, IPv6, path/query and malformed authority checks passed. All 114 app tests, workspace compilation, strict app Clippy, formatting and diff checks passed. Live encrypted-upstream interop remains open.
- [x] Declare protocol, transport, and security capabilities and constraints.
- [x] Reject unsupported REALITY transports, Vision/mux combinations, and QUIC-only protocol/TCP combinations before startup.
- [x] Establish regression and interop baselines for each subsequent refactor.
- [x] Add QUIC sniffing into shared metadata.
