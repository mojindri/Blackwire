# Blackwire architecture plan and TODOs

Goal: combine Xray wire compatibility with mature platform networking through
Blackwire's own composable layers and configuration model.

Adopt capabilities and wire behavior rather than upstream internal architecture
or configuration formats. Keep the database, control plane, and UI Blackwire-native.

## Current scope — 2026-10-12

Blackwire client work and future client releases are deferred at the user's
request. Active work covers the server, shared core, protocols/transports,
CLI/control plane, database revisions, and server-side interoperability.
Existing client/TUN implementations and their historical evidence are retained.
Client packaging, releases, privileged TUN/platform capture, and client-specific
routing/NAT expansion are not active execution tasks. Shared outbound protocol
implementations and external test peers remain in scope.

## Initial inventory

Source inspection on 2026-10-07 identified these existing foundations:

| Area | Existing implementation | Next integration |
| --- | --- | --- |
| TCP dialing | `blackwire-common/src/connect.rs`, `blackwire-transport/src/tcp.rs` | Shared `SocketConfig` / `Dialer` |
| Fingerprints | `blackwire-tls/src/profile.rs` | Reuse and selection across security implementations |
| Connection metadata | `blackwire-app/src/context.rs` | Extend existing `Context`; reconcile routing view |
| Routing | `blackwire-app/src/router.rs`, dispatcher routing view | Preserve one engine and metadata-only sniffing |
| DNS | `blackwire-app/src/dns/resolver.rs` | Audit all client/TUN consumers before consolidating |
| Security | Transport TLS, REALITY, and ShadowTLS implementations | Common interface preserving stream capabilities |
| Configuration | `blackwire-config/src/schema/transport.rs` and validation | Compatibility declarations and migration design |

This is a bounded initial inventory, not an exhaustive architecture audit.
The initial inventory used direct source reads because daemon coordination
prevented indexing. On 2026-10-08 the daemon was restarted, Blackwire was indexed,
and the MCP connection/query path was verified. Later SS2022 work uses Verify-tier
graph evidence and path coverage checks; earlier audits retain their source evidence.

## Phase 1 — Shared foundations

### Networking: first implementation

- [x] Introduce shared `SocketConfig` and `Dialer` in `blackwire-common`.
- [x] Centralize existing outbound TCP deadlines, NODELAY, buffer tuning,
  Linux TCP Fast Open, and keepalive policy.
- [x] Preserve `tcp_connect` and `tcp_connect_to` as compatibility helpers.
- [x] Move `TcpClientTransport` to the shared dialer.
- [x] Share accepted-stream keepalive setup with the networking layer.
- [x] Apply inherited process-wide TUN protection before connect in migrated paths;
  explicit Linux routing marks override the inherited mark.
- [x] Move HTTPUpgrade onto the shared connector.
- [x] Add regression coverage for socket policy, byte relay, endpoint fallback,
  empty endpoint errors, IPv6, dynamic macOS TUN protection, and HTTPUpgrade
  buffered tunnel bytes.
- [x] Audit remaining in-tree TCP and UDP socket creation, distinguishing local sockets
  from external dials before migrating them.
- [x] Define the shared UDP policy boundary alongside QUIC socket tuning.
- [x] Migrate plain VLESS/Trojan TCP handlers and external UDP relays to shared helpers.
- [x] Apply shared protection to QUIC client sockets before starting the endpoint.
- [x] Correct macOS UDP protection to use the socket's address family.
- [x] Integrate shared protection into Hickory-managed TCP/UDP DNS sockets.
- [x] Integrate protection/policy for OS hostname bootstrap during resolver
  consolidation.
- [x] Add platform validation and schema mapping before exposing additional knobs.

### Security and fingerprinting

- [x] Define one client/server security interface compatible with existing
  `BoxedStream` and Vision/direct-copy capabilities.
- [x] Adapt existing TLS, REALITY, and ShadowTLS wrappers incrementally.
- [x] Keep security implementations independent of proxy protocols.
- [x] Reuse the existing `FingerprintProfile`; separate profile selection and
  GREASE policy from REALITY-specific handling.
- [x] Integrate browser fingerprint selection with standard TLS using a backend
  that preserves verified handshake behavior.
- [x] Verify supported profile behavior with captured handshakes and interop tests.

The shared `blackwire-transport::SecurityLayer` applies a handshake to an
already-connected `BoxedStream`. Implementations are configured by endpoint role:
`NoSecurity`, `TlsClientSecurity`, `TlsServerSecurity`, `RealityClient`,
`RealityTlsServerSecurity`, `ShadowTlsClientSecurity`, and `ShadowTlsServerSecurity`.
Role-specific types use one operation rather than unsupported client/server
methods. They retain existing concrete stream wrappers for relay type recovery.

Core TLS and ShadowTLS wiring now uses the interface. REALITY client dialing is
a compatibility helper around shared TCP dialing plus its stream handshake;
TLS record I/O no longer requires a concrete TCP socket. REALITY server
authentication and cover fallback retain their existing stage, then the shared
post-auth TLS implementation returns the existing `DirectCopyStream` around
`Tls13Stream`. Core preserves separate authentication/TLS deadlines and logs.
TLS acceptors and client resumption configs remain shared, and server kTLS
continues through the existing upgrade function.

Security-stage validation on macOS: 18 core and 138 transport unit tests, plus
37 core and 23 transport production-readiness tests passed (216 total). Tests
exercise verified TLS over supplied in-memory streams, ALPN, untrusted certificate
rejection, unchanged buffered-prefix stream types, ShadowTLS v3 exchange, and
REALITY client/server exchange with the direct-copy wrapper preserved. Workspace
compilation, strict core/transport Clippy, formatting, and whitespace checks
passed. Platform-specific kTLS and external-client interoperability validation
remain pending.

### Fingerprint selection and GREASE

`FingerprintProfile::named` owns built-in selection. `chrome` and `chrome-131`
resolve to the existing Chrome 131 profile; unsupported names are rejected rather
than silently producing Chrome bytes. REALITY outbound construction validates
the name, while legacy direct callers are checked before dialing or handshake I/O.
The REALITY server does not select a client fingerprint.

`GreasePolicy` is part of the reusable profile. Its default retains the existing
wire behavior; `Disabled` removes generated placeholders from ciphers, extensions,
groups, key shares, and supported versions. ShadowTLS client security accepts an
explicit profile and passes it into the existing authenticated handshake.
Standard rustls TLS does not yet accept raw browser profiles; no new browser
families or TLS fingerprint support are claimed.

The JSON loader now accepts both numeric extension IDs and the bundled reference
file's `{ "id": ..., "name": ... }` entries. JSON metadata is parsed normally.
The reference file documents that it is not automatically loaded at startup.

Tests cover named-profile rejection, JSON loading/serialization, unchanged default
wire bytes, GREASE-free lists and lengths, pre-I/O REALITY rejection, and a
ShadowTLS exchange using an injected GREASE-disabled profile. Independent capture
verification remains pending; the existing golden-capture test is ignored.

Fingerprint-stage validation on macOS: 36 TLS, 18 core, and 139 transport unit
tests passed, plus 37 core and 23 transport readiness tests (253 passed, one
capture test ignored). The injected-profile ShadowTLS test also passed after its
wire assertion was added. Workspace compilation, strict Clippy, formatting, and
diff whitespace checks passed.

### Metadata, routing, and DNS

- [x] Extend the existing connection context with destination/network metadata
  and optional platform identity fields; avoid creating a competing context.
- [x] Reconcile `RoutingContext` with the shared connection metadata.

Implemented in `blackwire-app`: `Context` carries original and effective
destinations, inner TCP/UDP network, and optional process, user, package, and
interface identity. TCP and UDP dispatch populate targets before routing and
outbound calls, preserving the original through sniffing and FakeIP restoration.
`RoutingContext::from_connection` borrows the existing user/inbound/sniff fields;
resolved-IP rule probes do not mutate the connection target. The borrowed
`connect_outbound` API enriches an outbound context copy without mutating its
caller. TUIC and Hysteria2 context constructors use defaults for new fields.

Validation: all 104 app unit tests passed, including HTTP sniff overrides,
TCP/UDP FakeIP restoration through routing and outbound handlers, and metadata
preservation across resolved-IP routing views. Workspace compilation, strict
app/transport Clippy checks, formatting, and diff checks passed. Platform identity
collection and identity-based routing remain pending; these fields provide the
shared storage only. Sniffer and DNS policy audits below are separate work.

- [x] Verify HTTP/TLS sniffing preserves stream bytes and FakeIP sniffing only
  looks up metadata; honor disabled/metadata-only and protocol override settings.
- [x] Add and verify bounded QUIC v1/v2 Initial metadata sniffing.
- [x] Connect client TUN UDP to the existing dispatcher used by socket inbounds.
- [x] Add a persistent UDP session interface and Freedom/direct implementation,
  with independent sending/receiving and shared TUN routing/FakeIP handling.
- [x] Add persistent Trojan outbound UDP sessions for plain and transport-wrapped
  connections, with cancellation-safe framing and TUN/FakeIP verification.
- [x] Expose Hysteria2/TUIC native UDP sessions through the shared outbound
  interface, with per-flow connections, association filtering and cleanup.
- [x] Add ordinary VLESS UDP sessions with fixed destinations, cancellation-safe
  length framing and TCP/TLS/WS/TLS+WS TUN/FakeIP verification.
- [x] Add VMess AEAD UDP sessions with packet-boundary preservation, delayed
  response parsing and TCP/TLS/WS/TLS+WS TUN/FakeIP verification.
- [x] Add native Shadowsocks 2022 AES-256-GCM outbound UDP sessions with
  authenticated replies, replay filtering, restart handling and TUN/FakeIP tests.
- [x] Harden SS2022 inbound UDP replay windows, minimum 60-second session
  retention and reply-task lifecycle; preserve UDP empty payloads and IPv6 support.
- [x] Implement persistent VLESS Vision/XUDP sessions and verify TUN/FakeIP behavior.
- [x] Verify ordinary/Vision REALITY UDP locally and outbound Vision/XUDP
  interoperability with sing-box over TLS and REALITY.
- [x] Broaden external UDP interoperability to Xray and reverse-direction test peers.
- [ ] DEFERRED: verify privileged TUN capture and network changes across
  macOS/Linux/Windows for Blackwire client.
- [x] Add native Hysteria2/TUIC QUIC UDP fragmentation and bounded reassembly.
- [x] Evaluate shared-connection association demultiplexing after the isolated
  per-flow baseline; record [the design and rollout gates](quic-udp-sharing.md).
- [x] Add TUIC association owners, server `Dissociate` controls, hard socket
  admission and timer-driven cleanup before enabling shared connections.
- [x] Add a bounded association registry with generation-scoped IDs, receive
  queues, byte reservations, fragment cleanup and connection-failure fan-out.
- [x] Implement an opt-in TUIC UDP connection pool with one datagram reader.
- [x] Implement an opt-in Hysteria2 UDP pool with owned UDP-required auth/FEC.
- [x] Integrate pool policy with configuration, stored revisions and reload.
- [x] Validate simultaneous flows, cleanup and local sing-box interoperability;
  record dedicated-versus-pooled setup, sockets, memory, latency and loss.
- [x] Add bounded simulated delay/reordering/loss validation and flow recovery
  checks; retain failed traffic gates and measured loss in the report.
- [x] Isolate TUIC delay/reordering behavior with upstream packet observations,
  pool receive/drop counters and Quinn loss telemetry; repeat the comparison.
- [x] Trace TUIC queued/transmitted fragments and peer receive/reassembly; add
  MTU-safe fragmentation and preserve measured peer transport drops.
- [x] Verify first-arrival TUIC peer history-threshold drops and compare
  upstream packet spacing with reordering retained.
- [x] Correlate TUIC request delivery, peer reply acceptance/packing and client
  reads; compare supported peer congestion algorithms.
- [x] Link encrypted relay packets to peer TUIC frames and repeat request-delay
  decomposition to separate pre-relay waits from relay queueing.
- [x] Trace client Quinn datagram queue/packing and congestion/pacing gates;
  reject a packet-loss-threshold-only mitigation with retained evidence.
- [x] Trace Quinn packet/time loss predicates and ACK timing; test an isolated
  time-threshold candidate with repeats, intentional loss and unspaced gates.
- [x] Test shared sender fragment enqueue pacing with a total send/receive
  deadline; retain unspaced reordering, throughput and actual-loss evidence.
- [x] Test bounded Quinn DATAGRAM admission with cancellable backpressure;
  verify queue limits, cancellation recovery and total send/receive deadlines.
- [x] Test encrypted-packet pacing including ACK/control traffic; verify socket
  hashes, no-loss repeats, CUBIC peer compatibility and intentional-loss recovery.
- [x] Trace peer CUBIC ACK/loss/window decisions and observed spurious cutbacks;
  repeat an isolated peer time-threshold experiment with real-loss recovery.
- [x] Test isolated peer packet-number reordering tolerance; repeat no-loss and
  intentional-loss cases with workload throughput and congestion evidence.
- [x] Sweep pooled TUIC flow counts and encrypted-packet pacing rates against
  stock/modified peer loss policies; retain throughput and recovery failures.
- [x] Test bounded admission and stock-peer backlog recovery at 32 flows with
  full-concurrency recovery and queue-inclusive deadline accounting.
- [x] Match exact dropped peer ciphertext to packet loss declarations; measure
  detection latency and repeated full-size recovery under sustained loss.
- [x] Validate multiple pooled generations and handler replacement under impairment,
  including cancellation, full-size recovery and workload throughput in isolated fixtures.
- [x] Exercise application routing reload under impairment and audit submission-order
  effects across old/new flows, including a peer-confirmed in-flight reply.
- [x] Test bounded peer reply dequeue pacing at 2ms/5ms with repeated throughput,
  full-size recovery and per-queue cadence evidence; reject it as sufficient.
- [x] Test encrypted peer socket pacing at 2ms/5ms against a matched 0ms control;
  verify ciphertext delivery, cadence, congestion and full-size recovery tradeoffs.
- [x] Compare QUIC scheduler pacing with strict admission four/two; verify
  pre-accounting waits and reject the tested settings as sufficient mitigations.
- [ ] Mitigate remaining TUIC reply timing/congestion failures; validate bounded
  fragment pacing, throughput and recovery before changing policy.
- [x] Restore the last-known-good listener after runtime-service failure in
  exclusive handover; verify retained/restored SOCKS listeners and cleanup.
- [x] Exercise real MySQL/CLI structural handover during active loss, failed
  activation and rollback; retain packet/cleanup failures and add a no-loss control.
- [x] Route ordinary VLESS UDP through a pinned dispatcher session; verify it
  does not bypass the configured TUIC outbound.
- [x] Drain final TUIC Dissociate controls with bounded retirement, delivery
  acknowledgements, processing grace and retained endpoint admission slots.
- [x] Isolate the peer's pooled-message cleanup identity bug; validate its private
  fix with a failing/passing regression and real MySQL/CLI handover fixtures.
- [x] Exercise final-lease teardown with loss still armed; verify retired peer
  ports/local endpoints and targeted encrypted loss on retired sources.
- [ ] Certify cleanup against unmodified peers and close strict reply-deadline
  gates before production admission.
- [x] Audit server UDP inbound routing; record direct bypasses and routed paths
  in [the bounded audit](udp-inbound-routing-audit.md).
- [x] Route SOCKS5 UDP through shared dispatch with bounded sessions, independent
  replies, route-change retirement and TCP-control cancellation.
- [x] Migrate Trojan UDP inbound to routed sessions while preserving framing,
  authentication, user limits and bounded cancellation.
- [x] Migrate VMess UDP inbound to routed sessions while preserving AEAD datagrams,
  authentication, user limits and bounded cleanup.
- [x] Migrate SS2022 UDP inbound with independent replay retention, authenticated
  roaming, synchronized reply IDs and listener-wide flow/request-byte limits.
- [x] Migrate Mux.Cool UDP/XUDP to bounded routed flows, preserving session IDs,
  one active GlobalID, reply framing and bounded End/cancellation behavior.
- [x] Migrate native TUIC UDP inbound while preserving Dissociate, reassembly,
  tombstones and pre-open routed/direct-socket admission limits.
- [x] Extend Hysteria2 UDP inbound to persistent routed sessions with independent
  replies and bounded ownership, replacing its one-reply roundtrip path.
- [ ] Validate real WAN behavior and broader peers before reconsidering the
  dedicated-connection default; client/TUN rollout validation is deferred.
- [x] Audit app/core/protocol resolver consumers and TUN DNS/FakeIP behavior;
  record policy gaps and remaining bootstrap/runtime verification.
- [x] Separate DNS upstream construction/socket transport from Blackwire
  resolver cache and FakeIP policy; retain a lookup transport interface.
- [x] Consolidate DNS caches and define bounded positive/negative TTL policy.
- [x] Make resolver construction and routing fallback choices explicit runtime
  policy; share foreground/prefetch lookup logic while preserving defaults.
- [x] Integrate fallback policy into configuration/stored revisions and verify reload classification and persistence.
- [x] Centralize audited real destination lookups while preserving outbound
  address selection and keeping server/upstream bootstrap separate.
- [x] Define upstream-selection/client-subnet policy: preserve adaptive defaults,
  offer ordered serial attempts, and explicitly keep ECS disabled.
- [x] Make the DNS module own FakeIP query/filter decisions; normalize names,
  enforce bypass on allocation, and define IPv4-only AAAA suppression.
- [x] Wire client intercepted address DNS on UDP/TCP, with TTL/non-address
  handling and startup/shutdown lifecycle.
- [x] Add generic DNS record forwarding and upstream error-code preservation.
- [ ] DEFERRED: verify privileged TUN DNS capture and finish macOS IPv6/Windows
  capture for Blackwire client.
- [x] Integrate DNS policy without a competing outbound-selection engine.

The [sniffing and DNS audit](dns-sniff-audit.md) records the inspected paths,
consumer behavior, and ordered follow-ups. Fixed FakeDNS-only stream waiting,
buffered sniff configuration guards, protocol-specific overrides, and TLS SNI
length boundaries. All 109 app unit tests passed. QUIC sniffing, proxy-outbound UDP
session adoption and encrypted-upstream interoperability remain open; subsequent
milestones below complete cache ownership and fallback policy integration.

- [x] Preserve DNS upstream ports and separate encrypted server names from
  endpoint authorities. UDP/TCP/bare-address lookups verified with local DNS
  responders; TLS/HTTPS configuration, IPv6, path/query and malformed authority
  checks passed. All 114 app tests, workspace compilation, strict app Clippy,
  formatting and diff checks passed. Live encrypted-upstream interop remains open.

DNS transport extraction is implemented in `dns/upstream.rs`, `dns/transport.rs`,
and `dns/runtime.rs`. `DnsResolver` wraps an injectable `DnsTransport`, and
Hickory's TCP/UDP hooks use the common protected dialer. Local binds, UDP socket
semantics, and Hickory's default TCP deadline are preserved. The subsequent
cache milestone below consolidates storage; OS hostname bootstrap still needs
separate policy work.
118 app and 47 common tests passed (165 total), along with workspace compilation,
strict app/common Clippy, formatting and diff checks. Explicit upstream and
client-subnet policy are defined in the subsequent query-policy milestone.

DNS cache consolidation is implemented: one 512-entry LRU cache in the resolver,
no outer module cache, and Hickory response caching disabled. Positive expiry
comes from transport metadata with a 300s cap (60s without metadata); negative
expiry uses SOA-derived metadata when available with a 5s cap/fallback. Zero and
expired TTLs are not retained. `DnsTransport::lookup` implementations remain
compatible through a default metadata method, and FakeIP behavior is unchanged.
123 app tests passed, including local DNS zero-TTL/cache verification, bounded
LRU behavior, and positive/negative expiry handling. Workspace compilation,
strict app Clippy, formatting and diff checks passed.

Explicit fallback is implemented in `dns/policy.rs`. Default flags preserve
system fallback for invalid upstreams and routing errors/timeouts, with no
prefetch fallback on configured-lookup timeout. Strict runtime constructors
disable those choices; shared routing lookup code preserves deadlines and
destination ports. Empty upstream lists still select system DNS directly, and
OS hostname bootstrap/protocol-specific resolvers remain separate work. 129 app
tests passed, along with workspace compilation, strict app Clippy, formatting
and diff checks.

Fallback policy is now part of `DnsConfig.fallback`, using camelCase flag names.
Omitting it preserves legacy JSON shape and behavior. MySQL migration 0017 adds
the four flags with compatible defaults, revision forks copy them, and snapshots
and CLI imports retain them. Routing/DNS API writes use `dnsFallback`: omission
preserves the previous policy; an explicit empty object restores defaults.
Runtime construction reads this policy. DNS upstream/policy changes require a
prepared replacement instance because DNS is captured during instance creation;
routing-only edits remain hot-swappable. Dedicated checks cover construction,
JSON compatibility, revision persistence, and handover classification.
Config/store/core/app library suites and 37 core production-readiness tests
passed. A disposable MySQL 8.4 integration test verified migrations, strict and
mixed flags, snapshot reconstruction, revision preservation, and default reset.
Workspace compilation, strict package Clippy, frontend typechecking, formatting,
and diff checks passed. Live traffic handover remains outside this milestone.

Destination resolution now uses a shared borrowed `DestinationResolver` in
`dns/destination.rs`. Dispatcher probes/prefetch, Freedom, VLESS/Trojan/SS2022 UDP,
and the system-only VLESS mux/SOCKS5/VMess UDP helpers use this interface. Traffic
queries keep their existing error behavior; routing queries keep policy-controlled
fallback and deadlines. UDP first-answer/IPv4 preference and Freedom's family
strategy/Happy Eyeballs remain intact. Literal addresses bypass lookup, results
preserve ports and order, and all configured consumers share the module cache.
System-only handlers retain that choice. Upstream and proxy-server hostname
bootstrap are separate paths; TUN UDP dispatcher integration is recorded below, and the
query-policy milestone below defines upstream/client-subnet behavior.
133 app and 100 protocol unit tests passed.
Workspace compilation, strict app/protocol Clippy, formatting, and diff checks
passed.

The [DNS query policy](dns-policy.md) defines scheduling, error handling, cache
ownership, client-subnet behavior, and bootstrap boundaries. `DnsConfig.query`
supports adaptive scheduling or ordered attempts through Hickory; default JSON
shape and existing scheduling remain compatible. Client subnet accepts only
`disabled`, with wire checks ensuring no ECS option and unsupported modes
rejected. Migration 0018, snapshots, revision forks, CLI imports, and API writes
preserve selection. Query-policy changes use prepared instance handover. This
does not enable ECS, DNS routing rules, or DNS-over-outbound transport.
Validation: 137 app, 35 config, 20 core, and 3 store library tests passed; the
database-only test also passed in a disposable MySQL 8.4 instance. Wire checks
cover adaptive parallel queries, ordered first-upstream success, connection
refusal failover, DNS error propagation, and EDNS without ECS. Workspace
compilation, strict package Clippy, frontend typechecking, formatting, and diff
checks passed. The disposable database was removed.

FakeIP query/filter ownership is implemented in `dns/interception.rs` and
`DnsModule`. Allocation enforces bypass internally, canonicalizes names, and
avoids literals/empty names. Intercepted A queries synthesize IPv4 only for
eligible names; intercepted AAAA queries return no data without allocation or
real lookup. Bypassed/disabled queries use the real cache and requested family.
Filtered names consume no pool slots, reverse metadata uses canonical names,
and no-host pools are rejected. The [DNS policy](dns-policy.md) defines this
boundary. Existing core localhost bypass remains. Listener wiring, response
TTLs, non-address records, persisted mappings, and TUN capture remain pending.
Validation: all 143 app tests passed, including filter enforcement, canonical
mapping reuse, concurrent name variants, zero allocation/lookup for eligible
AAAA, real-family/cache behavior, failure propagation, literal bypass, and
no-host pool rejection. Workspace compilation, strict app Clippy, formatting,
and diff checks passed.

The intercepted listener in `dns/listener.rs` is now wired into the client using
the runtime's shared DNS module. UDP/TCP bind both loopback families before TUN
startup; shutdown removes TUN capture before closing DNS. A/AAAA policy outcomes
are encoded with TTL 0, unsupported records receive NOTIMP, and errors have
explicit responses. UDP truncation/TCP retry, TCP framing, EDNS option stripping,
bounded jobs/deadlines, bind failure, and drop cleanup are covered. Linux DNS
redirects exclude protected marks for UDP/TCP; macOS TCP DNS is ordered ahead of
generic TCP capture. Privileged capture, macOS IPv6/Windows DNS integration,
generic record forwarding, and upstream error-code preservation remain pending.
Validation: 149 app, 5 client, 20 core library tests and 9 route-generation tests
passed. The client integration fixture verifies a wire DNS answer shares FakeIP
reverse state with the core instance without installing TUN routes. Workspace
compilation, strict app/client/core/transport Clippy, formatting, and diff checks
passed. Privileged TUN capture was not exercised.
All 37 core production-readiness tests also passed.

### TUN UDP dispatcher integration

The client now supplies the same `Instance` dispatcher to `TunRuntime`, using
its configured loopback SOCKS inbound tag so existing inbound routing rules
apply. Captured UDP flows have bounded 64-datagram queues and one worker per
client/destination tuple. Workers invoke the shared routing/FakeIP path; errors
never fall back to direct sockets. Responses retain the original TUN peer tuple,
including FakeIP, and datagrams within a flow are processed in order. Routing
is evaluated per datagram, so routing updates affect existing flows.

Capacity eviction, idle eviction, network-change clearing, and table drop abort
workers, including blocked outbound calls and TUN response writes. Standalone
`TunRuntime::new` / `UdpNatTable::new` preserve the explicit direct compatibility
mode; the client always selects dispatcher mode.

The first integration used the existing one-reply outbound roundtrip API with a
10-second dispatch deadline. The following session milestone adds persistent
Freedom/direct UDP and a later milestone adds Trojan outbound associations.
Remaining outbounds keep their existing UDP capabilities. Neither
milestone claims privileged TUN or cross-platform runtime validation.

Tests cover real dispatcher routing/FakeIP restoration, ordered flow reuse,
fail-closed errors and recovery, bounded queues, eviction/drop cancellation,
IPv6 reply construction, and a wire roundtrip through an actual core `Instance`
without installing OS routes. Validation: 145 transport, 20 core, and 6 client
library tests passed (171 total). Workspace compilation, strict transport/core/
client Clippy, formatting, and diff whitespace checks passed.

### Persistent UDP sessions

`UdpOutboundSession` separates send and receive operations and requires concurrent
I/O, cancellation-safe receive, and resource cleanup on drop. Outbounds return
an optional session; implementations without one retain their existing roundtrip
behavior. Session-open/send/receive errors never trigger roundtrip or direct
bypass fallback, and a later datagram may open a replacement association.

Freedom/direct UDP implements a connected, protected socket using existing DNS
resolution, family selection, literal-IPv6 rejection, and loopback restrictions.
A TUN flow reuses its source port, can send without waiting for a reply, and accepts
multiple or unsolicited responses from its connected peer, including empty
payloads. Trojan, native Hysteria2/TUIC and ordinary VLESS session adoption are
described below; VMess and native Shadowsocks 2022 adoption are also recorded
below. VLESS Vision/XUDP remains pending.

The dispatcher exposes prepared UDP routes through the same routing/FakeIP path
as datagram dispatch. TUN rechecks that route per send and retires a session when
its destination, outbound tag, or handler identity changes. Each session owns one
independent reader; flow eviction, network-change clearing, and table drop abort
it, including a blocked TUN write. Received packets refresh idle activity, and
replies retain the original TUN peer tuple after FakeIP restoration. Routing/open/
send work keeps the 10-second deadline; receive waits until data, failure, or flow
cleanup. DNS remains fixed for an association until it is reopened.

Validation includes IPv4/IPv6 wire checks through a real Instance proving stable
source ports, multiple sends before any response, and more replies than requests.
Additional checks cover foreign-peer filtering, zero-length datagrams, policy
rejection before binding, session reuse/FakeIP, route changes, fail-closed session
opens, receive-error recovery, activity refresh, and cancellation during blocked
response writes. The app (149), transport (147), and client (7) library suites
passed, as did the protocol library suite. Workspace compilation, strict app/
protocol/transport/client Clippy, formatting, and diff whitespace checks passed.
Privileged TUN and platform runtime validation remain pending.

### Trojan outbound UDP session adoption

Both plain `TrojanOutbound` and `TransportTrojanOutbound` now open one authenticated
UDP ASSOCIATE stream per routed flow. The shared stream helper composes with the
existing security/transport connector; wire fixtures cover TCP, TLS, WebSocket,
and TLS plus WebSocket. Datagrams use the existing SOCKS5-address/length/CRLF
codec and 8192-byte payload limit. Unencodable targets are rejected before dialing.

Separate reader/writer state allows sends without waiting for a reply and receives
multiple or unsolicited frames. The receive accumulator distinguishes incomplete
frames from malformed headers, retains partial bytes across cancellation, handles
coalesced frames, and fails closed on malformed/oversized/truncated input. A
cancelled partial send poisons its writer so a later frame cannot corrupt the
stream. Dropping the session closes the stream without detached tasks.

Tests cover IPv4/IPv6/domain framing, empty and maximum-length payloads, cancellation
at every frame boundary, cancelled writes, malformed frames, and a core Instance /
TUN fixture proving FakeIP restoration, two sends on one association, extra replies,
and cleanup across all four tested transport combinations. TLS fixtures use an
explicit test-only insecure setting with a generated certificate. No external
Trojan/Xray interoperability or privileged OS capture is claimed. Existing inbound
Trojan UDP relay and legacy datagram-dispatch APIs are unchanged; this milestone
adds outbound sessions for the session-capable TUN path.

Validation: 107 protocol, 21 core, and 7 client library tests passed (135 total).
Workspace compilation, strict protocol/core Clippy, formatting, and diff whitespace
checks passed.

### Native Hysteria2 and TUIC outbound UDP sessions

Both outbound handlers now expose their existing native UDP helpers through
`UdpOutboundSession`. Each TUN flow owns one authenticated QUIC connection and
association, reused for all of its sends with an independent receive path.
Connections are deliberately isolated per flow; sharing the TCP client connection
would require a connection-wide datagram demultiplexer to avoid competing readers.
Protected endpoint construction and configured certificate/UDP policy are retained.

Local UDP disable flags reject opening before dialing. Hysteria2 also rejects a
peer advertising UDP disabled in its HTTP/3 auth response. Its auth driver now has
an abort-on-drop owner from task creation, including auth setup errors, timeouts
and cancellation. UDP session drop closes QUIC and aborts the driver. TUIC UDP
drop closes its dedicated QUIC connection, releasing server-side associations.

Both receive paths filter association/session IDs. Hysteria2 retains all decoded
payloads rather than taking only the first FEC result and continues past metadata-
only frames. Production FEC remains disabled. Native fragmentation and bounded
reassembly were added in the subsequent milestone below. Shared-connection
association multiplexing remains future work.

Local QUIC wire fixtures verify auth exchanges, two sends on one association,
multiple/empty replies, foreign-ID filtering, FakeIP restoration through the shared
dispatcher/TUN table, cancellation of idle receive, oversize-send recovery,
incomplete-fragment withholding, and connection closure on flow cleanup. Auth failure fixtures
verify remote UDP rejection and that invalid HTTP/3 auth headers release their
driver/connection. These are generated-certificate loopback fixtures, not external
interoperability or privileged TUN validation.

Validation: 152 transport, 21 core, and 7 client library tests passed (180 total).
Workspace compilation, strict transport Clippy, formatting and diff checks passed.

### Configuration, capabilities, and validation

- [x] Declare protocol, transport, and security capabilities and constraints.
- [x] Reject unsupported REALITY transports, Vision/mux combinations, and
  QUIC-only protocol/TCP combinations before startup.
- [ ] Design one Blackwire schema with network, security, transport, and protocol
  concerns; specify migrations for existing configuration and stored revisions.
- [x] Establish regression and interop baselines for each subsequent refactor.
- [ ] Verify hot reload and revision behavior after configuration integration.

Completion gate: existing behavior uses shared foundations, configuration
compatibility is explicit, and regression checks pass. The first TCP extraction
does not complete Phase 1.

### First extraction validation

Validated locally on macOS:

- Common unit suite: 44 passed.
- Transport unit suite: 135 passed; the HTTPUpgrade regression also passed
  after adding bounded test deadlines.
- Workspace compilation check with the locked dependency graph: passed.
- Common/transport library and test Clippy checks with warnings denied: passed.
- Formatting and diff whitespace checks: passed.

Linux routing marks/TCP Fast Open and Windows interface protection retain their
platform-specific implementations; runtime validation on those platforms remains
pending. This extraction does not promote any feature to externally proven support.

### Socket audit and UDP policy boundary

The follow-up audit covered explicit TCP/UDP constructors, aliases, and Quinn
endpoint construction under `crates/`. Direct source searches were used before
the graph index was restored. This does not establish completeness for sockets
created inside third-party libraries.

| Path | Classification and handling |
| --- | --- |
| Plain VLESS/Trojan TCP outbound handlers | Use `tcp_connect` for ordinary and early-payload connections |
| VLESS UDP and mux/XUDP sockets | Use `udp_bind`; framing and session handling remain in the protocol |
| Trojan, SOCKS5, VMess, SS2022 external UDP relay sockets | Use `udp_bind` |
| Freedom UDP roundtrips | Use the same helper instead of separate bind/protect calls |
| TUIC external UDP sessions | Use `udp_bind`; keep existing session reuse |
| TUN UDP NAT bypass sockets | Use `Dialer::bind_udp` with the existing mark override |
| Hysteria2/TUIC QUIC client endpoints | Keep tuned socket creation, then apply `protect_std_udp_socket` before Quinn starts |
| QUIC server sockets | Keep listener-specific buffer/reuse-port/shard tuning |
| SOCKS5 UDP association and SS2022 inbound listener sockets | Keep listener bind paths |
| Local TUN-to-SOCKS TCP bridge | Keep local connect path; physical-interface protection is inappropriate for this loopback bridge |
| Test sockets | Keep direct loopback constructors |
| Hickory DNS sockets and system bootstrap lookups | Shared protected runtime and explicit system-lookup boundary; platform validation remains open |

`SocketConfig` supplies the UDP subset: routing mark and optional buffer sizes.
`Dialer::bind_udp` returns a socket only after protection is applied. TCP-only
options are not applied to UDP. NAT, protocol framing, and QUIC tuning remain
with their existing owners. The standard and Tokio UDP protection helpers share
the same platform implementation.

Regression tests reproduced macOS `EINVAL` when applying `IPV6_BOUND_IF` to an
IPv4 socket. Protection now selects the matching family, accepts a valid loopback
interface for both socket types/families, and rejects invalid interfaces.

Follow-up validation on macOS: 47 common, 100 protocol, and 135 transport unit
tests passed, plus 21 protocol and 23 transport production-readiness tests
(326 tests total). Workspace compilation, strict Clippy for the three affected
libraries/tests, formatting, and diff whitespace checks passed. Linux and Windows
runtime checks and external-client matrix evidence remain pending.

## Phase 2 — Security and networking improvements

- [ ] Add ECH through the security layer.
- [ ] Add certificate and SPKI/public-key pinning.
- [x] Add QUIC sniffing into shared metadata.
- [ ] Extend interface and source-IP binding where supported.
- [ ] Complete TCP Fast Open platform coverage and configuration.
- [ ] Add MPTCP and network namespaces with platform validation.
- [ ] Improve Happy Eyeballs behavior.
- [ ] Verify security combinations, platform constraints, and failure behavior.
- [ ] Add DoQ through the shared resolver.

Completion gate: supported combinations have tests and documented platform limits.

## Phase 3 — Client and TUN maturity — deferred

Deferred until the user reactivates Blackwire client development or releases.
The shared-resolver DoQ task is retained in the active core backlog below.

- [ ] Add process, UID, and package routing.
- [ ] Add interface inclusion/exclusion.
- [ ] Add route CIDR inclusion/exclusion.
- [ ] Add advanced UDP NAT policy.
- [ ] Verify shared routing and DNS behavior across supported client platforms.

Completion gate: TUN features use shared services and have routing/DNS/UDP tests.

## Phase 4 — Modern Xray compatibility

- [ ] Implement VLESS Encryption as a connection wrapper.
- [ ] Add X25519MLKEM768 where applicable and supported.
- [ ] Update REALITY behavior against explicitly targeted upstream versions.
- [ ] Add external interoperability evidence for each supported combination.
- [ ] Evaluate WireGuard, AnyTLS, and MASQUE after the core roadmap.

Completion gate: wire behavior interoperates with targeted versions and passes
capability validation. Follow the existing feature-matrix/release promotion rules.

## Scope boundaries

Keep the core protocol set: VLESS, Trojan, VMess, Shadowsocks 2022, Hysteria2,
and TUIC. New protocols require a demonstrated need and maintenance capacity.

Preserve working VLESS codec, XUDP, Vision, XHTTP, REALITY server fundamentals,
Hysteria2, TUIC, MySQL revisions, hot reload, and UI architecture. Change them
when tests or concrete requirements reveal a problem.

Keep VLESS focused on authentication, addons, commands, destination, UDP/XUDP,
mux, and Vision integration. Compose independent security wrappers rather than
creating protocol-specific security implementations.

Related: [roadmap.md](roadmap.md), [feature-matrix.md](feature-matrix.md),
[xray-parity-source-of-truth.md](xray-parity-source-of-truth.md).


### Ordinary VLESS outbound UDP sessions

Plain, transport-wrapped and REALITY VLESS outbound adapters now expose a
persistent destination-bound session. Ordinary CMD_UDP carries the destination
once in the request header, then a two-byte big-endian payload length and payload
per packet. The inbound relay now uses that same framing and one protected,
connected UDP socket, with independent upload/download and shared DNS resolution.
This replaces its prior per-packet address parsing and timed payload reads; the
old unused UDP-header/payload/writer helpers have been removed.

The opener flushes the request without waiting for a response header, because a
peer may buffer that header until its first UDP reply. Receive retains partial
response headers, addons and packet bytes across cancellation, handles coalesced
packets, and rejects bad versions and truncated records. A cancelled partial send
closes the writer logically to prevent a later frame corrupting the stream;
oversized payload validation leaves the writer usable. The wire length field
allows 65535 bytes; platform UDP limits and upstream buffer limits may be smaller.
Empty frames are covered locally; external empty-datagram interoperability is
not claimed. Session drop releases the stream without background tasks.

Nonempty outbound flow is rejected before dialing; inbound ordinary UDP also
rejects nonempty flow. Vision/XUDP is a separate pending implementation. Ordinary
empty-flow requests remain possible for inbound accounts configured with Vision.
Framing and buffered-response behavior were checked against primary Xray source:
[UDP length encoding](https://github.com/XTLS/Xray-core/blob/main/proxy/vless/encoding/addons.go),
[request header](https://github.com/XTLS/Xray-core/blob/main/proxy/vless/encoding/encoding.go),
and [inbound flow/response handling](https://github.com/XTLS/Xray-core/blob/main/proxy/vless/inbound/inbound.go).

Local tests cover domain/IPv4/IPv6 request headers, delayed responses, multiple
sends before replies, extra/empty replies, every partial-response split,
maximum wire lengths, truncated records, cancelled partial writes, flow rejection
before connect, and socket reuse/EOF cleanup. Instance/dispatcher/TUN fixtures
exercise TCP, TLS, WS and TLS+WS with FakeIP tuple preservation and flow cleanup.
REALITY is wired to the shared session helper but has no UDP wire fixture yet.
External Xray interoperability and privileged platform capture remain pending.


### VMess AEAD outbound UDP sessions

Plain and transport-wrapped VMess outbounds now expose persistent CMD_UDP
sessions. Each association sends one authenticated request with its fixed
restored destination. Sends and receives are independent; response-header
parsing is deferred to receive so opening never waits for the first reply.
Its persistent parser authenticates the encrypted length and header, validates
response V, bounds allocation and rejects unsupported response options/commands.
Header bytes and body chunks survive cancelled reads, including cancellation
between chunk size and ciphertext. A cancelled partial send closes the writer
logically; invalid payload validation leaves it usable. Drop closes the stream
without background tasks.

UDP mode in VmessStream delivers one complete decrypted chunk per read, rejects
undersized receive buffers and truncated ciphertext, and stops both directions
before the 16-bit body nonce counter would be reused. TCP framing behavior is
unchanged. The inbound UDP relay now uses that mode with a full datagram buffer,
retaining its protected connected socket, system-selected DestinationResolver,
traffic accounting, idle timeout and user limits. It skips empty UDP replies.

Outbound sends are limited to 1..=2030 bytes: Xray's 2048-byte packet buffer minus
the two-byte size and 16-byte AES-GCM tag. Optional inbound padding/authenticated
length reduces its response limit further. Oversized outgoing packets fail
rather than splitting into separate datagrams. Empty chunks mean EOF on this
wire, so empty outgoing UDP datagrams are explicitly unsupported. UDP fragmentation
and larger-packet interoperability remain pending. This is checked against
[Xray VMess client encoding](https://github.com/XTLS/Xray-core/blob/main/proxy/vmess/encoding/client.go)
and [packet reader/writer](https://github.com/XTLS/Xray-core/blob/main/common/crypto/auth.go);
no external Xray process interoperability is claimed.

Five session tests cover opening before response, multiple sends before replies,
extra replies, all 60 partial header/body boundaries using an independent AES-GCM
body fixture, damaged headers/ciphertext, V mismatch, EOF/truncation, invalid sends,
cancelled partial writes and maximum packet size. A stream regression exercises
the final unique nonce and rejection of the next read/write. The inbound fixture
checks two packets reuse one UDP source port and receive three replies.
Instance/dispatcher/TUN tests add VMess TCP, TLS, WS and TLS+WS with preserved
FakeIP tuples and cleanup. gRPC and other stream transports use the same adapter
but do not yet have UDP fixtures; privileged platform capture remains pending.


### Native Shadowsocks 2022 outbound UDP sessions

Ss2022Outbound now opens one protected connected UDP socket per prepared route,
with a random client session ID and monotonically increasing packet IDs starting
at zero. The existing AES-256-GCM/SIP022 encoder carries the restored destination
in each encrypted packet. Sends and receives are independent. Packet IDs are
reserved before sending, so cancellation or send failure never reuses a nonce;
the final u64 ID is allowed once and subsequent sends fail instead of wrapping.
No background tasks are created; the last session reference releases its socket.

Response decoding authenticates the body, checks server type, timestamp (+/-30s),
client-session association, separate server ID, padding and SOCKS5 source address
before changing replay state. Invalid or unrelated packets are discarded while
waiting for a valid reply. Connected UDP filters foreign endpoints. Each server
session has a bounded 1024-packet sliding window that permits unseen out-of-order
replies and rejects duplicates/old packets. Current and previous server sessions
are retained together; another replacement is rejected until the previous
session's last accepted reply is at least 60 seconds old. This supports server
restarts while retaining replay protection as described in
[SIP022 UDP](https://shadowsocks.org/doc/sip022.html).

Outgoing encrypted datagrams are bounded to 65507 wire bytes, including address
and encryption overhead. The encoder maximum is tested for IPv4, IPv6 and domain
addresses; actual socket tests use smaller payloads because OS/path limits can
be lower (the macOS test host rejected a 65507-byte datagram). Empty requests and
replies are supported by the outbound codec/session; inbound empty-payload
support is completed in the following milestone. Only the already-supported
2022-blake3-aes-256-gcm method is covered; other ciphers, identity chains and
protocol fragmentation are not added.

Six new protocol tests verify socket/session reuse, packet IDs, extra/empty
replies, independent AES-ECB/GCM response fixtures, semantic/authentication
failure without replay-state mutation, duplicates, out-of-order packets,
foreign-endpoint filtering, receive cancellation, size validation, counter
exhaustion, window boundary jumps and server-session retention. A new core
Instance/dispatcher/TUN fixture uses a local DNS responder and the existing native
SS2022 inbound relay to verify domain restoration, original FakeIP reply tuples,
one reused upstream source port, multiple replies and flow clearing.

Validation: 155 protocol/core/client library tests pass; strict protocol/core
Clippy, workspace compilation, formatting and diff checks pass. External process
interoperability and privileged platform capture remain pending. The pre-existing
SS2022 inbound ignored client packet IDs, used a 30-second idle lifetime,
and detached reply tasks at this milestone. The following milestone resolves
those gaps; the outbound milestone above claims outbound replay protection only.


## SS2022 inbound UDP hardening

Completed the inbound replay and lifecycle milestone. Authenticated client
packets use the same bounded 1024-packet replay window as outbound replies.
Session keys include both the PSK and client session ID. Validation and replay
checks happen before DNS, socket creation, address roaming or activity updates;
failed downstream operations retain the consumed packet ID.

Replay state and its upstream socket remain until 60 seconds of inactivity.
Both accepted requests and upstream replies refresh activity. At the 4096-session
limit, new sessions are rejected instead of evicting recent replay state;
existing sessions continue, and expired slots can admit new sessions. Both the
portable receive loop and Linux batch loop reap idle entries periodically.
Entries own abort-on-drop reply tasks, so expiry and relay cancellation release
the listener and upstream sockets. A single table timer controls expiry, avoiding
an independent reader timeout that could leave an active entry without a reader.
Server reply counters stop before wrapping, and server IDs differ from client IDs.

The shared socket helper binds a protected dual-stack UDP association socket.
IPv4 requests use mapped addresses and IPv4 reply addresses are normalized; IPv6
requests use the same socket and session. Only unsupported IPv6 socket creation
falls back to a protected IPv4 socket; protection errors remain fatal. Empty
requests and replies are forwarded as datagrams.

Five new protocol tests cover authenticated malformed packets without replay
mutation, duplicate/out-of-order IDs and client roaming, empty payloads,
60-second retention and expiry cleanup, full-table admission behavior, mixed
IPv4/IPv6 socket/session reuse, and relay cancellation without detached tasks.
Linux batch runtime, Windows runtime, external-process interoperability and
privileged platform capture remain pending.

Validation: 207 common/protocol/core/client library tests pass, including the five
new inbound fixtures. Strict common/protocol/core Clippy, workspace compilation,
formatting and diff checks pass. The MCP graph was refreshed after the edits;
coverage reports matching source metadata with no recorded gaps for the six
changed code files.


## VLESS Vision/XUDP and REALITY UDP sessions

Completed persistent Vision/XUDP adoption. Empty-flow VLESS keeps its ordinary
fixed-destination UDP framing. Vision UDP sends a VLESS mux request with the
normalized `xtls-rprx-vision` flow, then Vision-wrapped session-0 XUDP `New`
metadata with an association ID and `Keep` frames with the restored destination.
The wire behavior follows [Xray VLESS outbound](https://github.com/XTLS/Xray-core/blob/main/proxy/vless/outbound/outbound.go)
and [Xray XUDP](https://github.com/XTLS/Xray-core/blob/main/common/xudp/xudp.go).
Each TUN flow owns one connection; cross-connection GlobalID migration and shared
connection multiplexing are not implemented. No new outbound destination lookup
is introduced. Plain Vision and Vision over WebSocket are rejected before dialing;
TLS-over-TCP and REALITY adapters use the session. Standard Vision rejects UDP/443;
`xtls-rprx-vision-udp443` explicitly allows it while sending the normalized flow.

The response header is parsed lazily below Vision, so opening the association
never waits for a peer that withholds its response until payload arrives. Partial
response headers, Vision content and mux frames survive receive cancellation.
Oversized sends fail before writing; partial/cancelled writes close the writer.
Replies retain per-packet source addresses, control frames are consumed, unrelated
session IDs are discarded, and terminal/malformed input closes the reader.

Fixed the shared Vision writer's END transition: after ending padding, later
writes remain raw inside the outer transport instead of adding headers the peer
would interpret as data. Vision content blocks and mux data lengths now respect
their 16-bit limits. VLESS mux UDP uses the inbound's shared DNS module when
configured, preserves empty New/Keep datagrams and replies, applies authenticated
UDP bandwidth/statistics hooks, and owns abort-on-drop reply tasks. Error returns,
session replacement and cancellation release those tasks. Vision mux rejects TCP
sub-connections.

Seven new protocol tests verify XUDP wire bytes for all address families, multiple
and empty datagrams, per-reply source metadata, every partial response boundary,
size limits and cancelled sends, control/foreign sessions, malformed/closed peers,
UDP/443 policy, and inbound reply-task cleanup after errors or cancellation.
The core fixture runs six loopback combinations: Vision over TLS and ordinary/
Vision UDP over REALITY, each with IPv4 and IPv6 upstreams. Local DNS restores the
FakeIP destination; actual VLESS inbounds and UDP peers verify two requests reuse
one source port, extra/empty replies retain the original FakeIP tuple, and flow
clearing closes the association. These tests install no privileged routes.

An opt-in process fixture also passes with the installed sing-box 1.13.13 over
both TLS and REALITY: Blackwire TUN sends two requests through sing-box and receives
three independent replies from a local UDP peer. It uses disposable local keys
and certificates and terminates its child processes. Run it with:

```sh
BLACKWIRE_SING_BOX=/path/to/sing-box cargo test -p blackwire-core sing_box_vision --lib --locked -- --ignored
```

Privileged TUN capture, Linux/Windows runtime verification, reverse-direction
external clients, Xray process interoperability and external empty/max-size
packet behavior remain pending. The local and process fixtures do not claim those
platform or peer behaviors.

Validation: 215 common/protocol/core/client library tests pass; the opt-in
sing-box TLS/REALITY process test also passes when explicitly selected. Strict
common/protocol/core Clippy, workspace compilation, formatting and diff checks
pass. MCP coverage is refreshed for the changed protocol/common/core files.

### Native QUIC UDP fragmentation and reassembly

Hysteria2 and TUIC native UDP clients and servers split complete packets using
Quinn's negotiated datagram limit, then reassemble before returning a client reply
or forwarding an inbound packet. Hysteria2 repeats the destination in each fragment;
TUIC v5 includes it only in fragment zero and uses the None address in continuations.
Wire layouts follow the [Hysteria2 protocol](https://v2.hysteria.network/docs/developers/Protocol/)
and [TUIC v5 specification](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md).

Each connection owns its reassembly state, keyed by association/session and packet
ID. Bounds are 64 incomplete packets, 1 MiB of buffered payload, 65,507 bytes per
complete UDP packet, and the protocols' 255-fragment limit. Incomplete assemblies
expire after five seconds from their first fragment, reclaimed on the next received
fragment or connection drop. Identical duplicates do not extend that deadline;
conflicting counts, destinations, duplicate contents, malformed dimensions and
oversized assemblies are discarded. Out-of-order fragments and empty payloads
preserve packet boundaries. Client receive cancellation retains pending assemblies.
No partial packet is forwarded; loss or a send failure during a fragment burst can
still prevent delivery, as expected for native UDP.

Hysteria2 native fragments bypass the experimental FEC decoder's whole-packet
seen set. FEC protection remains limited to unfragmented packets, with parity
checked against the datagram limit. Production FEC remains disabled. This milestone
keeps dedicated connections per outbound flow; shared-connection demultiplexing,
TUIC stream-mode UDP, external peer interop and privileged capture remain separate.

Validation: loopback QUIC fixtures exchange 65,507-byte packets with reverse-order
replies, duplicate and foreign-ID filtering, and cancellation during reassembly.
Codec tests cover IPv4, IPv6 and domains, empty packets, the maximum size, invalid
sizes and fragment-count limits. Shared-buffer tests cover conflicts, capacity and
expiry. Real Hysteria2/TUIC servers relay 8 KiB UDP echo packets and remain usable
for small packets afterward. This macOS host has `net.inet.udp.maxdgram=9216`, so
maximum-size socket forwarding was not validated here; maximum-size protocol
reassembly is tested independently of that OS limit.

Checks passed: 158 default transport tests, 30 core/client library tests (one
opt-in external interop test skipped), and three native integration tests. The
experimental-FEC build passed 165 transport tests and both Hysteria2 integration
tests. Strict transport/core Clippy passed with experimental FEC enabled; formatting
and CRLF-aware diff checks passed. Codebase Memory was refreshed and all nine
changed transport/test code paths have matching metadata with no recorded gaps.
Graph evidence remains best effort; exact source was used for conditional FEC
implementations and generic reassembler calls.

### Shared QUIC connection evaluation

The [evaluation](quic-udp-sharing.md) recommends an opt-in, handler-owned UDP pool
with one connection reader and independent bounded association queues. Dedicated
connections remain the current implementation and default. The audit identified
TUIC server dissociation/association ownership and hard socket admission as
prerequisites; Hysteria2's UDP capability check and HTTP/3 owner must move into
the pooled generation. Sharing the existing TCP cache is deferred. The checklist
above separates the completed evaluation from pending implementation and rollout.

Validation for this documentation milestone: Verify-tier graph evidence and direct
source checks against the existing implementations, plus current protocol specs.
No runtime code changed; no new runtime tests or performance claims are made.

### TUIC association cleanup prerequisites

The native UDP inbound now owns one task per association with serialized sends
and one persistent socket reader per address family. This removes per-packet
receive competition and forwards multiple or delayed replies without requiring
another outbound packet. Reply packet IDs are generated independently for the
association's receive direction rather than copied from a request.

After authentication, the connection-owned UDP service accepts bounded control
streams. Exact TUIC v5 `Dissociate` commands retire the association, abort its task,
release both socket families and purge its incomplete fragments. Closed IDs are
tracked in an 8 KiB bitset for the connection lifetime, so queued sends and late
packets cannot recreate them. Heartbeat datagrams are recognized separately.

Admission is bounded to 256 association tasks, 512 socket reservations acquired
before binding, 16 queued packets per association, and 2 MiB of aggregate pending
outbound payload retained through each send. Control parsing has at most 16 tasks,
a four-byte input bound and a five-second deadline. Existing reassembly bounds
remain in force. A one-second sweep retires associations after 60 seconds without
packet activity, including inbound replies, and expires incomplete fragments.
Idle expiry permits later packets to start a new association; explicit dissociation
keeps its ID closed until the connection ends.

A connection service owner aborts on drop; the service owns association/control
JoinSets, whose drop aborts all children. Normal connection termination also waits
for child cleanup. Association abort cancels async resolution, binding, bandwidth
waits and socket I/O; an OS hostname lookup already running in Tokio's blocking
resolver may finish independently. No queued continuation can bind or send after
its association task has been destroyed.

Validation: six new lifecycle tests cover dual-family dissociation, multiple
replies, a surviving association, late/unopened closed IDs, timer expiry without
traffic, hard association/socket limits, owner drop with queued sends, stalled
control streams and fragment purge. Socket-release assertions rebind the exact
upstream port without address reuse. The authenticated native server fixture also
verifies `Dissociate`, another association's echo and 8 KiB fragmented round trips.
Client connections remain dedicated per flow; shared pooling is still pending.

Checks passed: 163 default transport tests, 170 transport tests with experimental
FEC, 30 core/client library tests (one opt-in interop test skipped), and three
native integration tests. Strict transport/core Clippy passed in default and
experimental-FEC builds; formatting and CRLF-aware diff checks passed. The graph
was refreshed; all four changed code/test paths have matching metadata and no
recorded gaps. Association admission counts tasks awaiting cancellation as well
as active associations, so rapid dissociation cannot exceed the task bound.

### Shared UDP association registry

`blackwire-transport::quic_udp_registry` now provides a protocol-independent
connection registry and destination-bound RAII leases. This is the common building
block for the pending TUIC/Hysteria2 client pools; current outbound sessions still
use dedicated connections. The registry owns no sockets or background tasks.

Each registry receives a unique process-local generation and allocates nonzero
wire IDs monotonically up to the protocol's maximum. Retired IDs are never reused
on that generation. Exhaustion marks it draining while existing leases remain
usable. Unknown, closed and foreign-generation keys are rejected before fragment
allocation. A lease preserves the restored destination and reserves outgoing
16-bit packet IDs; these counters retain the wire format's wrap limitation.

One future protocol reader can route normalized fragments into the registry.
Completed replies enter independent bounded queues through nonblocking admission;
a full flow drops a whole packet and does not block others. Bounds are 256 live
associations, 32 queued replies / 256 KiB per flow and 8 MiB of queued bytes per
connection. Queue accounting includes payload and source-address bytes; empty
packets receive a nonzero charge. Payload slices and domain strings are copied into bounded owned
storage so a small slice or short string cannot retain an oversized caller buffer. Source and
destination domain strings are limited to 2,048 bytes at this common layer;
protocol-specific drivers retain their stricter wire validation.

The registry's reassembler additionally limits each association to eight incomplete
packets, while retaining the existing 64-packet / 1 MiB connection limits and
five-second expiry. Existing standalone/server reassemblers retain their prior
per-connection defaults. Lease close/drop purges its queue and fragments, releases
accounting and wakes receivers; other associations remain usable. Periodic fragment
expiry is exposed for the future reader timer, and push also expires stale state.

Receive waits register notifications before checking state, preserving cancellation
and concurrent-receiver behavior. Connection failure keeps the first error, discards
all queued/incomplete data, releases accounting, wakes every receiver and rejects
new registration. Registry-owner drop produces the same terminal cleanup even when
leases still retain inner state. Protocol-specific socket shutdown and TUIC control
sending belong to the future pool owner, not this task-free registry.

Nine tests cover interleaved association IDs, restored destinations, packet counter
wrap, paused-flow isolation, packet/byte limits, canceled and concurrent receive,
first-error fan-out, owner drop, explicit close, ID exhaustion, foreign generations,
fragment fairness/expiry/removal, empty/max-size/invalid packets and multithreaded
registration/delivery/drop. Pool wiring, opt-in policy, reload and external interop
remain pending.

Checks passed: 172 default transport tests, 179 transport tests with experimental
FEC, three native integration tests, and strict transport/core Clippy. The nine
registry tests and transport Clippy were rerun after the final allocation-accounting
hardening. Formatting and CRLF-aware diff checks passed. Codebase Memory was
refreshed; the registry, reassembler and module export have matching metadata with
no recorded gaps. Runtime pool admission/shutdown tests remain part of the next
TUIC pool milestone, rather than being claimed by these registry-only tests.


### Opt-in TUIC UDP pool

`TuicOutboundHandler::new_with_udp_pool` now opts library callers into a
handler-owned UDP pool. The existing constructor and standalone session API keep
dedicated connections; the TCP cache is unchanged. Configuration, stored revisions
and reload policy remain a separate milestone.

Each generation authenticates once and owns one datagram reader, the common
association registry and one bounded `Dissociate` worker. Flow receivers consume
independent queues. Dropping a flow immediately unregisters its ID and clears its
retained replies/fragments before enqueueing best-effort remote cleanup; another
flow remains usable. Leases keep a generation alive after the handler is dropped.
Generation destruction fails outstanding queues, aborts its owned tasks and closes
the connection. Task closures do not retain the generation owner.

Admission allows eight generations/endpoints, including canceled handshakes and
endpoints waiting for Quinn's draining period. A bounded reaper holds each endpoint
reservation until `wait_idle` completes. Setup has a five-second deadline. Each
connection admits at most 256 associations and has a 256-entry control queue with
one worker and a five-second stream deadline. Registry queue/fragment limits apply.
Wire IDs are never reused; an exhausted empty generation closes before replacement.
An empty connection expires after 60 seconds. Retirement and registration share
one lock, and a registration counter notices flows opened and closed between timer
ticks. Connection loss wakes every receiver without replaying sent packets. TUIC
has no authentication acknowledgement, so peer rejection can fail an opened lease
asynchronously.

Six pool tests cover shared authentication, independent native-server sockets,
fragmented/multiple/empty replies, canceled receives, flow and owner drop,
connection failure, ID exhaustion, hard admission, idle reuse/expiry, disabled UDP,
invalid destinations, rejected authentication and canceled setup. A new registry
race test verifies atomic idle retirement versus admission. Existing FakeIP/TUN
and reordered 65,507-byte fixtures now exercise the pooled constructor. A native
core integration test opens two pooled flows and checks that one survives the
other's drop. Socket checks rebind the exact port; canceled handshakes take roughly
three seconds to drain in the local Quinn fixture.

Checks passed: 179 default transport tests, 186 experimental-FEC transport tests,
four native integration tests, and strict transport/core Clippy. Hysteria2 pooling,
configuration/reload integration, external interoperability, performance measurements
and privileged packet capture remain pending.


### Opt-in Hysteria2 UDP pool

`Hysteria2OutboundHandler::new_with_udp_pool` now provides library opt-in pooling.
The existing constructor and standalone `Hysteria2UdpSession::connect` retain their
dedicated behavior. The pool has its own UDP connections; the TCP cache remains
separate and authenticates lazily for callers of the new constructor.

Each generation requires UDP permission in the HTTP/3 authentication response and
owns the HTTP/3 driver, connection, single datagram reader, common association
registry and FEC state. The overall QUIC/auth setup deadline is five seconds.
Authentication rejection, remote UDP disablement and cancellation close their
connection/endpoint and abort the HTTP/3 driver. Eight UDP endpoint reservations
include canceled/draining endpoints through Quinn `wait_idle`. This endpoint owner
is now shared with TUIC, whose existing pool lifecycle tests still pass.

The 256-association, queue and fragment bounds from the common registry apply.
Session IDs are monotonic and never reused within a generation. Empty generations
expire after 60 seconds; idle retirement is atomic with admission. Flow drop clears
local reply/fragment/FEC state without closing another flow. Hysteria2 has no wire
session-close command, so remote dispatch may finish and send late replies; closed
IDs are filtered before FEC retains input. Leases preserve their destination and
keep the generation alive after handler drop. Connection failure wakes all leases
without packet replay, and new opens can authenticate another generation.

Experimental FEC uses the existing algorithms and priority policy. Native fragments
continue to bypass whole-packet FEC. Each generation's encoder and decoder retain
at most 64 groups and 1 MiB of input/parity bytes apiece after maintenance; the
existing bounded dedup window remains. Maintenance runs after codec operations,
on flow drop and on the reader timer, removing closed flows and expired state.
Recovered packets must retain their outer session ID. The production codec remains
no-FEC. The server response scheduler now has an abort-on-drop reader owner and
stops on connection closure even if dispatch workers retain channel senders; the
existing 256-worker admission limit remains unchanged.

Seven pool lifecycle tests cover shared authentication, independent queues,
empty/multiple replies, receive cancellation, closed IDs, flow/handler drop,
connection loss, ID exhaustion, hard admission, idle reuse/expiry, auth rejection,
remote UDP disablement, and canceled QUIC/HTTP3 setup. Experimental tests verify
per-flow parity recovery with identical packet IDs, late-original deduplication,
shared outgoing encoding, group/byte caps and closed-flow FEC purge. A scheduler
test verifies connection-close and owner-drop cleanup with live channel senders.
The FakeIP/TUN, missing-fragment and reordered 65,507-byte fixtures now include
pooled Hysteria2. A native core integration test sends two flows simultaneously
and verifies that one survives the other's drop.

Checks passed: 187 default transport tests, 196 experimental-FEC transport tests,
five native integration tests, and strict transport/core Clippy in both builds.
Formatting and CRLF-aware diff checks passed. Codebase Memory was refreshed and
all changed code/test paths have matching metadata with no recorded gaps.
Configuration/stored-revision/reload integration, external pooled interoperability,
performance measurements and privileged packet capture remain pending.


### UDP pool configuration, revisions and handover

TUIC and Hysteria2 outbounds now accept `settings.udpPoolEnabled: true` to select
the shared native UDP pool. Omitted settings or explicit `false` select dedicated
connections. The typed schema rejects the option on inbounds and other outbound
protocols. This UDP policy is separate from the existing adaptive TCP pool fields.
The standalone transport constructors retain their existing behavior.

MySQL migration 19 adds nullable `outbound_protocol_settings.udp_pool_enabled`;
existing rows remain unset/dedicated. Snapshot reconstruction and revision forks
include the column. Outbound saves preserve the current value when an older writer
omits it, including envelope-only edits; explicit `false` disables pooling. A switch
to another protocol clears the obsolete QUIC-only policy. Normal outbound saves
already use listener handover, and serialized policy changes trigger prepared
instance replacement. Each replacement constructs independent handlers/pools;
existing flow leases retain their old generations and can drain without replay.

The Hysteria2 builder now accepts separate host/port fields used by relational
snapshots as well as its existing combined `server` field. A configured runtime
fixture exercises both protocols with omitted, false and true policy, observes
actual peer endpoints, restores FakeIP destinations, and checks fresh replacement
connections while old leases continue traffic after old-instance drop. Schema
fixtures verify round trips and scope/type rejection; reload fixtures verify pool
policy changes require handover. An isolated MySQL 8.4 fixture upgrades pre-existing
version-18 rows, verifies dedicated defaults, enable/omit/disable saves, envelope
edits, parent immutability, unrelated outbound copies and protocol switching.

Checks passed: 36 config, 24 core and three store library tests; three opt-in tests
were skipped in the normal run, and the new MySQL fixture passed separately.
All 14 reload tests, workspace/all-target compilation, strict config/store/core
Clippy, formatting and CRLF-aware diff checks passed. Six native integration tests
passed on the final combined run. One initial TUIC pooled round-trip timed out;
its isolated and combined reruns passed, so an intermittent fixture failure remains
unresolved. The broader compilation also exposed a stale VLESS UDP fixture using
removed helper imports; it now uses the current session API and passes.
Codebase Memory was refreshed. External pooled interoperability, simultaneous
privileged TUN capture and measured performance remain pending before any default
change.


### Local external-peer pool validation and measurements

The release-mode `quic_udp_pool_probe` example launches an isolated sing-box
1.13.13 peer with local TLS, sends independent concurrent flows through each
protocol and compares dedicated/pool modes. The benchmark runner uses fresh
processes and alternating mode order, with three repetitions at 4, 32 and 128
flows. It preserves raw JSONL, peer version, per-run diagnostics, exact reply
counts, setup time, local UDP endpoints, RSS and latency percentiles.
See [the reproducible report](benchmarks/quic-udp-pool-2026-10-08/summary.md).

All 46 supported-case runs passed: 19,800 exact traffic replies, no send errors,
no mismatches or timeouts, and successful warmups, survivor traffic and local
endpoint cleanup. Boundaries include empty and 4,096-byte packets for both
protocols and 8,192-byte TUIC packets. Pooled TUIC also releases the peer's
dissociated upstream socket within two seconds while another flow continues.
Dedicated TUIC closes locally but the external peer's upstream socket remains
bound during that check; this baseline difference is recorded rather than
requiring dedicated mode to implement the pooled dissociation behavior.

At 128 flows, pooling uses one local UDP endpoint versus 128 dedicated endpoints.
Median open time decreases from 50.3 to 27.9 ms for TUIC and 57.2 to 29.0 ms for
Hysteria2. Median post-open RSS delta decreases from 27,152 to 2,736 KiB and
18,000 to 3,600 KiB respectively. These loopback measurements include allocator
noise and are not independent wire connection counts or WAN performance evidence.

Six deliberate over-limit cases remain failed observations, not interop passes:
Hysteria2's peer library caps UDP at 4,096 bytes and returns truncated 4,096-byte
replies for 8 KiB requests in both modes. Maximum 65,507-byte packets get no
reply in either mode; a default UDP socket on this macOS host independently
rejects that size with `Message too long` (`net.inet.udp.maxdgram=9216`).
Native maximum-size codec and reassembly coverage does not establish external
maximum-size support. No production replay or protocol/default change was made.

The native TUIC pooled round-trip fixture passed 30 consecutive repeats without
reproducing its earlier timeout; the intermittent failure remains unresolved.
All 187 transport library tests, strict probe Clippy, release build, Rust
formatting and Python compilation pass. WAN/loss, broader peer/platform coverage
and simultaneous privileged TUN capture remain rollout gates; dedicated remains
the default. The graph was reindexed, but its separate coverage metadata still
reports the prior generation/new-file untracked status, so authored source was
checked directly rather than claiming fresh coverage.


### Simulated delay, reordering and packet loss

An independent loopback UDP relay now applies 25ms delay in each direction with
alternating +/-5ms jitter, optionally dropping every 50th encrypted QUIC packet
per direction during measured traffic. Handshakes/warmups and recovery retain
delay/reordering but disable intentional loss. The relay caps upstream sockets
at 256, delayed packets at 4,096 and initial per-source packets at 32; shutdown
cancels pending sends and releases its sockets. Independent tests verify exact
injected drop counts, reordered delivery, recovery, queue caps and socket release.
The probe enables loss-tolerant traffic only with an explicit relay control
address, requires at least one measured reply, and requires every live flow to
echo a new recovery packet before dissociation/survivor/cleanup checks.

See [the full impairment report](benchmarks/quic-udp-impairment-2026-10-08/summary.md).
The main matrix covers 16 flows/eight rounds at 64 and 4,096 bytes for dedicated
and pooled TUIC/Hysteria2. All 16 cases pass warmups, all-flow recovery, survivor
traffic and local endpoint cleanup, with no recorded relay resource drops/errors.
Pooled TUIC additionally passes remote dissociation. Intentional-loss profiles
preserve traffic loss in raw results rather than replaying application UDP.

Pooled TUIC's 4 KiB delay/reordering case fails its one-second traffic deadline:
93/128 exact replies versus dedicated's 128/128. A separate five-second probe
still misses ten replies (118/128); successful replies have a 1,149ms p95.
Hysteria2's delay-only cases and longer-deadline diagnostic receive all replies.
This does not locate the cause: congestion/pacing, peer/transport drops and fragment
expiry need targeted telemetry. The runner intentionally exits nonzero for the
no-loss TUIC misses. All flows recover and shut down in both failed probes.

Both relay tests, strict probe Clippy and Rust formatting pass. The direct pooled
TUIC regression probe receives all 12 replies. Coverage metadata remains on the
prior graph generation and excludes scripts; changed source was read directly.
Dedicated remains default. Real WAN, network migration, broader independent peers
and privileged TUN capture remain unverified.


### TUIC reordering isolation and targeted telemetry

The [two-run isolation report](benchmarks/tuic-udp-isolation-2026-10-09/findings.md)
separates delay alone, reordering alone and both for 16 flows of 4 KiB packets.
Delay alone and every dedicated case pass all 128 replies in both runs. Pooled
reorder-only receives 96 and 99 replies, matching 96 and 99 unique complete
requests observed by the echo server through cleanup. Combined cases also show
late replies. No local pooled decode, fragment, reply-queue or expiry drops are
recorded. Quinn reports suspected loss; kernel/peer drops are not observed, so
this does not establish the component losing fragments.

Standard counters now cover TUIC pooled wire fragments, complete queued/sent
packets and final Quinn loss/UDP datagram totals. Shared reassembly counts expired
groups. An optional probe recorder exports counters and observes tagged upstream
requests. All 12 cases pass warmups, survivor traffic and local socket cleanup;
pooled dissociation passes. One reorder-only run misses two recovery replies
while reordering remains active; its repeat recovers every flow. Terminal control
sends sometimes fail during final generation shutdown, separately from measured
UDP send errors (zero) and the passing early dissociation check.

Next: peer QUIC receive/reassembly instrumentation and client pacing/flow-admission
comparisons. No causal fix, replay or default change was made. All 187 standard
and 196 experimental-FEC transport tests, two relay tests, strict transport/probe
Clippy and formatting pass. Graph coverage remains stale/untracked for new
example files; changed source was checked directly.


### TUIC peer tracing, MTU-safe fragments and admission comparison

The [peer tracing report](benchmarks/tuic-peer-trace-2026-10-09/findings.md) records
pinned independent peer instrumentation, accepted/transmitted frame counts and
peer fragment/reassembly/delivery stages. Earlier reordered/combined cases show
23/24 accepted-but-untransmitted frames. An 1100-byte encoded-fragment limit closes
the observed local gap in all capped traced cases. It now applies to dedicated and
pooled TUIC/Hysteria2 sends and native replies; codec caller-limit semantics stay
unchanged. Smaller fragments increase packet counts and do not fix reordering.

The debug peer logs 31 potentially duplicate QUIC-packet drops in reorder-only,
with missing decoder fragments and incomplete packets. This locates remaining
loss before TUIC decoding but does not prove every missing fragment's cause.
Combined capped traces deliver all measured requests while some replies miss their
deadline. Stock sing-box still fails pooled traffic and recovery gates. Dedicated
remains the default, and no UDP replay or production concurrency throttle is added.

A probe-only exchange admission control compares 16, four and one concurrent
measured exchanges. Four still loses reorder-only requests. One receives all
128 measured replies in each profile, but the subsequent concurrent 16-flow
recovery misses five replies under reordering. Reduced offered load is useful
pacing evidence, not a complete fix. All raw failed observations remain recorded.

Checks pass: 187 standard and 196 experimental-FEC transport tests, strict
transport/probe Clippy, release build and four relay/trace collector tests.
Graph coverage remains on the earlier generation; changed/excluded source was
checked directly. Next: packet-number/history-floor tracing and fragment pacing,
then repeat stock-peer traffic/recovery validation before changing any policy.


### TUIC packet-history verification and upstream spacing

The [history and pacing report](benchmarks/tuic-history-pacing-2026-10-11/findings.md)
records 15 bounded comparisons and exact peer packet-number/history-floor logs.
The unspaced traced reorder case drops 19 first-arrival packets below retired
receive history and misses 19 decoder fragments. Two-millisecond upstream relay
spacing has zero traced floor drops, all fragments and 128/128 reordered replies;
stock comparisons also pass reordered traffic and full-concurrency recovery.
Forwarding counters verify that reordering remains present.

Combined delay/reordering still fails the one-second deadline even when every
request reaches upstream. The spaced stock case passes all replies and recovery
with a five-second deadline. This narrows remaining work to reply timing and
congestion; it does not clear the strict rollout gate. Relay spacing affects
ACK/control packets and caps packet admission, so it is not production fragment
pacing or equivalent-throughput validation. Dedicated remains default, with no
Rust sender, production policy or replay change in this step.

The isolated pinned Go peer builds, five relay/collector tests, Python compilation
and CRLF-aware diff checks pass. Prior Rust test results are retained rather than
claimed as rerun. Graph coverage still excludes scripts and retains its earlier
generation; changed script source was checked directly. Next: correlate peer
reply enqueue/transmission with client receipt, then validate bounded pacing
without sacrificing throughput or the one-second recovery/traffic gate.


### TUIC reply timing and peer congestion comparison

The [reply timing report](benchmarks/tuic-reply-timing-2026-10-11/findings.md)
correlates uniquely tagged requests with peer reply creation, DATAGRAM queue
admission/removal for packing, and client application reads. Fifteen bounded
comparisons retain the strict 1000ms deadline and 2ms upstream relay spacing.
Production senders and defaults are unchanged.

With the traced CUBIC peer, combined-case request delivery reaches 827ms p95 and
reply creation-to-packing reaches 333ms p95. Fourteen of 17 timed-out replies are
packed after their deadline; all 128 replies are eventually read. With traced
BBR, reply creation-to-packing is 4ms p95, but request delivery reaches 949ms p95
and exceeds one second for some requests. Six replies still time out. Upstream
echo handling is below 2ms p95. Packing is not kernel transmission, and session
reads are not kernel receipt; those observation limits remain explicit.

Stock CUBIC/NewReno/BBR combined comparisons all miss the deadline. All delay-only
and reorder-only cases pass; every case passes recovery, survivor, dissociation
and local cleanup. Peer BBR reduces an observed packing backlog but is not a
complete fix or a reason to change defaults. Next: distinguish client congestion
scheduling from relay admission delay in the remaining request-delivery tail.

Isolated Go peer/release probe builds, strict probe Clippy, six relay/timing tests,
Python compilation, Rust formatting and CRLF-aware diff checks pass. Production
transport tests were not rerun for this probe-only step. Graph coverage remains
excluded/untracked for changed scripts/examples and source fallback was used.


### TUIC request delay before relay arrival

The [request-path report](benchmarks/tuic-request-path-2026-10-11/findings.md)
links encrypted packet hashes across relay arrival/forwarding and peer decoding.
All 128 requests match in all six repeated cases. Per-request component sums
agree with measured request-delivery intervals, including reordered fragments.

Combined-case limiting fragments reach the relay at 1135ms and 886ms p95 after
exchange start; send acceptance-to-arrival is almost the same. Relay residence
is only 40ms and 36ms p95, followed by roughly 2ms to peer decoding. Most of the
observed tail is before relay arrival, but this interval still includes client
Quinn/host scheduling and relay receive scheduling. It is not yet proof of a
specific congestion-controller fault.

Combined traffic still misses the deadline (102/128 and 125/128 timely replies).
All recovery/lifecycle checks pass, along with every delay-only/reorder-only
traffic case. Production Rust/defaults are unchanged. Next: observe Quinn queue,
packing and pacing state directly; include send time when validating any future
backpressure mitigation rather than moving wait outside the receive-timeout gate.

The isolated Go peer builds, eight relay/timing tests, Python compilation and
CRLF-aware diff checks pass. Trace output is bounded and overflow fails evidence
validation. Existing graph coverage remains stale/excluded; source fallback is
recorded. WAN and cross-platform privileged TUN rollout gates remain open.


### TUIC Quinn client queue and congestion gates

The [client queue report](benchmarks/tuic-quinn-queue-2026-10-11/findings.md)
uses isolated workspace/dependency copies to observe client DATAGRAM queues and
transmission gates. Baseline combined queue-to-packed p95 is 991ms, while packed
to relay arrival is 2.5ms. Quinn logs 1031 congestion-window blocks with queued
payload; the median observed congestion window is 5239 bytes. This directly
locates most of the pre-relay tail inside Quinn before packet packing.

An isolated packet-loss threshold increase from three to eight does not clear
combined deadlines or unspaced peer history drops. All 12 cases recover and
clean up, but failed traffic observations remain. The experiment is rejected as
a production fix; no normal source, lockfile, cache package or defaults change.
Next: distinguish packet-number versus time-based loss decisions and ACK timing
before choosing a bounded mitigation. Send time and throughput must remain part
of validation rather than moving wait outside the receive deadline.

Both isolated release clients build with unchanged dependency versions. Nine
relay/timing tests, Python compilation and CRLF-aware diff checks pass. Graph
coverage remains stale/excluded, with source fallback. Rollout gates stay open.


### TUIC Quinn loss decisions and time-threshold candidate

The [loss/ACK report](benchmarks/tuic-quinn-loss-2026-10-11/findings.md)
records both loss predicates and congestion-window transitions. The first
baseline combined run has 82 time-only and 15 packet-only suspected losses,
with 56 window reductions. The repeat retains 81 time-condition losses.
These observations identify time-threshold sensitivity, not proven false loss
or a peer ACK-delay defect.

An isolated time threshold of two passes both spaced no-loss combined runs,
reducing queue p95 from 1192/883ms to 472/456ms. Intentional-drop recovery passes,
but measured UDP loss remains (107/128 vs baseline 103/128). Without diagnostic
relay spacing the candidate still fails reorder-only (103/128), with 32 first-seen
peer history-floor drops. Reorder-only workload goodput is also lower in the
spaced candidate runs. The candidate is not promoted; production settings stay
unchanged and the general mitigation checkbox remains open.

All 17 cases pass recovery and lifecycle checks with no send/transmission gaps
or relay resource/trace errors. Both isolated builds keep dependency versions
unchanged; ten relay/timeline tests, Python compilation and CRLF-aware diff checks
pass. Graph coverage remains stale/excluded, with direct source fallback.
Next: bounded sender fragment pacing with send-time, throughput, real-loss and
unspaced peer-drop validation. WAN/platform/TUN rollout gates remain open.


### TUIC sender fragment enqueue pacing

The [fragment pacing report](benchmarks/tuic-fragment-pacing-2026-10-11/findings.md)
tests an isolated shared per-connection 2ms enqueue pacer without relay spacing.
The probe now counts send and receive against the same deadline, with explicit
output metadata and cancellation tests. Production transport/defaults stay unchanged.

Enqueue intervals remain above 2ms, but queued Quinn frames still pack in bursts:
323 sub-millisecond intervals in standard-threshold combined traffic. That case
gets 119/128 timely replies. Its reorder-only case has 75 first-seen peer history
floor drops and nine incomplete requests. Combining pacing with the private time
threshold of two passes combined but still fails reorder-only (118/128, 86 floor
drops and ten incomplete requests). Enqueue spacing is not a complete mitigation.

All eight cases pass recovery and lifecycle with no send errors/timeouts or
transmission/relay resource/trace gaps. Actual-loss delivery remains visible
(88/128 and 109/128). Eleven Python tests, two Rust deadline tests, both isolated
release builds, strict isolated probe Clippy, Python compilation, probe formatting
and diff checks pass. Next: bounded Quinn DATAGRAM admission/backpressure or pacing nearer packet
transmission, preserving total deadlines and validating throughput, peer drops
and loss recovery. General mitigation/WAN/platform/TUN gates remain open.


### TUIC bounded queue and cancellable backpressure

The [bounded-queue report](benchmarks/tuic-bounded-queue-2026-10-11/findings.md)
tests a private 1100-byte DATAGRAM queue with send_datagram_wait and a shared
2ms fragment enqueue pacer. Observed queued bytes never exceed 1100. A private
integration test verifies cancellation of a blocked Quinn future and a pacing-lock
waiter, followed by a surviving-flow roundtrip. Three probe deadline tests also
pass, including rejection of non-yielding over-budget send completion.

Standard-threshold combined still fails (80/128), with 12 send timeouts: queue
p95 is 44.5ms but send p95 is 990.5ms. The private time-threshold-two variant passes
combined but still fails reorder-only (118/128, 72 first-seen history-floor drops,
ten incomplete requests). Bounding admission moves delay into a cancellable send;
it does not resolve peer packet loss or the general mitigation gate.

All eight cases pass recovery and lifecycle, with accepted/transmitted frame
counts matching and no relay resource/trace errors. Intentional-loss delivery is
retained (70/128 and 111/128). Both isolated builds, one cancellation integration
test, three Rust deadline tests, eleven Python tests, strict isolated Clippy,
Python compilation, probe formatting and diff checks pass. Production transport/defaults remain unchanged.
Next: encrypted QUIC packet transmission pacing including ACK/control packets,
with total-deadline, throughput, fragment-completeness and loss-recovery gates.


### TUIC encrypted packet transmission pacing

The [packet-pacing report](benchmarks/tuic-packet-pacing-2026-10-11/findings.md)
tests an isolated socket wrapper pacing all encrypted UDP sends, including ACKs,
with cancellable readiness timers and no extra packet queue. GSO cannot bypass
the limiter. Ciphertext hashes match relay arrivals in no-loss cases; unmatched
loss-case sends equal intentional upstream drops.

All reorder-only cases now deliver 128/128 with zero history-floor drops, across
standard/tuned client loss thresholds, repeated BBR and a CUBIC peer. Private time
threshold two also passes BBR combined twice. CUBIC combined still fails (111/128):
request delivery p95 is 346ms, but peer reply packing p95 is 789ms. Eleven of its
17 timeouts have the final reply fragment packed after deadline. All 128 replies
are eventually observed there. Production transport/defaults stay unchanged.

All 16 cases pass recovery/lifecycle, with zero history-floor or transmission gaps
and no relay resource/trace errors. Intentional-loss delivery remains explicit.
The fixed 2ms socket limiter caps datagram rate, so throughput/scalability remain
open gates. Next: peer CUBIC loss/ACK/window tracing and reply congestion mitigation,
then throughput, batching, multi-connection and WAN validation.

Validation: two isolated socket-pacer tests, three Rust deadline tests and twelve
Python tests pass (17 total). Both isolated release clients build with unchanged
dependency versions. Strict isolated Clippy, Python compilation, template formatting
and CRLF-aware diff checks pass. Graph coverage remains stale/excluded with source
fallback; no full production suite rerun is claimed.


### TUIC peer CUBIC spurious loss and congestion windows

The [peer loss/ACK report](benchmarks/tuic-peer-loss-2026-10-11/findings.md)
uses the peer's existing late-ACK tracker to confirm spurious loss rather than
infer it. Baseline combined has 147 observed spurious losses; 44 of 51 window
reductions are tied to later-ACKed packets. 110 measured reply waits contain a
congestion block. Tracker capacity/expiry and callback scope are disclosed.

An isolated peer time threshold of two keeps the CUBIC implementation and packet
threshold unchanged. Combined passes twice at 128/128 and reply packing p95 drops
from 746ms to 409/374ms. Confirmed packet-number losses remain: all 30/24 combined
window reductions still correspond to later-ACKed packets. This requires modified
peer policy as well as the isolated client; it is not a fix for arbitrary stock
peers. Production transport/defaults remain unchanged and mitigation stays open.

All twelve cases pass recovery/lifecycle without history-floor, transmission or
relay resource/trace gaps. Actual-loss delivery remains visible (107/128 baseline,
110/128 in both candidates). Both Go builds, fourteen Python tests, Python
compilation and diff checks pass. The pinned ACK-handler archive has no Go test
files; only its compilation is claimed. Graph coverage remains stale/excluded
with direct source fallback. Next: observed packet-number reordering tolerance,
throughput, real-loss recovery and stock-peer compatibility validation.


### TUIC peer packet-number reordering tolerance

The [peer reordering report](benchmarks/tuic-peer-reordering-2026-10-11/findings.md)
compares a fresh threshold-three baseline with two isolated threshold-eight peer
runs. Peer/client time thresholds remain two; client encrypted packet spacing
remains 2ms. All nine no-loss cases deliver 128/128. Combined confirmed spurious
window cuts decrease from 24 to three/one, reply packing p95 from 375ms to
2.5/1.8ms, and timely workload goodput increases from 99 to 162/164KiB/s. Candidate
measured combined reply waits contain no peer congestion blocks.

Intentional-loss delivery is 110/128 baseline and 106/110 candidates; recovery and
lifecycle pass in all twelve cases. Different drop positions and packet production
prevent equal-resilience claims. Mixed loss-age statistics do not prove detection
latency for genuinely dropped peer packets. Reorder-only retains time-based
spurious cuts, and combined retains packet-loss declarations at gaps above eight.
The general mitigation, stock-peer, sustained-loss, throughput/scalability and WAN
gates remain open. Production transport/defaults stay unchanged.

The isolated Go build, fourteen Python tests, twelve raw-result invariant checks,
Python compilation and CRLF-aware diff checks pass. There are zero history-floor,
transmission, socket/resource or trace gaps; cipher matches account for deliberate
upstream drops. Graph generation remains stale with scripts/docs excluded and
exact source fallback. Next: throughput/concurrency sweeps with explicit stock
and controlled peer policies, and matched genuine-loss detection evidence.


### TUIC throughput and concurrency sweep

The [throughput report](benchmarks/tuic-throughput-2026-10-11/findings.md)
retains 56 cases: 4/16/32 flows, 1ms/2ms encrypted packet spacing, stock/modified
peer loss thresholds, and repeated 32-flow/2ms comparisons. The runner now accepts
flow counts and validates admission before creating output. Both peer binaries
are instrumented copies; stock labels describe loss thresholds, not complete
unmodified-binary compatibility.

Modified thresholds with 2ms spacing pass all no-loss cases. Combined timely
workload throughput is 123KiB/s at four flows, 163 at 16, and 162/171 at 32;
latency p95 increases to 792/766ms at 32 flows. Faster 1ms spacing fails all six
reorder-only cases, with 171 first-seen receive-history floor discards. Twelve of
42 total no-loss cases miss replies. This is a closed-loop workload fixture,
not saturated link capacity or a universal rate limit.

Stock thresholds at 32 flows/2ms deliver only 44/27 of 256 combined replies,
while all requests reach the peer. Reply packing p95 exceeds 3.5 seconds.
Both combined profiles miss all 32 recovery replies and survivor deadlines in
both runs. Seven cases fail recovery gates overall. Association release and local
cleanup still pass in every case. These negative results remain explicit;
production defaults stay dedicated and the general mitigation gate remains open.

The new isolated client builds; fourteen Python tests and three invalid-CLI
checks pass. Raw checks preserve failed recovery gates while confirming flow
counts, deadline semantics, socket spacing and deliberate-drop cipher matching.
No client send/transmission or relay resource/trace gaps occur. Python compilation
and CRLF-aware diff checks pass; no production Rust suite rerun is claimed.
Next: bounded admission and stock-peer backlog recovery at 32 flows, followed
by matched genuine-loss detection, sustained loss, multi-connection and WAN gates.


### TUIC bounded admission and queue-inclusive deadlines

The [admission report](benchmarks/tuic-admission-2026-10-11/findings.md)
retains 24 cases with 32 open flows, stock peer loss thresholds, 2ms encrypted
packet spacing and measured admission limits 4/8/16/32. The probe gains optional
strict accounting that includes permit wait, send and receive in one 1000ms
budget. Expired waits cancel without leaking permits; expired acquisitions do
not send. Recovery still launches all 32 small-payload exchanges concurrently.

Strict limits four/eight restore recovery in all tested profiles; limit four
confirms that result on repeat. They still miss combined traffic deadlines:
107/113 of 256 timely replies at four, 85 at eight. Admission expirations stay
explicit. Limits 16/32 retain combined recovery failures. Legacy-four reports
256/256 combined replies, but only 128 arrive within a queue-inclusive second,
with queue-to-reply p95 2012ms. This exposes a false pass from excluding admission
rather than establishing a production mitigation.

All cases pass warmup, association release and local cleanup without client
send/transmission, history-floor, peer inbound queue or relay resource/trace gaps.
Recovery failures remain recorded independently. Five isolated Rust deadline
tests and fourteen Python tests pass (19 total); the isolated release client,
formatting, Python compilation and CRLF-aware diff checks pass. Raw metrics verify
actual admission caps, cancellation counts and ciphertext matching. Production
transport/defaults remain unchanged; no full production Rust suite rerun is claimed.

The bounded-admission experiment is complete. General mitigation stays open,
including full-size recovery and multi-connection behavior. Next: individually
matched genuine-loss detection latency and recovery under sustained loss, then
unmodified peers and real WAN/platform/TUN validation.


### TUIC confirmed loss and full-size sustained recovery

The [confirmed-loss report](benchmarks/tuic-confirmed-loss-2026-10-11/findings.md)
retains 24 cases and exact downstream ciphertext-to-peer-packet-number joins.
All 182 deliberate downstream drops match; 96 of 100 ordinary eligible packets
have observed loss declarations, with four censored at trace end. Declaration
latency is measured from physical relay drop, not inferred from missing replies.
The new trace covers individual GSO packet slices, ACK/direct and coalesced
short-header paths, with handler/space-safe joins and ambiguity rejection.

Recovery now uses four rounds of 32 concurrent 4096-byte payloads with unique
reserved tags. Sustained cases keep deliberate drops active, then stop them for
another full-size round. Stock policy gets 12/0/0/0 and 9/0/0/0 sustained recovery
replies, then zero after drops stop. Modified policy gets 26/26/22/24 and
24/25/26/26, followed by 32/32 after drops stop in both runs. Observed detection
medians are about 58–61ms stock versus 92ms modified. Different drop positions,
finite observation and modified/instrumented binaries prevent general resilience
or equal-load ranking claims. Intentional-loss recovery retains nonzero exits.

Stock full-size recovery also fails after drops stop, exposing a limit hidden
by earlier successful small probes. Modified combined no-loss measurement is
256/254/256, with all full-size recovery replies; its two missing measured replies
remain explicit. General mitigation/default gates stay open. Production transport
and defaults remain unchanged.

Both isolated Go builds and the isolated release client succeed. Five Rust and
seventeen Python tests pass (22 total), including cipher/handler/space joins,
ambiguity rejection, reserved-tag separation and continuous loss control. All 24
raw integrity audits, formatting, Python compilation and CRLF-aware diff checks
pass while preserving recovery/traffic failures. No full production Rust suite
or Go unit-test pass is claimed. Graph freshness limitations retain source fallback.
Next: multiple pooled connections and generation/reload behavior under impairment,
then unmodified peers, longer/wider loss models and real WAN/platform/TUN gates.

### TUIC multiple generations and handler replacement under impairment

The [generation report](benchmarks/tuic-generations-2026-10-11/findings.md)
retains 40 cases across one connection, two connections after replacement,
four generations in one pool and four split between retained/replacement
handlers, including stock/modified-policy repeats. Only isolated copied clients
lower the rollover cap from 256 to eight associations. Physical relay source
counts and native socket counts agree with every requested topology.

All 24 handover cases cancel a confirmed pending blackhole handshake, verify
endpoint release, drop the old handler and retain a working full-size lease.
All 40 cases pass warmup, frame-transmission and local/remote release/resource
audits. Thirty-one scoped tests pass: six pool lifecycle tests, one configured
instance-replacement test, five deadline tests and nineteen Python tests. Both
isolated client builds, formatting, Python compilation and CRLF-aware diff checks
pass. No full production Rust suite or new Go build/unit-test pass is claimed.

Four generations restore all stock-policy combined full-size recovery rounds
and all 32 replies after drops stop, including the handover repeat. Measured
deadlines still fail: 190/256 in one pool, 186/187 after handover. The stock
handover repeat also misses one reorder-only reply (255/256). Six no-loss failures
and ten sustained-loss recovery failures remain nonzero native exits.

Modified policy returns 256/256 in all 15 no-loss cases. Combined goodput rises
from 164.7 KiB/s on one connection to 193.4 on four generations and 198.1/195.5
after handover. Per-endpoint pacing increases aggregate capacity, so these are
not equal-rate policy comparisons. Intentional-loss recovery remains partial
while drops are active, followed by 32/32 after drops stop in every modified case.

Per-flow counts expose uneven measured admission: stock four-generation handover
gets 123/63 old/new timely replies and 115/72 on repeat. Submission order and
handler age are not separated; fairness remains an explicit gate. Guards prevent
reuse of the single-connection packet/reply correlator across these generations.
No multi-connection loss-declaration or spurious-loss inference is claimed.

This completes the bounded generation/handler-replacement experiment. Actual
application configuration reload under impairment remains open; the configured
instance-replacement unit test does not substitute for that integration run.
Production transport and dedicated defaults remain unchanged. Next: application
reload integration and fair admission, remaining congestion mitigation, unmodified
peers, longer/wider loss models and WAN/platform/TUN validation.

### TUIC application routing reload and admission-order evidence

The [routing-reload report](benchmarks/tuic-reload-admission-2026-10-11/findings.md)
retains 32 cases using real `Instance`, dispatcher route preparation and
`ReloadState::apply`. Unknown-outbound rule updates are rejected without changing
routing. Valid routing-only updates select the new outbound for fresh routes;
contexts selected before the update still open through the old outbound. Every
case verifies four physical connections, cancelled-setup release, old-lease
full-size traffic, local/remote cleanup, frame transmission and relay resources.

The fixture compares forward, reverse and rotating submission, with rotating
repeats under stock and modified peer policy. Client traces audit all 8192
measured requests, actual admission ordering, expiry and per-round/per-flow
replies; observed active admission never exceeds four. Stock combined first
admissions shift from 31/1 old/new forward to 3/29 reverse. Rotation balances
them 16/16 twice, with timely replies 115/110 and 105/105. Stock combined totals
still miss deadlines (212/213/225/210 of 256), so equal early access is not a
complete congestion mitigation. Forward no-loss replies can favor the new cohort
despite old-first admission; handler age alone does not explain the earlier bias.

All sixteen delay/reorder controls return 256/256 measured and 128/128 recovery
replies. Modified policy passes all twelve no-loss cases. Every sustained-loss
case retains partial full-size recovery during drops, then 32/32 after drops
stop. Twelve native failure exits remain explicit. Two full-size prepared-route
checkpoints time out before deliberate loss is armed, one per peer policy, even
though subsequent warmup and old-lease checkpoints pass; that check is 30/32,
not a universal pass. Route-selection/resource audits do not erase traffic misses.

Twenty-nine scoped tests pass: seven core example tests, two core native-peer
tests and twenty Python tests. The new native test holds a peer-confirmed UDP
response across routing reload, then verifies both old and newly routed leases.
The isolated release client, formatting, Python compilation and CRLF-aware diff
checks pass. Builds/tests do not overlap measured traffic. No full production
Rust suite or new Go build/unit-test pass is claimed. Source fallback supplements
the graph generation and its coverage limitations.

This completes the bounded routing reload and submission-order experiment.
Deliberate loss starts after the matrix reload; the separate in-flight test uses
a controlled held peer response. Structural/database revision activation during
active loss remains open. The semaphore and rotating submissions are diagnostic
offered-load controls, not a production scheduling change. Production transports
and dedicated defaults remain unchanged. Next: remaining TUIC reply timing and
congestion mitigation, a production admission decision, structural reload under
active loss, unmodified peers and WAN/platform/TUN gates.

### TUIC bounded reply dequeue pacing decision

The [reply dequeue report](benchmarks/tuic-reply-dequeue-2026-10-11/findings.md)
retains twenty cases comparing stock peer policy with two repeats each of private
2ms/5ms DATAGRAM dequeue spacing. The existing 32-frame queue remains bounded;
one cancellable queue timer spaces dequeue without changing ACK/control traffic
or loss thresholds. All delay/reorder controls pass, but combined replies remain
199 stock, 220/221 at 2ms and 221/211 at 5ms out of 256. Full-size recovery during
sustained drops remains partial; all final post-loss rounds return 32/32.

Eight 5ms cadence audits verify four queues and minimum intervals above 5ms.
Combined cases still have 100/102 observed spurious CUBIC window reductions.
Delay-only goodput falls from 219.4KiB/s stock to 174.5/170.6 at 5ms. Ten native
failure exits remain explicit, including one prepared-route full-size checkpoint
miss. All topology, routing, admission and cleanup audits pass. Three new Go
pacing tests pass under the race detector, plus twenty Python tests; both private
release peers build. No new Rust/full production suite pass is claimed.

This completes the bounded dequeue experiment and rejects it as a sufficient
mitigation. Production defaults remain unchanged. The next mitigation experiment
should control encrypted peer send cadence and compare strict-budget application
admission; structural/database handover during active loss and WAN/TUN gates
remain open.

### TUIC encrypted peer socket pacing decision

The [peer socket report](benchmarks/tuic-peer-socket-2026-10-11/findings.md)
retains twenty cases with a matched 0ms control and two repeats each of private
2ms/5ms socket pacing. GSO is disabled in every variant; normal encrypted writes,
including ACK/control, share one per-connection limiter. All 49,547 successful
peer ciphertext writes match relay reception, and twenty socket/ciphertext
audits verify four connections and the configured spacing. The original bounded
send queue and close/drain contract remain intact.

Combined timely replies are 231/256 control, 212/213 at 2ms and 250/248 at 5ms.
Observed spurious CUBIC window cuts fall from 145 control to 50/53 at 5ms, but
deadline misses and partial sustained-loss recovery remain. Delay-only goodput
falls from 215.7KiB/s control to 147.0/150.4 at 5ms. All final post-loss rounds
return 32/32. Ten native failure exits remain explicit, including one prepared-
route full-size checkpoint miss. Of 2,422 eligible ordinary loss declarations,
2,414 join exact ciphertext writes and none precedes its socket attempt; eight
remain unmatched and excluded from timing claims.

Twenty topology/reload/admission audits also pass. Three Go pacing tests pass
under the race detector, plus twenty-one relay tests and three ciphertext audit
tests. All three private peers build; the existing client binary is reused and
no new Rust/full production suite pass is claimed. This completes the socket
pacing experiment without promoting either rate. The broader mitigation gate
stays open. Next: scheduler/accounting-integrated pacing and strict application
admission, structural/database handover during active loss, and WAN/TUN gates.

### TUIC scheduler pacing and stricter admission decision

The [scheduler/admission report](benchmarks/tuic-peer-scheduler-2026-10-11/findings.md)
retains twenty cases with a traced 0ms control and private 5ms ordinary application
scheduler gate at measured admission four/two, plus a scheduler/two repeat. The
existing QUIC pacing timer waits before packing/accounting, preserves ACK/probe
priority and retains bounded queues. All 47,116 successful peer writes match the
relay. Admission gaps hold above 5ms, but asynchronous socket emission can still
compress them; eighty coalesced setup packet hashes remain explicitly unmatched
for per-packet timing, while all complete UDP datagrams match.

Combined replies are 215/256 control/four, 230 scheduler/four, 141 control/two
and 152/152 scheduler/two. Delay-only at admission two also fails (230 control,
176/177 scheduler). Combined observed spurious cuts fall from 140 to 103 at
admission four, while packing-to-write p95 stays below 0.4ms. These gains do not
satisfy the deadline. All no-loss full-size recovery and final post-loss rounds
pass; sustained-loss recovery remains partial. Fifteen native failure exits are
retained. All route, checkpoint, admission and cleanup audits pass. Of 2,556
eligible ordinary losses, 2,547 join unique writes and none precedes its socket
attempt; nine remain excluded from timing claims.

Three scheduler tests pass under the race detector for both control/candidate,
plus three socket contract tests, twenty-one relay tests and five audit tests.
Both final private peers build; no new Rust/full production suite pass is claimed.
This completes the scheduler/admission comparison and rejects a fixed admission
limit of two for the tested strict queued workload. No production limiter or
pacing policy is introduced. The mitigation gate stays open. Next independent
execution task: structural/database revision handover during active loss, with
unmodified peer and WAN/TUN validation still outstanding.


### Structural handover rollback prerequisite — 2026-10-11

The CLI reconciler could prepare an exclusive replacement after releasing the
old instance, then reject the revision when runtime-service activation failed.
That failure left the live slot empty while logging that the active instance was
retained. The reconciler now saves the previous effective configuration before
preparation, drops the uncommitted replacement on service failure, and restores
the previous instance when the live slot is empty. Non-exclusive preparation
keeps the existing instance. Restoration errors are included in the recorded
activation failure; failed activation does not reach `mark_active`.

Two focused CLI tests pass. An invalid metrics address exercises real service
activation failure. The retained-instance test verifies dispatcher identity and
a new SOCKS greeting. The restoration test explicitly releases the old listener
to model the exclusive preparation state, builds the replacement on the same
port, then verifies the restored SOCKS greeting and port release after cleanup.
It does not force the OS-specific exclusive-resource detection branch.

This completes a rollback prerequisite, not structural/database activation under
active loss. Live MySQL revision markers/rollback, retained TUIC exchanges across
structural replacement under active loss, production admission scheduling, and
privileged TUN remain open. No pacing or pool-default change is made.


### Real MySQL/CLI structural handover under loss — 2026-10-11

[Retained evidence](benchmarks/tuic-revision-handover-2026-10-11/summary.md)
uses a disposable MySQL 8.4 database, the actual `blackwire run` reconciler and
unmodified installed sing-box 1.13.13. Historical fixtures are imported before
startup; each transition uses the real atomic `db rollback` revision publication,
not sequential live endpoint writes. Listener-port changes force structural
replacement. Eight VLESS UDP flows use explicitly enabled TUIC pooling and
4,096-byte datagrams. Seven send background traffic while the echo peer holds a
confirmed old-flow reply across activation. The encrypted relay adds 20ms with
+/-5ms jitter per direction and drops each 50th armed packet per direction.

The initial fixture exposed a routing bypass: ordinary VLESS UDP used a direct
socket despite the configured TUIC outbound. It now prepares and opens the
selected dispatcher session, retaining it for independent send/receive and
rejecting absent session support. The TLS/Reality fixture now gives the server
its own direct dispatcher instead of routing it back through the client proxy.
SOCKS UDP still uses its legacy direct relay and is separately tracked.

One active-loss run completes all four phases: replacement, failed listener bind
with last-known-good restoration, failed runtime service activation, and rollback.
All four 4,096-byte held replies return through the original peer association;
fresh routes work and failed revisions preserve the active database marker.
Raw traces show 2/5/2/3 encrypted drops between the confirmed peer receipt and
activation observation, respectively. Its background replies are 90/103, with
13 one-second misses; all twelve retained/replacement flows recover full-size
after drops stop. Native exit remains failure because a peer upstream is still
bound after five seconds. A repeat misses the rollback held reply; another
attempt cannot confirm the pre-handover held request. Neither is a passing gate.

The no-loss control completes the same four phases, all held replies, fresh
routes, and full-size recovery, with 91/91 background exchanges. Nine of twelve
peer upstream ports release, but three remain bound before stopping the peer
or proxy. Thus cleanup is a separate failing gate even without configured loss.
Both complete cases have four relay client-source endpoints and zero relay
queue, socket, admission or trace-capacity errors. Earlier setup failures and
partial runs remain in the report; no native failure exit is erased.

Final validation: thirty-six VLESS protocol tests, two core tests and one VLESS
UDP integration test pass (thirty-nine focused tests). One external core test
remains ignored. The CLI binary builds; scoped Clippy and diff checks pass.
These results do not establish WAN/TUN behavior or a passing structural cleanup
contract. No production admission limiter, pacing change or pool-default change
is introduced. Next: investigate/drain pending TUIC dissociation controls when a
retired generation loses its final lease, preserving bounded endpoint ownership,
then repeat the complete database handover fixture.


### Bounded TUIC retirement and peer cleanup identity — 2026-10-12

[Evidence and reproduction](benchmarks/tuic-retirement-2026-10-12/summary.md)
complete Blackwire's final-lease retirement fix. Its existing control worker holds
the connection owner and original endpoint reservation after the generation is
dropped, drains queued Dissociate commands and waits for delivery acknowledgements.
At most 256 acknowledgement futures and 256 queued commands exist per generation;
no task is spawned per command. A 250ms peer-processing grace is included in the
five-second retirement limit, starting at generation drop. Reader cancellation,
failed connection cleanup and the eight-endpoint per-pool budget remain bounded.
Empty ID-exhausted generations use the same retirement path.

Three new regressions cover 256 simultaneous final closures, delayed peer command
processing after transport acknowledgement, and an encrypted downstream blackhole
that keeps retirement reserved until its deadline. The final 190 transport unit
tests and two core pooling/reload tests pass. The CLI builds; scoped Clippy with
warnings denied and diff checks pass. This is not a full production-suite claim.

An independent bug is confirmed in sing-quic v0.6.1: the peer's UDP cleanup callback
reads the session ID from a message object after that object returns to a shared
pool. Its regression fails on the unchanged source by leaving the original entry
and deleting an unrelated entry. Capturing the ID by value passes under the race
detector. A private pinned peer builder and patch are retained; installed binaries
and module-cache source are unchanged. No upstream message or publication is sent.

Six live MySQL/CLI cases complete replacement, listener-bind rejection with
restoration, runtime-service rejection and rollback, including all held full-size
replies and post-loss recovery. The ACK-only candidate and one final unmodified
control still release only eleven of twelve peer ports; those failures are kept.
A later unmodified control releases all twelve and passes 92/92 background replies.
Unmodified loss releases all twelve but replies are 88/105, with seventeen misses
and one fresh-flow timeout. The private peer fix releases all twelve in both cases:
99/99 no-loss replies pass; 74/88 under loss retains fourteen misses and native exit
1. All six cases have zero relay resource/trace errors. No failed native exit is
erased, and the private peer is not unmodified-peer certification.

Live final-lease teardown occurs after drops stop; the native blackhole regression
covers bounded retirement with absent acknowledgements. External final teardown
while loss remains armed, unmodified peers incorporating the callback fix, strict
reply deadlines, WAN/TUN behavior and production admission remain open. Data pacing
and the opt-in/dedicated-default policy are unchanged.


### Final-lease retirement while loss remains active — 2026-10-12

[Retained evidence and audit](benchmarks/tuic-active-retirement-2026-10-12/summary.md)
contain four completed real MySQL/CLI cases and an excluded MySQL startup EOF.
Eleven old flows close while the current instance keeps exchanging traffic and
periodic loss remains armed. Both private-peer cases free eleven retired peer
ports and all three retired local endpoints. Both unmodified-peer cases free
only ten peer ports, leaving one bound through final cleanup; all three local
endpoints release. Forced cases drop one encrypted packet in each direction for
each retired endpoint (six targeted drops), in addition to periodic loss. Packet
contents are not decrypted, so exact Dissociate/ACK frame identity is not claimed.

Private periodic returns four held replies; private forced misses the bind-failure
held reply. Both stock cases return all four held replies. Background replies are
154/180, 93/108, 94/114 and 135/156 respectively. All four recover the surviving
current flow at full size after loss stops, but all native exits remain 1 and
strict deadline gates remain false. The stock periodic case also retries one
setup timeout. Relay queue/socket/admission/trace resource errors are zero.

Twenty-four scoped Python tests pass. The retained artifact audit passes; it
checks state markers, source continuity, PID-scoped local socket inventories,
retirement-window drops and forced-source/direction pairs without erasing failed
traffic gates. No new Rust or full production suite pass is claimed. The driver
now checks MySQL readiness over TCP to avoid the temporary initialization server's
Unix-socket readiness race. All runs reuse the same Blackwire binary; private
peer toolchain/build tags differ and these are correctness experiments.

The active-loss teardown experiment is complete. Unmodified-peer certification,
TUIC reply deadlines/congestion mitigation, remaining UDP inbound routing and
WAN/broader-peer validation stay open. Production pacing/admission and dedicated
connection defaults are unchanged. Blackwire client and client release work is
deferred per the current scope.


### SOCKS UDP shared routing and inbound audit — 2026-10-28

[The bounded audit](udp-inbound-routing-audit.md) records the current server-side
UDP paths. SOCKS previously bypassed its dispatcher through a direct socket and
waited for one reply before reading the next packet or TCP closure. It now uses
shared routing per datagram, one bounded worker per sender/destination and an
independent response reader for persistent sessions. Handler/target changes retire
the old session. FakeIP replies retain the original destination; unresolved
names reach the selected outbound. Explicit unsupported-session results use the
routed roundtrip API; errors never fall back to direct sockets.

Each association has at most 32 flows and 16 queued datagrams per flow, a ten-
second dispatch deadline, and timer-driven 30-second idle expiry. TCP closure
aborts blocked workers and their owned response readers. The local relay uses
the TCP peer's address family. Empty requests/replies and extra replies are
preserved. A three-byte SOCKS UDP parser panic is also fixed.

All 145 protocol library tests pass, including seven new SOCKS regressions.
Three core QUIC pooling/reload tests pass, including real SOCKS handshakes through
native authenticated TUIC/Hysteria2 outbounds with pooling, 4,096-byte datagrams,
FakeIP restoration, stable association sources and an IPv6 SOCKS relay. These are
local native peers, not new external-peer or WAN certification. Scoped protocol/
core Clippy for library/test targets with warnings denied, formatting and diff
checks pass. No full workspace or production suite pass is claimed.

Trojan, VMess, SS2022, Mux.Cool/XUDP and native TUIC UDP still have direct inbound
paths. Hysteria2 already uses shared datagram dispatch. The audit is complete;
those migrations are explicit open tasks, starting with Trojan. Client/TUN and
client releases remain deferred. No production pacing, admission or pool-default
change is introduced.


### Trojan UDP shared routing — 2026-10-28

[The inbound audit](udp-inbound-routing-audit.md) now records Trojan as routed.
Its authenticated inbound passes source/user context to shared route selection
instead of opening a direct socket. A private worker extracted from SOCKS owns
route/session reuse, changed-handler retirement and routed roundtrip compatibility;
all SOCKS regressions remain passing. Errors never trigger a direct bypass.

Trojan retains address/length/CRLF framing and the 8192-byte maximum. Incremental
parsing preserves partial bytes across timer ticks, rejects invalid headers and
partial EOF, and handles coalesced/empty frames. Destination sessions receive
independently; one bounded response queue and writer serialize reply frames with
per-user download limits/accounting. The existing authenticated connection permit
remains held until association closure. Upload limits run in the shared worker.
Each stream admits 32 flows with 16 queued requests each and 32 queued responses;
control closure cancels blocked opens, sends, readers and wire writes.

All 152 protocol library tests and four core QUIC pooling/reload tests pass,
including eight Trojan regressions and authenticated native TUIC/Hysteria2
exchanges with FakeIP and 4096-/8192-byte payloads. Scoped protocol/core Clippy
(library/tests, warnings denied), formatting and diff checks pass. No full
workspace/production suite or new external-peer/TLS-wrapper/WAN certification is
claimed. Graph tools were unavailable; direct source and tests provide current
evidence. Client development/releases remain deferred and defaults unchanged.
Next: VMess UDP inbound routing, then SS2022, Mux/XUDP and native TUIC.


### VMess UDP shared routing — 2026-10-28

[The inbound audit](udp-inbound-routing-audit.md) now records VMess as routed.
Authenticated VMess UDP sends each complete AEAD datagram to the shared routing
worker, retaining the fixed destination, source/user context and FakeIP policy.
Handler/target changes retire the prior session; failures never bind a direct
socket. One bounded request queue and response queue keep sends and replies
independent. Idle expiry and association drop cancel blocked opens/sends/readers
and wire writes. Existing authentication, connection permits, bandwidth budgets
and user accounting remain in place.

Each reply is one encrypted body chunk. Empty replies are skipped because empty
VMess chunks mean EOF. Oversized replies are dropped before touching writer state,
using the existing negotiated limit (2030 bytes for ordinary AES-GCM; less with
length authentication/padding). Subsequent valid replies preserve the session.

All 158 protocol library tests and five core QUIC pooling/reload tests pass,
including seven VMess relay regressions, AES/ChaCha with optional masking/padding/
authenticated lengths, and real authenticated VMess through native TUIC/Hysteria2
with FakeIP, pooling and 512-/2030-byte payloads. Scoped protocol/core Clippy
(library/tests, warnings denied), formatting and diff checks pass. No full
workspace/production suite or new external-peer/TLS-wrapper/WAN certification is
claimed. Graph tools remain unavailable; direct source and tests provide evidence.
Client development/releases and defaults remain unchanged. Next: SS2022 UDP
inbound routing, then Mux/XUDP and native TUIC.


### SS2022 UDP shared routing — 2026-10-28

[The inbound audit](udp-inbound-routing-audit.md) now records SS2022 as routed.
The core listener supplies the instance dispatcher. Authenticated packets select
shared destination sessions instead of direct upstream sockets, with FakeIP and
unresolved domains handled by shared policy. Replay records remain keyed by PSK
and client session ID for 60 seconds independently of 30-second flow retirement.
Invalid/replayed packets cannot roam or refresh state; route/admission failures
do not erase accepted replay IDs. Credential rotation keeps key-specific windows.

Each entry permits 32 destination flows with 16 queued requests each. Per listener,
4096 flow reservations cover workers and owned readers through cancellation,
while 2MiB of payload-owned reservations bound pending request bytes through
handler clones. Shared server-session reply IDs are synchronized, allocated after
bandwidth waits, checked for exhaustion and preserved across route changes.
Replies use the latest authenticated address and original destination metadata.
Wire-size checks, empty packets, user limits/accounting and IPv4/IPv6 remain.

All 166 protocol library tests, 30 core library tests and one SS2022 UDP integration
test pass (197 total); one existing external sing-box core test remains ignored.
Eight new routing regressions cover replay/roaming, concurrency, route failures,
admission, cleanup, PSK rotation, reply sizing and counter exhaustion. The native
core fixture starts the real SS2022 listener and verifies FakeIP and 4096-/8192-
byte exchanges through TUIC/Hysteria2, stable sources and listener release on drop.
The existing server fixture now has a separate direct dispatcher, preventing a
routing loop into the proxy-under-test. Client product work remains deferred.

Scoped protocol/core Clippy for library/test targets with warnings denied,
formatting and diff checks pass. No full workspace/production suite, new external
interoperability or Linux recvmmsg runtime pass is claimed. Graph tools remain
unavailable; source reads and scoped tests provide evidence. Pacing and opt-in
pooling defaults are unchanged. Next: Mux.Cool UDP/XUDP, then native TUIC.


### Mux.Cool UDP and XUDP shared routing — 2026-10-28

[The inbound audit](udp-inbound-routing-audit.md) now records both mux UDP paths
as routed. Session IDs retain default New targets and optional per-packet Keep
targets; XUDP keeps one active GlobalID and addressed replies. Shared selection
restores FakeIP and routes domains without direct bypass. A changed route retires
its association; GlobalID/session replacement retires old scopes and queued replies.

A connection-owned UDP reply writer serializes complete encoded frames under the
existing mux writer lock. Retiring a scope cancels pending enqueues/budget/lock
waits and discards queued replies, while an already-started frame finishes intact.
Whole-connection closure cancels all owned workers and the writer. Ordinary End
admits final payload and drains earlier admitted attempts for at most ten seconds
without blocking demux; failures/deadline expiry do not imply UDP delivery. XUDP
retains targetless End behavior. A stateful frame reader survives timer ticks and
rejects partial EOF. Empty datagrams and the 65535-byte mux limit remain supported.

Per connection, 32 UDP scopes and 32 destination-flow reservations cover active
and retiring workers/readers. Each flow queues 16 requests; payload-owned 2MiB
reservations bound pending request bytes. The UDP reply queue holds 32 frames.
A one-second timer retires flows after 30 seconds idle. These bounds do not claim
global process limits or new TCP mux admission policy.

All 176 protocol library tests, 31 core library tests and the TCP mux integration
test pass (208 total); one existing external sing-box core test remains ignored.
Ten routed mux regressions cover lifecycle/framing, End drain/deadline, GlobalID
replacement, no-direct-send, admission and cancellation. Actual VLESS listener
fixtures verify ordinary mux/XUDP through native TUIC/Hysteria2 with FakeIP,
empty/4096-/8192-byte packets, stable sources and listener release. Existing local
Vision TLS/REALITY fixtures also pass. Scoped protocol/core Clippy (warnings
denied), formatting and diff checks pass. No full workspace/production suite or
new external-peer/WAN validation is claimed. Graph tools remain unavailable;
source and tests provide evidence. Client development/releases and opt-in pooling
defaults remain unchanged. Next: native TUIC UDP inbound routing.


### Native TUIC UDP shared routing — 2026-10-28

[The inbound audit](udp-inbound-routing-audit.md) now records native TUIC as routed.
The authenticated server passes its dispatcher to association-owned destination
workers. FakeIP, domains and changed-handler selection use shared policy, and
failed outbounds never create a direct bypass. The common worker now lives in
blackwire-app with a protocol re-export, avoiding a transport/protocol dependency
cycle. Its session owner closes outbound references before releasing sink-held
resource reservations.

Dissociate, exact bounded control readers, heartbeat handling, association expiry,
fragment reassembly/purge and finite closed-ID tombstones remain. Retirement marks
an association inactive synchronously under the same guard as complete reply
fragment submission. Each association retains one reply packet sequence across
concurrent destinations and route changes. Source/user metadata, bandwidth budgets
and accounting remain. Each association admits 32 routed destinations; the existing
512-slot connection budget reserves before opening and survives worker/reader
cancellation. It remains a hard direct-socket bound for one-socket direct routes;
proxy outbounds own additional endpoint/socket budgets. Two MiB of payload-owned
reservations cover both queue layers and handler clones. Shared dispatch deadlines
and timer-driven flow/association cleanup remain bounded.

All 149 app, 194 transport, 176 protocol and 32 core library tests pass, plus three
TUIC integration tests (554 total); one existing external sing-box core test remains
ignored. Six routed regressions verify no-direct-send, admission, cancellation,
metadata, fragmentation, concurrency and route changes. Existing Dissociate and
pooling/retirement regressions pass. Actual authenticated TUIC listeners exchange
FakeIP and empty/4096-/8192-byte packets through TUIC/Hysteria2, preserve source
associations and release listeners on drop. Scoped four-package Clippy (warnings
denied), formatting and diff checks pass. No full workspace/production suite or
new external-peer/WAN certification is claimed. Graph tools remain unavailable;
source and scoped tests provide evidence. Client development/releases and pacing/
opt-in pooling defaults are unchanged.

All inbound paths listed in the bounded audit now use shared routing. Hysteria2
still uses routed one-reply roundtrips; next add persistent inbound sessions and
independent replies. Unmodified-peer cleanup, strict TUIC deadlines and WAN gates
remain open.


### Persistent Hysteria2 UDP inbound — 2026-10-28

Hysteria2 now owns persistent shared-route destination workers under each wire
session ID. Each packet rechecks handler/target identity; independent receive
readers preserve delayed, extra, empty and fragmented replies. Replies retain the
original destination, including FakeIP. An atomic per-session reply packet counter
is independent of request IDs and shared across destinations and route changes.
The protocol's 16-bit counter wraps; it is not a cryptographic nonce. Explicit
unsupported-session results retain routed roundtrip compatibility; route/session
errors never create direct bypass sockets. Authenticated user/source context,
bandwidth budgets and traffic accounting remain in the shared path.

Per connection, admission bounds 256 wire-session records and 256 active/retiring
routed flows, with 32 destinations per session and 16 queued requests per flow.
Payload-owned reservations bound pending request bytes to 2MiB. A separate 2MiB
encoded-reply budget survives channel dequeue, fragment clones and QUIC queue
ownership. Readers can hold a newly encoded response before acquiring that budget;
these are scoped queue bounds, not a total process-memory guarantee. Oversized
single replies are dropped rather than waiting for impossible admission. A
one-second timer retires flows after 30 seconds idle and empty session metadata
(including the reply counter) after 60 seconds idle.

The authenticated connection owns the UDP service, which owns the scheduler and
flow workers/readers. Expiry, owner cancellation and connection closure cancel
pending work. Queued replies carry a flow lifetime token and the scheduler skips
retired packets; datagrams already submitted to QUIC cannot be retracted. Existing
fragmentation, scheduler classes and experimental FEC policy remain unchanged.
No pooling, pacing or production-admission default changes accompany this work.

All 149 app, 205 transport, 176 protocol and 33 core library tests pass (563),
plus three Hysteria2 integration tests (566 total); one existing external sing-box
core test remains ignored. Eleven new transport regressions cover route reuse and
changes, independent IDs/replies, fragmentation, bounded admission, retained byte
ownership, retired-queue filtering and cancellation of blocked open/send/budget
waits. Actual authenticated listeners verify FakeIP through both native TUIC and
Hysteria2 peers, stable upstream sessions, delayed/extra/empty replies and listener
release. A separate experimental-FEC integration run passes all four tests,
including the XOR-enabled case; FEC remains opt-in. Scoped Clippy, formatting and
CRLF-aware diff checks pass. No full
workspace/production suite or new external-peer/WAN certification is claimed.
Graph tools remain unavailable; direct source and scoped tests provide evidence.
Client development/releases and privileged TUN work remain deferred.

Next active roadmap item: integrate OS hostname-bootstrap protection/policy during
resolver consolidation. Unmodified-peer cleanup, strict TUIC reply deadlines and
WAN/broader-peer gates remain open.


### Protected system hostname bootstrap — 2026-10-28

The [DNS policy](dns-policy.md) and [audit](dns-sniff-audit.md) now record one
system hostname boundary in blackwire-common for upstream bootstrap, explicit
system destination/routing fallback and common hostname-capable TCP/UDP helpers.
It preserves OS lookup when no protection is requested. An inherited mark/interface
or explicit dialer mark selects system-configured DNS through shared protected
sockets. Errors never trigger an opaque OS or public-default retry. System DNS
configuration failures also propagate from resolver construction instead of
silently selecting public default servers. Configured traffic DNS/FakeIP/cache
and upstream scheduling remain independent, avoiding bootstrap recursion.

The existing protected Hickory socket adapter moves from app to common and
propagates explicit dialer marks as well as inherited protection. Endpoint
conversion occurs before I/O, retaining literal bypass, endpoint-list order,
ports and IPv6 scope/typed flow data. `tcp_connect_to`, `dial_to` and `udp_bind`
retain their supported concrete input forms; downstream generic wrappers must
replace Tokio's `ToSocketAddrs` bound with `ToEndpoints`. Lookup waits are bounded
to five seconds within existing caller deadlines. Protected bootstrap reads system
configuration per call with no result cache or global runtime handle. New lookups
observe protection changes; previously started OS blocking jobs cannot be revoked.

Protected mode does not promise every OS NSS/mDNS/split-DNS behavior, identical
answer ordering or protection of a system stub's own upstream sockets. Existing
numeric-only proxy configuration fields are not broadened. No new JSON/database
knob or client/TUN rollout is included. Platform/schema validation and external
encrypted-DNS interoperability remain open.

All 56 common, 148 app, 205 transport, 176 protocol and 33 core library tests pass
(618); one existing external sing-box core test remains ignored. New regressions
verify endpoint forms/scopes, OS localhost behavior, local UDP/TCP A/AAAA and
negative responses, bootstrap TLS identity/ports and protection failure before
peer I/O. Two existing runtime tests moved to common. Six Hysteria2/TUIC integration
tests also pass (624 total), along with workspace compilation, scoped five-package
Clippy (warnings denied), formatting and CRLF-aware diff checks. Graph tools remain
unavailable; direct source and scoped tests provide evidence. No full production
suite or privileged Linux/Windows/TUN validation is claimed. Client development
and future releases remain deferred. Next: networking platform validation and
schema mapping before exposing more socket controls.


### Ten-item implementation and validation batch — 2026-10-28–29

[The execution record](batch-first-ten-20261028.md) identifies ten distinct tasks
completed in this batch. The first-ten TUIC timing, combined production-deadline
and real-WAN items remain open; capability declarations, startup admission and a
regression baseline were completed instead. The duplicate QUIC/shared-metadata
entry is covered by the same implementation and is not counted twice in the ten.

Typed outbound TCP socket controls now validate scope, platform and ranges before
mapping into the shared dialer. Existing otherwise-plain handlers select that
mapping path when controls are present. MySQL migration 0020 persists socket
settings and TLS fingerprint choice with revision-fork, omission/reset and deletion
semantics. A disposable MySQL 8.4 test passes upgrade/save/load/fork/reset/delete;
its container was removed without modifying any user database.

Optional standard browser TLS uses pinned BoringSSL bindings and the existing
FingerprintProfile. Native TLS remains the default; selecting a profile does not
disable certificate/name verification. Both supported aliases have captured list
comparisons and trusted TLS 1.2/TLS 1.3 exchanges, plus wrong-name/untrusted-cert
rejection. Stock Xray TLS/Vision interoperability passes with the browser backend.
Scope/build-feature errors fail before listeners start.

QUIC v1/v2 Initial sniffing verifies AEAD before parsing bounded CRYPTO data and
SNI. RFC vectors, truncation/tampering, configuration guards and shared-worker
metadata retention/hot-reload tests pass. Payload bytes remain unchanged. The
[sniffing limits](quic-sniffing.md) explicitly exclude cross-datagram ClientHello
assembly and per-DCID routing within one logical destination flow.

Generic record forwarding and known upstream response codes use the existing DNS
transport/query policy. The module owns intercepted-record/FakeIP decisions;
listeners retain framing, admission and wire bounds. Native record queries do not
add a competing cache or outbound-selection engine. Traffic and legacy address-only
transports retain the one real-address cache.

A typed capability registry declares roles, transport ownership, security wrappers,
Vision/REALITY and multiplexing constraints. Shared validation rejects unsupported
REALITY transports, Vision over plaintext/framed transports, enabled generic
outbound mux and explicit QUIC-only/TCP combinations before constructing resources.
Supported native Vision XUDP remains verified. The
[regression baseline](regression-baselines.md) defines checks for later refactors.

The seven-package default library suite passes 674 tests, with six opt-in tests
ignored in that invocation. Seven native integrations pass. Explicit external-peer
and disposable-database suites pass separately; repeated feature-build tests are
not counted as distinct new tests. Scoped default/feature Clippy, workspace and
browser-feature CLI compilation, formatting and diff checks are the build gates.
No full workspace/production test-suite or cross-platform/WAN certification is
claimed. Graph tools remain unavailable; direct source and scoped tests provide
current evidence. Client work remains deferred.

[Raw stock-peer measurements](benchmarks/first-ten-2026-10-28/README.md) retain both
successful association cleanup and failed strict traffic/recovery cases. CUBIC
receives 110/128, 89/128 and 92/128 under reorder/jitter/loss cases; BBR receives
106/128, 128/128 and 107/128 but still fails recovery gates. Neither is admitted as
a general mitigation. Production pacing, congestion and dedicated/pooling defaults
remain unchanged. Real WAN validation still needs authorized remote test hosts.
