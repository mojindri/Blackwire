# Sniffing and DNS policy audit

This is a source audit of the app sniff/dispatcher/DNS modules, core DNS
construction, protocol destination resolvers, and TUN runtime/NAT/TCP bridge.
The original audit used direct source reads while graph indexing was unavailable.
The graph daemon/index and MCP connection were restored on 2026-10-08; SS2022
session work uses graph queries with coverage checks. Runtime TUN behavior on Linux/Windows and external DNS interop
were not tested. This does not certify every bootstrap resolver in the workspace.

## Sniffing boundary

`blackwire-app/src/sniff.rs` returns protocol/domain metadata. HTTP/TLS stream
reads are bounded and replayed through `PrependedStream`; reverse writes remain
usable. Destination overrides are applied separately by the dispatcher and now
require the detected protocol to appear in `dest_override`. Disabled and
metadata-only configurations also suppress buffered analysis.

Fixed: FakeDNS-only configuration previously waited for stream bytes. It now
returns without polling the stream; `sniff_fakedns` only reverse-looks up the
destination. TLS SNI parsing now stays inside declared record, handshake,
extension and server-name list lengths. Malformed/truncated names cannot be
extracted from bytes outside those boundaries.

Bounded QUIC v1/v2 client Initial sniffing now feeds the shared UDP context/router;
see [the support limits](quic-sniffing.md). Unknown protocols remain opaque.
HTTP/TLS sniffing still makes one bounded read; fragmented headers can be missed.
`route_only` suppresses content destination rewrites. FakeIP restoration is a
separate dispatch operation and still restores a known fake target for dialing.

## Resolution consumers

| Consumer | Current behavior |
| --- | --- |
| Dispatcher IP-rule probes | `DestinationResolver` with Routing/Prefetch intent: configured `DnsModule` then optional system lookup; timeout choices are explicit |
| Freedom | `DestinationResolver` with optional shared module; applies outbound IP strategy and Happy Eyeballs afterward |
| Routed UDP inbounds (SOCKS5/Trojan/VMess/SS2022/Mux.Cool/XUDP/TUIC/Hysteria2) | Shared prepared routes and selected outbound sessions; DNS/FakeIP policy comes from the dispatcher/outbound |
| Ordinary VLESS UDP | Existing shared prepared route and pinned session |
| Standalone/direct protocol UDP compatibility helpers | `DestinationResolver` with explicit module/system choice and per-consumer address selection |
| DNS upstream hostname bootstrap | Shared system boundary: OS without protection; protected system DNS when protection is requested |
| TUN TCP bridge (Linux/Windows code) | Local SOCKS connection reaches normal inbound dispatch |
| TUN UDP NAT | Client mode uses shared dispatcher routing/FakeIP restoration; Freedom/direct, Trojan, ordinary/Vision VLESS, VMess, SS2022, Hysteria2 and TUIC outbounds expose persistent sessions; remaining proxy outbounds retain existing UDP capabilities; standalone mode retains protected direct sockets |

Core `instance/helpers.rs` builds `DnsModule` from server/FakeIP configuration.
`DnsModule` delegates real resolution to the resolver and owns FakeIP
allocation/reverse lookup and bypass filter decisions. `resolve_fake` enforces
the filter itself; intercepted address queries use `resolve_intercepted`.
`DnsConfig.query` defines upstream scheduling and an explicitly disabled
client-subnet policy; runtime constructors pass it to the existing resolver.

## Follow-up work

- [x] Preserve explicit upstream ports in every Hickory connection config,
  including UDP's TCP fallback. Separate TLS/HTTPS server names from ports,
  support bracketed IPv6, and retain HTTPS paths/queries. Parsing is now separate
  from hostname bootstrap; malformed authorities are skipped by existing policy.
- [ ] Verify live TLS/HTTPS upstream interoperability. Hickory uses the TLS
  server name as the HTTP authority too, so custom-port virtual hosting and
  literal IPv6 HTTP authorities need wire verification before claiming full
  encrypted-upstream compatibility.
- [x] Separate upstream parsing/bootstrap and transport creation from resolver
  cache/FakeIP policy; use the shared socket protection policy for Hickory
  TCP/UDP sockets (including TCP underneath TLS/HTTPS).
- [x] Consolidate real-address cache ownership in `DnsResolver`: one bounded
  512-entry LRU cache with normalized keys, positive/negative expiry metadata,
  and no duplicate module or Hickory response cache.
- [x] Make construction and routing OS fallback explicit runtime policy, preserve
  current defaults, and share foreground/prefetch lookup logic.
- [x] Map fallback policy into JSON configuration and stored revisions;
  verify reload classification and persistence behavior.
- [x] Centralize real destination resolution without losing per-outbound address
  selection behavior; distinguish remote-server bootstrap from traffic queries.
- [x] Route client TUN UDP through the shared dispatcher; preserve logical flow
  reuse and original peer tuples on replies, including FakeIP.
- [x] Add persistent Freedom/direct UDP sessions with source-port reuse,
  independent receive, multiple/unsolicited replies, and per-send route checks.
- [x] Adopt sessions in plain and transport-wrapped Trojan outbounds; verify
  framed replies, cancellation, and TUN/FakeIP behavior over TCP/TLS/WS/TLS+WS.
- [x] Adopt native Hysteria2/TUIC sessions; verify association-ID filtering,
  independent replies, FakeIP preservation and per-flow connection cleanup.
- [x] Adopt ordinary VLESS sessions; verify delayed response headers, cancellation,
  socket reuse and TUN/FakeIP behavior over TCP/TLS/WS/TLS+WS.
- [x] Adopt VMess AEAD sessions; verify packet boundaries, authenticated replies,
  cancellation, nonce exhaustion, socket reuse and TCP/TLS/WS/TLS+WS FakeIP tuples.
- [x] Adopt native SS2022 outbound sessions with authenticated reply metadata,
  replay windows, server restart retention and local-DNS TUN/FakeIP verification.
- [x] Harden SS2022 inbound UDP replay, retention, reply-task ownership,
  empty-datagram handling and IPv6 sockets.
- [x] Adopt VLESS Vision/XUDP sessions; verify ordinary/Vision REALITY UDP locally
  and outbound sing-box TLS/REALITY interoperability.
- [x] Add Hysteria2/TUIC native fragmentation and bounded reassembly.
- [x] Evaluate shared-connection demultiplexing; record pool ownership,
  bounded queues, ID isolation and protocol cleanup in `quic-udp-sharing.md`.
- [x] Wire opt-in TUIC/Hysteria2 pools through typed configuration, stored revisions
  and prepared instance handover; verify dedicated defaults and old lease draining.
- [ ] Finish external pooled validation and measurements; keep dedicated flows
  as the current default.
- [ ] Verify privileged platform runtimes / additional peers.
- [x] Define upstream-selection/client-subnet policy before changing cache keys;
  preserve adaptive defaults, support ordered attempts, and keep ECS disabled.
- [x] Define and enforce FakeIP interception query/filter ownership in `DnsModule`.
- [x] Wire a client intercepted address DNS listener with UDP/TCP framing,
  conservative TTLs, explicit unsupported-record responses, and lifecycle.
- [ ] DEFERRED: verify privileged TUN DNS capture and finish macOS IPv6/Windows capture.
  Generic records and upstream error-code preservation are implemented in the 2026-10-29 milestone.
- [ ] Extend fragmented HTTP/TLS coverage. Bounded QUIC metadata sniffing is implemented;
  its documented cross-datagram/per-DCID limits remain.

Validation: 109 app unit tests passed. Added checks cover byte replay and reverse
writes, no stream polling for metadata-only/FakeDNS-only sniffing, buffered
configuration guards, protocol-specific overrides, and invalid TLS lengths.

Port milestone validation: 114 app unit tests passed, including local UDP/TCP
DNS responders on ephemeral ports (A and AAAA lookups), a bare SocketAddr lookup,
and pure parsing checks for protocol defaults, custom ports, IPv6, encrypted
server names, HTTPS paths/queries, and invalid authorities. Workspace compilation,
strict app Clippy, formatting and diff checks passed. `url` is reused from the
workspace for authority parsing. The existing '/' HTTPS path default and
all-invalid-upstream system fallback remain unchanged.

Transport milestone: `upstream.rs` owns parsing and explicit OS bootstrap;
`transport.rs` exposes `DnsTransport` and constructs `HickoryTransport`;
`runtime.rs` adapts Hickory socket hooks to the common `Dialer`. The resolver
can accept an injected lookup transport. The subsequent cache consolidation
below replaces the module/DashMap/Hickory cache layers with one resolver cache.
Upstream selection/client-subnet policy is defined in the subsequent milestone.

The runtime adapter preserves local bind hints, unconnected UDP sockets, Tokio
task/timer ownership, and Hickory's 5-second default TCP deadline. The common
dialer gained `dial_bound` so local TCP binds use the same protection path.
Protection is read at socket creation and errors are propagated. QUIC upstreams
remain unsupported; there is no unprotected QUIC binder. OS hostname bootstrap
still uses the system resolver and requires separate protection/policy work.

Validation: 118 app and 47 common unit tests passed (165 total), including existing
local UDP/TCP DNS exchanges, transport-independent positive/negative cache
behavior, empty-answer rejection, IPv4/IPv6 UDP binding, and TCP bind/error
preservation. Workspace compilation, strict app/common Clippy, formatting and
diff checks passed. External encrypted DNS and other-platform TUN verification
remain pending.

Cache milestone: `DnsModule::resolve` delegates to `DnsResolver`; Hickory's
response cache has capacity zero for both system and custom upstreams. Transport
results now carry optional absolute positive/negative deadlines through a new
default trait method, so existing `DnsTransport::lookup` implementations remain
compatible. Hickory supplies positive lookup expiry and SOA-derived negative TTL
when available. The resolver retains results only until that deadline, capped
at 300 seconds positive and 5 seconds negative. Missing positive metadata uses
60 seconds; missing negative metadata uses 5 seconds. Zero/expired deadlines
are never cached. This deliberately replaces the earlier fixed, layered TTLs.

The shared `DnsCache` stores error reasons and reads positive/negative results
atomically. Positive-only reads no longer remove negative entries. Cache keys
preserve the resolver's existing lowercase/trailing-dot normalization, and
expired entries are removed lazily with LRU eviction bounding total memory.
FakeIP allocation/reverse lookup/filter behavior is unchanged. Concurrent miss
coalescing and network-change invalidation are not added by this milestone.

Validation: 123 app unit tests passed. New checks cover normalized/zero-TTL
replacement, negative-entry retention, expired transport deadlines, resolver LRU
capacity, and negative expiry metadata. Local DNS responders verify that Hickory
does not retain an extra cache and that repeated zero-TTL module lookups query
upstream again while FakeIP mappings remain stable. Workspace compilation,
strict app Clippy, formatting and diff checks passed.

Fallback milestone: `DnsFallbackPolicy` names four independent choices:
all-invalid-upstream fallback, routing-error fallback, foreground routing-timeout
fallback, and prefetch-timeout fallback. Defaults remain true/true/true/false.
`DnsModule`, `DnsResolver` and `HickoryTransport` expose `new_with_fallback`;
existing constructors use the default policy. `DnsFallbackPolicy::STRICT`
disables these fallback choices. Foreground routing and prefetch use one helper
with separate 3-second configured/system deadlines and lazy system lookup.
Returned addresses retain the original destination port in routing probes.

Example for callers constructing a runtime module:

```rust
use blackwire_app::dns::{DnsModule, DnsModuleConfig, DnsFallbackPolicy};
let dns = DnsModule::new_with_fallback(config, DnsFallbackPolicy::STRICT).await?;
```

Empty upstream configuration still selects system DNS as the primary resolver;
strict mode rejects an
all-unusable nonempty upstream list. Partial invalid lists continue to use valid
entries. Hostname bootstrap remains an OS lookup, and protocol-specific OS
destination resolvers remain outside these routing/construction fallback choices.
Configured Freedom resolution still propagates failures as before.

Validation: 129 app unit tests passed, including lazy fallback, configured
success/errors/empty answers, purpose-specific timeout defaults, strict opt-out,
prefetch-timeout opt-in, system error/timeout propagation, and invalid/mixed/empty
upstream construction. Workspace compilation, strict app Clippy, formatting and
diff checks passed.

Configuration/revision milestone: the shared schema owns `DnsFallbackPolicy`,
and core passes `dns.fallback` into module construction. For example:

```json
{
  "dns": {
    "servers": ["udp://1.1.1.1:53"],
    "fallback": {
      "invalidUpstreams": false,
      "routingErrors": false,
      "routingTimeouts": false,
      "prefetchTimeouts": false
    }
  }
}
```

Missing JSON flags use legacy defaults; unknown fallback flags are rejected.
Default policy is omitted when serializing config, preserving existing JSON
shape. MySQL migration 0017 adds four defaulted boolean columns; snapshot loads,
revision copies, and CLI imports preserve them. Routing/DNS API responses expose
`dnsFallback`; older writes omitting it preserve the stored policy, while `{}`
explicitly resets defaults. The existing frontend preserves these values.
DNS upstream/policy changes use prepared instance handover, and unchanged DNS
with routing-only edits remains hot-swappable. This verifies classification and
runtime construction, not an end-to-end live traffic handover.

Validation: config/store/core/app library suites, all 37 core production-readiness
tests, workspace compilation, strict package Clippy, frontend typechecking,
formatting, and diff checks passed. A disposable MySQL 8.4 integration run
applied all migrations and verified default policy, strict/mixed policy saves,
snapshot reconstruction, omission preservation through revision forks, explicit
default reset, and the original revision remaining unchanged. The test container
was removed after verification.

Destination-resolution milestone: `dns/destination.rs` provides one borrowed
`DestinationResolver` over the existing module/cache or explicit system primary.
Dispatcher probes/prefetch, Freedom, and the six audited protocol UDP paths use
it. Destination intent propagates configured DNS errors without adding routing
fallback or routing deadlines. Routing/Prefetch intent keeps the existing
purpose-specific fallback/deadline helper. Literal addresses bypass DNS; all
answers preserve order and destination port. System traffic queries retain
complete socket addresses, including IPv6 scope information.

Single-address consumers choose `First` or `PreferIpv4` explicitly, with first
IPv6 retained if no IPv4 exists. Freedom still owns family filtering, ordering,
literal IPv6 rejection, loopback checks, and Happy Eyeballs. FakeIP mappings are
never returned as real answers. Existing system-only handlers remain system-only;
this consolidates their implementation without silently enabling configured DNS.
Upstream hostname bootstrap in `dns/upstream.rs` and proxy-server hostname
resolution in the common dialer stay separate from traffic queries. Client TUN
UDP now uses that same dispatcher, with persistent Freedom/direct sessions;
Trojan outbound now also has persistent associations; remaining proxy outbounds
still need session implementations.

Validation: 133 app and 100 protocol unit tests passed. New cases cover shared
cache reuse across traffic/routing/prefetch, mixed-family answer order and UDP
selection, IPv6-only fallback, literal bypass, port preservation, real answers
despite FakeIP allocation, configured failure/empty-answer propagation, and
system-primary lookup/error behavior. Existing Freedom family/Happy Eyeballs
checks and local UDP relay tests passed.
Workspace compilation, strict app/protocol Clippy, formatting, and diff checks
also passed.

Query-policy milestone: see [DNS query policy](dns-policy.md) for the precise
scheduling, response/error, cache, and bootstrap boundaries. `adaptive` preserves
existing Hickory/OS options; `ordered` fixes upstream order and sets one concurrent
upstream request per DNS query. Client subnet is explicitly `disabled`; enabling
static, inferred, or forwarded ECS is rejected rather than ignored. EDNS payload
sizing remains enabled for custom upstreams, with local wire checks confirming
no subnet option. Cache keys remain unchanged because each resolver has one
immutable query policy and client subnet never varies.

JSON uses `dns.query`; routing/DNS API uses `dnsQuery`. Omission keeps defaults in
JSON and preserves the stored policy in API writes; an explicit API empty object
restores defaults. Migration 0018 stores selection with compatible defaults and
revision-copy support. Snapshot loads and CLI imports retain it. Core passes the
policy into construction; selection changes require prepared handover.

Validation: 137 app, 35 config, 20 core, and 3 store library tests passed.
The separately run database-only test passed against disposable MySQL 8.4,
covering migration 0018 defaults, ordered selection persistence, revision-copy
preservation when older clients omit policy, snapshot reconstruction, default
reset, and original revision immutability. Local wire fixtures verify adaptive
parallel queries, ordered first-upstream success, TCP refusal failover, terminal
SERVFAIL propagation, and EDNS without ECS. Workspace compilation, strict
package Clippy, frontend typechecking, formatting, and diff checks passed.

FakeIP query/filter milestone: `DnsModule` owns synthetic-vs-real decisions in
`dns/interception.rs`. Eligible A queries allocate/reuse FakeIP without real
lookup; eligible AAAA queries return `NoData` without allocation or lookup.
Bypassed/disabled queries use the real resolver/cache and retain the requested
family. Failures propagate; they do not become fake answers. Literal addresses
and empty names never allocate, and intercepted empty names are rejected.
`resolve_fake` now enforces filters directly. Configured bypass entries and names
normalize ASCII case/trailing dots; exact and suffix matches require label
boundaries. Blank filter entries are ignored. Canonical names share FakeIP
mappings and reverse metadata. Pools with no usable hosts are rejected.

The [policy document](dns-policy.md) records the IPv4-only AAAA behavior, unchanged
LRU recycling, and listener boundary. Core retains its existing localhost bypass;
operator filter settings and persisted FakeIP state are not added. The subsequent
listener milestone wires this API; complete platform capture remains pending.

Validation: all 143 app tests passed. Added checks cover module-level filter
enforcement and label boundaries, canonical mapping/reverse metadata, concurrent
name variants, no allocation or real lookup for eligible AAAA, real-family
answers/cache reuse for bypasses, disabled mode, lookup failure propagation,
literals/empty names, and rejection of pools without usable hosts. Existing
dispatcher FakeIP restoration and real destination-resolution tests passed.
Workspace compilation, strict app Clippy, formatting, and diff checks passed.

Listener milestone: `dns/listener.rs` serves A/AAAA over loopback UDP/TCP in both
address families, bound before TUN startup. The client shares `Instance`'s DNS
module, including its FakeIP mappings and real cache. Missing client DNS config
selects a shared system-primary module. Answers have TTL 0 to avoid extending
real expiry or recycled mapping lifetime. Eligible AAAA yields empty NOERROR;
non-address records receive NOTIMP. Lookup errors/timeouts receive SERVFAIL;
malformed/class/version failures have explicit DNS responses. UDP limits payloads
and supports truncation/TCP retry; TCP handles framing and successive requests.
EDNS client options/ECS and DNSSEC assertions are not echoed.

Requests/connections are bounded and deadline-controlled. Dropping the listener
cancels live jobs. Client shutdown keeps DNS until TUN cleanup completes; a DNS
task failure also triggers TUN shutdown. Linux UDP/TCP DNS redirects now exclude
protected socket marks and share install/undo arguments; macOS TCP DNS precedes
generic TCP interception. Tests exercise source code/command generation, not
privileged OS capture. macOS IPv6 and Windows DNS capture, generic records, and
upstream error-code forwarding remain pending.

Validation: 149 app, 5 client, and 20 core library tests passed, plus 9 route
generation tests. Local fixtures cover UDP/TCP address replies, shared FakeIP
state across both loopback families and the core instance, AAAA no-data, bypass
cache reuse, TTL 0, DNS error responses, EDNS option stripping/version errors,
UDP truncation/TCP retry, fragmented TCP framing, bind failures, and live-client
closure on drop. Workspace compilation, strict app/client/core/transport Clippy,
formatting, and diff checks passed. No TUN device or privileged routes were
installed during verification.
All 37 core production-readiness tests also passed. Response packets are ignored
without generating replies, including when they carry unsupported EDNS versions.

TUN UDP milestone: client capture uses the core instance dispatcher and the
configured SOCKS inbound tag. Per-flow queues are bounded to 64 datagrams and
workers process requests in order, with a 10-second dispatch deadline. Replies
retain the original peer tuple after FakeIP restoration. Errors fail closed;
capacity/idle eviction, network-change clearing and drop abort active workers.
The initial integration used the one-reply roundtrip API. Freedom/direct now
implements persistent protected sessions with independent receive and source-port
reuse; other proxy outbounds still retain roundtrips. Session errors fail closed,
route changes retire the old association, and received packets refresh idle
activity. Tests verify multiple replies, FakeIP tuples, route changes, cancellation,
foreign-peer filtering and IPv4/IPv6 source-port reuse without OS capture.
Standalone transport constructors retain direct mode for compatibility. Tests
exercise routing/FakeIP, failure recovery, queue bounds, cancellation, IPv6
packets and an actual Instance-to-loopback UDP wire exchange without OS routes.

Trojan outbound session milestone: one authenticated UDP ASSOCIATE stream per
flow, using the existing length-delimited datagram codec and 8192-byte limit.
Partial receive frames survive cancellation; cancelled partial writes poison
the writer. Plain and transport-wrapped outbounds share one implementation,
with no detached tasks. Core wire fixtures cover TCP, TLS, WS and TLS+WS through
an Instance and TUN NAT table, including FakeIP destinations, multiple requests
and extra replies on one association, empty datagrams, and cleanup. External
interoperability, privileged capture, and changes to the inbound UDP relay remain
outside this milestone.

Native QUIC outbound milestone: Hysteria2 and TUIC adapters reuse an authenticated
connection within each flow and receive native datagrams independently. Foreign
association IDs are filtered; replies preserve the original TUN/FakeIP tuple.
Local disable flags fail before dialing; Hysteria2 rejects remote UDP disable.
The HTTP/3 client auth driver has an abort-on-drop owner, including setup errors
and cancellation. Flow drop closes dedicated QUIC connections. Loopback fixtures
cover auth, reuse, multiple/empty replies, failure paths, incomplete-fragment
withholding, oversize-send recovery, and cleanup. Both native client/server paths
now split packets to Quinn's datagram limit and reassemble with bounded state.
Fixtures cover 65,507-byte protocol packets, reordered/duplicate fragments and
cancelled receive; real socket relays cover 8 KiB echoes. Cross-flow connection
sharing with demultiplexing, external interop and OS capture remain pending;
production FEC remains disabled. See the architecture plan for bounds and the
macOS socket-size validation limit.


Ordinary VLESS session milestone: one fixed request destination per stream, shared
TUN routing/FakeIP restoration, and independent length-framed replies. Inbound
resolution uses the shared DestinationResolver once per protected connected UDP
socket. Seven protocol tests cover framing/cancellation/flow rejection/relay
cleanup; the core fixture adds four VLESS transport modes alongside Trojan.
REALITY UDP is wired but not wire-tested. Vision/XUDP and external upstream
interoperability remain pending; see architecture-plan.md for source evidence.


VMess session milestone: plain and transport-wrapped CMD_UDP adapters now share
TUN routing/FakeIP handling, one fixed request destination and independent AEAD
packet replies. The inbound relay retains its system-selected DestinationResolver
and protected connected UDP socket. UDP reads preserve chunk boundaries and
reject truncation; both directions stop before nonce reuse. Sends reject empty
packets (wire EOF) and payloads above 2030 bytes. Local cancellation, independent
AES-GCM wire, socket reuse and four TUN transport fixtures pass; external process
interoperability, larger-packet handling and platform runtime capture remain pending.


Native SS2022 outbound milestone: one protected connected socket per TUN route,
a fixed restored destination in encrypted packets, independent replies and no
outbound destination OS lookup. Response validation precedes replay-window
updates; two server sessions support restart handling with 60-second old-session
retention. Local AES-256-GCM fixtures and an Instance/dispatcher/TUN test with a
local DNS responder verify the original FakeIP tuple and upstream source-port
reuse. Existing SS2022 inbound DNS selection is preserved. Its missing UDP replay
filter, 30-second idle retention and detached reply tasks remain follow-up work.


Vision/XUDP milestone: VLESS mux now receives the VLESS inbound's shared DNS
module. A local-DNS TUN fixture resolves restored domains to both IPv4 and IPv6
upstreams through native VLESS inbounds, preserving original FakeIP reply tuples,
extra/empty replies, persistent source ports and flow cleanup. Vision over TLS
and ordinary/Vision UDP over REALITY pass. A separate opt-in sing-box 1.13.13
process fixture verifies outbound Vision/XUDP over TLS and REALITY. Privileged
capture, Windows/Linux runtime and additional external peers remain unverified.


QUIC pool validation: local sing-box TUIC/Hysteria2 now passes concurrent-flow
isolation, flow-drop survival and local endpoint cleanup with 19,800 exact replies.
The configured FakeIP restoration and instance handover fixtures remain covered
by the earlier core tests; this external probe uses direct loopback destinations
and adds no privileged TUN/FakeIP capture evidence. Dedicated remains the default
pending WAN/loss, broader peers/platforms and privileged runtime validation.
See [the measured report](benchmarks/quic-udp-pool-2026-10-08/summary.md).


Simulated-network pool validation now checks delay, reordering and controlled
packet loss against sing-box, with all-flow recovery and cleanup. TUIC pooled
fragmented traffic exposes unresolved deadline/loss behavior; dedicated remains
default. These loopback fixtures add no TUN/FakeIP capture or DNS-routing evidence.
See [the impairment report](benchmarks/quic-udp-impairment-2026-10-08/summary.md).


TUIC reordering isolation now observes complete upstream requests and local
fragment/queue/expiry counters. Repeated reorder-only misses include missing
complete requests before cleanup, with no recorded local reply-reassembly drops.
This adds no privileged TUN, FakeIP or DNS evidence; dedicated remains default.


## Protected system hostname boundary — 2026-10-28

`blackwire-common/src/host.rs` now owns system hostname resolution for audited
DNS-upstream bootstrap, destination/routing fallback and common TCP/UDP endpoint
helpers. Raw Tokio OS lookup remains only inside its unprotected branch in the
bounded app/common/core/protocol/transport source scan. Configured traffic DNS
continues through the application resolver/cache; bootstrap never recurses through
it or allocates FakeIP. Existing proxy-server fields restricted to numeric
endpoints are not broadened.

With no requested protection, the boundary uses OS lookup. Inherited mark/interface
or explicit dialer mark selects system-configured Hickory over the shared
`blackwire-common/src/dns_runtime.rs` adapter. This is the existing app runtime
moved down one layer, retaining TCP local bind/timeouts and unconnected UDP socket
semantics. Explicit marks reach DNS TCP/UDP sockets as well as the eventual data
socket. Both protected lookup and system-primary/fallback construction propagate
system-configuration errors without silently selecting public defaults. No failed
protected lookup retries through the opaque OS API.

`ToEndpoints` exposes hostname/literal/list descriptions before I/O and supports
the input forms of Tokio's sealed `ToSocketAddrs`. Existing helper call sites
retain address-order retries and their total TCP deadline. The public generic
bound changes to `ToEndpoints`; downstream generic wrappers constrained only to
Tokio's trait must update that bound. Literal ports, typed IPv6 scope/flow data,
endpoint order, and locally resolved numeric/named IPv6 zones are retained.
Lookups have a five-second awaited deadline and evaluate protection for each call;
a previously started OS blocking lookup cannot be retracted on protection changes.
Protected resolver instances read current system configuration, query A/AAAA and
have no result cache. Configured routing fallback flags still govern permission,
and configured DNS caches/upstream scheduling remain separate.

Protected mode does not certify OS NSS/mDNS, per-domain VPN/split-DNS equivalence,
OS answer ordering or system-stub upstream socket protection. No privileged TUN,
Linux/Windows runtime or new external DNS interop validation is claimed. Client
work remains deferred. No JSON/storage policy knob was added.

Evidence: 56 common, 148 app, 205 transport, 176 protocol and 33 core library tests
pass (618), with one existing external sing-box core test ignored. Local tests
cover address forms, IPv6 scopes, OS hosts semantics, both DNS protocols/families,
negative responses, bootstrap TLS identity/ports and invalid-interface rejection
before DNS socket I/O. Two existing DNS runtime tests moved from app to common.
Six Hysteria2/TUIC integration tests also pass (624 total). Workspace compilation,
scoped five-package Clippy (warnings denied), formatting and CRLF-aware diff checks
pass. Graph tools remain unavailable; direct source reads and scoped tests provide
current evidence. Platform/schema validation remains the next networking TODO.


## Generic records and QUIC metadata — 2026-10-29

Generic queries use the existing DNS transport/query policy and preserve supported
records, TTLs and known upstream response codes. The module's
`query_intercepted_records` owns FakeIP, family and transfer decisions; listeners
own request validation, framing and resource limits. Address-only custom transports
keep the existing real-address cache. Rich record transports add no separate cache
or outbound-selection engine. Details and scope are in [DNS policy](dns-policy.md).

The payload-aware UDP route API authenticates bounded v1/v2 Initials and supplies
QUIC/SNI metadata to the existing context/router without changing payload bytes.
Shared destination workers retain learned hints for later packets and clear them
when configuration disables sniffing. Cached routed roundtrips refresh context even
when handler/target identity stays unchanged; the route-only hot-reload regression
fails before that fix and passes afterward. [QUIC support limits](quic-sniffing.md)
exclude cross-datagram ClientHello assembly and independent per-DCID routing within
one destination worker.

[The completed batch](batch-first-ten-20261028.md) and
[regression baseline](regression-baselines.md) record functional, peer, database and
build checks. Strict impaired TUIC traffic/recovery and real WAN gates stay open.
Client work is deferred. Graph tools were unavailable; direct source and scoped
tests provide evidence.
