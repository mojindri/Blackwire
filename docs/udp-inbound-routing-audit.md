# UDP inbound routing audit — 2026-10-28

This bounded audit covers SOCKS5, ordinary VLESS, VLESS Mux.Cool/XUDP,
Trojan, VMess, SS2022, TUIC and Hysteria2 UDP inbound forwarding. It checks
whether their selected outbound comes from the shared dispatcher. It does not
certify every transport wrapper, platform or external implementation.

| Inbound path | Current forwarding | Follow-up |
| --- | --- | --- |
| SOCKS5 UDP ASSOCIATE | Shared route selection per datagram; persistent session reuse while handler/target identity match | Implemented and verified in this milestone |
| Ordinary VLESS UDP | Shared prepared route and pinned session | Retain existing routing behavior |
| VLESS Mux.Cool UDP | Shared routed destination flows scoped by wire session ID | Implemented with bounded End drain and serialized UDP replies |
| VLESS XUDP | Shared routed destinations under one active GlobalID per connection | Implemented with epoch retirement and per-packet reply destinations |
| Trojan UDP ASSOCIATE | Shared route selection per datagram; bounded destination sessions and independent replies | Implemented and verified; authentication, framing and user limits retained |
| VMess UDP | Shared route selection per datagram, one fixed-destination session and independent replies | Implemented with AEAD datagram boundaries and user limits retained |
| SS2022 UDP | Shared routed destination flows with independent replay retention, authenticated roaming and one synchronized reply counter | Implemented with listener-wide flow and request-byte bounds |
| TUIC native UDP | Shared routed destination flows owned by each association | Implemented with synchronized retirement, fragmentation and pre-open admission |
| Hysteria2 UDP | Shared routed destination flows under each wire session ID | Implemented with independent reply IDs/readers, bounded admission and owned cancellation |

## SOCKS implementation

The old relay created a direct socket without consulting its dispatcher, resolved
names using system-only DNS, and waited up to five seconds for one reply before
reading the next request or TCP control closure. Replies could be attributed to
the most recent request rather than their originating flow.

The inbound now supplies its dispatcher. Each `(UDP sender, original destination)`
gets a bounded worker and packet queue. Shared routing restores FakeIP, retains
unresolved domains for proxy outbounds, and selects the outbound. Each datagram
rechecks selection; a changed target/outbound handler retires the old reader and
session before opening the replacement. Session-capable outbounds have an
independent receive task, preserving extra and empty datagrams. Responses retain
the request's original destination, including FakeIP, and return only to that
flow's UDP sender.

An explicit `Ok(None)` session result permits the selected route's roundtrip API;
custom dispatchers without prepared routes use their own datagram dispatch API.
Route/open/send/receive failures never create a direct bypass socket. Later
packets may retry routing. Custom roundtrip paths retain their one-reply behavior.

Each TCP association admits at most 32 flows, each with 16 queued datagrams.
Overflow drops incoming packets. A ten-second deadline bounds route/open/send or
roundtrip work. A one-second timer removes flows idle for 30 seconds without
requiring new traffic. TCP closure or relay cancellation aborts flow workers;
their owned JoinSets abort response readers. Limits are per association, not a
global memory or socket admission policy. The listener binds the TCP peer's
address family. Source-IP filtering remains in place, with separate flow keys
for distinct UDP source ports. SOCKS fragmentation remains unsupported.

The datagram parser also now rejects a three-byte header before indexing ATYP,
fixing an out-of-bounds panic for direct callers of the parser.

## Validation

The initial SOCKS milestone passed all 145 protocol library tests, including
seven new SOCKS UDP tests:

- Real SOCKS handshake with unresolved domain routing and independent extra/empty replies.
- Reused session, changed route retirement and independent destination flows.
- Explicit unsupported-session routed roundtrip.
- Failed selected outbound with a real UDP trap proving no direct send.
- Bounded flow admission and TCP closure cancelling blocked opens.
- Separate sessions/reply ports for UDP peers sharing an IP.
- Short/fragmented frame rejection without panic.

Three core QUIC pooling/reload tests pass. The added test uses actual SOCKS
handshakes and native authenticated TUIC/Hysteria2 peers, with opt-in pooling,
4,096-byte datagrams, FakeIP restoration and unchanged peer source across two
exchanges. The Hysteria2 SOCKS relay is IPv6; the TUIC relay is IPv4. The test peer
echoes wire fragments, while real outbounds reassemble the reply. This is local
native verification, not external sing-box/Xray or WAN certification.

Scoped protocol/core Clippy (library and test targets, warnings denied),
formatting and CRLF-aware diff checks pass. No full workspace or production
suite pass is claimed.

Graph evidence originally used Verify tier, project Blackwire, generation
2026-10-08T21:29:56Z, targeted searches, SOCKS caller/callee trace and exact relay
snippet. Coverage was checked for candidate paths; changed/untracked files were
read directly. On resumption the graph tools were unavailable, so final source
reads and scoped tests provide current evidence. No graph completeness claim is
made.

## Evidence paths and remaining execution order

- `crates/blackwire-protocol/src/socks.rs`, `socks5_udp.rs`, `socks5_udp_tests.rs`
- `crates/blackwire-protocol/src/vless/inbound.rs`, `vless/mux.rs`, `vless/mux_udp.rs`, `vless/mux_udp_tests.rs`
- `crates/blackwire-protocol/src/trojan/inbound.rs`, `trojan/udp.rs`, `trojan/udp_tests.rs`
- `crates/blackwire-protocol/src/udp_relay.rs`
- `crates/blackwire-protocol/src/vmess/inbound.rs`, `ss2022/udp.rs`
- `crates/blackwire-transport/src/tuic.rs`, `tuic/udp_relay.rs`, `hysteria2/http3.rs`, `hysteria2/udp_relay.rs`, `hysteria2/udp_relay_tests.rs`
- `crates/blackwire-app/src/dispatcher.rs`, `udp_relay.rs`
- `crates/blackwire-core/src/quic_udp_pool_tests.rs`

The listed UDP inbound paths now use shared routing; Hysteria2 also supports
persistent sessions and independent replies. Next active roadmap work concerns
OS hostname-bootstrap policy. Client development, TUN work and client releases
remain deferred. No pacing, production admission or
pool-default change accompanies the SOCKS fix.


## Trojan UDP migration — 2026-10-28

Trojan UDP now passes the authenticated source, inbound tag and user context to
shared dispatch instead of opening a direct socket. Destination workers use the
same private `udp_relay` worker as SOCKS, keeping route identity checks, explicit
roundtrip compatibility, deadline and cancellation behavior in one place. Each
send rechecks routing; session errors never fall back to a direct socket. The
legacy constructor DNS parameter remains accepted, but effective DNS/FakeIP policy
now comes from the dispatcher.

The existing address/u16-length/CRLF framing and 8192-byte maximum are unchanged.
Incremental parsing distinguishes incomplete frames from invalid headers and
rejects partial EOF. Partial input survives expiry-timer cancellation. Empty
requests and responses are now preserved; extra replies and different destinations
are handled independently. Replies retain the original requested destination,
including FakeIP. An oversized outbound response is rejected before encoding or
writing an invalid Trojan frame.

Per authenticated stream, at most 32 destination workers each hold a 16-packet
request queue. One shared 32-frame response queue feeds one serialized writer,
preventing response frames from interleaving. Reply backpressure can block session
readers while input/control closure remains independently readable. Workers use
the existing ten-second dispatch deadline and timer-driven 30-second idle expiry.
Stream EOF, malformed framing, write failure or relay cancellation drops workers
and their owned readers, including blocked opens/sends. Per-user connection
permits remain held by the authenticated inbound for the association lifetime.
Upload budgets are applied in the shared worker. The Trojan writer applies
download budgets before writing and records traffic after successful wire writes. Limits remain per
association, not global socket/memory admission.

Final validation passes all 152 protocol library tests and four scoped core
QUIC pooling/reload tests. This includes eight Trojan regressions replacing the
old direct-socket echo test, all seven existing SOCKS regressions, and an added
native Trojan-through-TUIC/Hysteria2 test. Trojan tests cover authenticated user
metadata/accounting and connection-permit lifetime, unresolved domains, route
changes, independent destinations, extra/empty/maximum packets, explicit routed
roundtrip compatibility, no-direct-send traps, flow admission, blocked-open/send/
writer cancellation, malformed frames and every partial-input cancellation split.
Native peers return 4096- and 8192-byte datagrams, restore FakeIP and retain the
same outbound association source across both exchanges. This is native local
verification; no new external sing-box/Xray, TLS-wrapper or WAN claim is made.

Scoped protocol/core Clippy for library/test targets with warnings denied,
formatting and CRLF-aware diff checks pass. No full workspace or production suite
pass is claimed. Graph tools remain unavailable during this migration; current
source reads and scoped tests provide evidence. No client/TUN, pacing, admission
or pool-default changes are introduced. VMess is the next migration.


## VMess UDP migration — 2026-10-28

The authenticated VMess inbound now sends its fixed destination and user/source
context to the shared routed worker. It no longer resolves the target using the
system resolver or binds a direct socket. Every packet rechecks shared selection,
including FakeIP restoration; changed target/handler identity retires the prior
session. Explicit unsupported-session results use routed roundtrip compatibility;
errors never create a direct fallback.

Datagram mode remains enabled on the existing AEAD stream. A complete decoded
chunk becomes one queued datagram; replies each get one write and flush. One
owned worker has a 16-packet request queue and a 32-packet response queue. Queue
pressure drops incoming datagrams without changing their boundaries. The shared
worker retains its ten-second dispatch deadline. The 30-second idle deadline is
refreshed by accepted requests/replies and successful response writes, so active
receive traffic keeps the association alive. Input EOF, write failure, relay
cancellation or inactivity drops the worker and its owned response reader, even
if route opening or sending is blocked.

VMess empty chunks mean EOF, so empty upstream UDP replies are skipped. Replies
larger than the negotiated writer's datagram limit are dropped before touching
AEAD state; they are never split across chunks. Ordinary AES-GCM supports 2030-byte
replies; authenticated length and padding options reduce the limit using the
existing stream calculation. Authentication, per-user connection admission,
bandwidth budgets, traffic accounting and nonce-exhaustion checks remain in their
existing layers. Peer disconnect during a blocked write may return BrokenPipe or
ConnectionReset rather than a clean EOF; tests require bounded cleanup in either
case.

All 158 protocol library tests and five core QUIC pooling/reload tests pass.
Seven new VMess relay tests replace the former direct-socket echo test. They use
real authenticated streams to verify domain/IPv4/IPv6 routing, fixed-session reuse,
route replacement, extra replies, 2030-byte packets, user accounting and admission,
explicit routed roundtrip, a real no-direct-send trap, blocked open/send/write
cleanup, and empty/oversized reply filtering without corrupting subsequent data.
A body-layer case verifies AES-GCM and ChaCha20-Poly1305 with and without masking,
global padding and authenticated lengths. Existing malformed/cancelled AEAD and
nonce-exhaustion tests also remain passing.

The added native integration test sends authenticated VMess UDP through TUIC and
Hysteria2 outbounds with FakeIP restoration, opt-in pooling, 512-/2030-byte packets
and stable peer association sources. This is local native verification, not new
external sing-box/Xray, TLS-wrapper or WAN certification. Scoped protocol/core
Clippy with warnings denied, formatting and diff checks pass. Graph tools remain
unavailable; current source and tests provide evidence. Client/TUN work and client
releases remain deferred. No pacing, admission or pool-default change is made.
SS2022 is the next migration.


## SS2022 UDP migration — 2026-10-28

The actual core SS2022 UDP listener now receives the instance dispatcher. After
SIP022 authentication and semantic validation, packets pass through shared route
selection and persistent destination sessions. Explicit unsupported-session
results use routed roundtrip compatibility; errors never open an unselected
socket. Domain targets stay unresolved until shared policy/outbound handling,
and FakeIP restoration occurs in the dispatcher. Replies encode the originally
requested destination, including FakeIP.

Replay entries remain keyed by `(PSK, client session ID)`, capped at 4096 and
retained for 60 seconds after accepted activity. Destination flow retirement,
failed routing and admission pressure do not erase replay history. Packet IDs
are accepted before resource/routing work: replayed or invalid packets cannot
roam or refresh a session, and authenticated packets dropped by admission cannot
be replayed later to bypass it. Credential rotation isolates PSKs; restoring an
old key retains its still-live replay window.

Each replay entry admits up to 32 destination flows, each with 16 queued requests.
Across one listener, 4096 reservations bound active workers/readers and a 2MiB
semaphore bounds reserved request payload bytes. Zero-length requests reserve one
byte. Payload-owned reservations follow `Bytes` clones through dispatch; flow
reservations follow both the worker and its response reader until cancellation
has actually dropped them. Overflow drops incoming packets. The shared ten-second
dispatch deadline and timer-driven 30-second flow idle expiry remain, separately
from the minimum 60-second replay retention. The listener's existing periodic
reaper runs even without new packets. These are listener-local limits, not a
claim of a global process memory or operating-system socket cap.

Authenticated roaming updates the reply destination and a coherent routing
source/user snapshot without replacing the outbound association. Replies fetch
the latest authenticated address after bandwidth waits. Every flow shares one
server session and mutex-protected checked reply counter. Packet IDs are allocated
after download-budget waits, never wrap, and do not reset when a flow changes
route. Reply encoding checks the encrypted UDP wire-size limit before allocating
an ID. Empty datagrams, multiple replies and IPv4/IPv6 destinations remain
supported. Upload/download budgets and user accounting stay in their existing
shared-worker/reply layers.

Validation passes 166 protocol library tests, 30 core library tests and the
SS2022 UDP echo integration test (197 passed total). One existing external
sing-box core test remains ignored. Eight new routing regressions cover domain
routing and authenticated metadata, roaming/replay rejection, changed routes,
concurrent unique reply IDs, explicit routed roundtrip, no-direct-send traps,
flow/byte admission, cancellation and replay retention after flow retirement,
credential rotation, reply-size rejection and counter exhaustion. Existing
replay, malformed-packet, empty-datagram, IPv4/IPv6 and relay-cancellation tests
remain passing; the mixed-family case now checks one server session rather than
requiring one direct upstream socket for different destinations.

A new native core test starts the actual configured SS2022 UDP listener and sends
4096-/8192-byte exchanges through TUIC and Hysteria2 outbounds, verifying FakeIP,
stable association sources and listener release after instance drop. The existing
in-process SS2022 server fixture now uses its own direct dispatcher to avoid
routing server traffic back into its client's proxy outbound. No client product
or privileged TUN work is added.

Scoped protocol/core Clippy (library/tests, warnings denied), formatting and
CRLF-aware diff checks pass. Graph tools remain unavailable; current source reads
and tests provide evidence. No full workspace/production suite, new external-peer
certification or Linux recvmmsg runtime pass is claimed. Both receive paths call
the migrated shared packet processor; Linux runtime validation remains open.
Pacing and opt-in pooling defaults are unchanged. Mux.Cool UDP/XUDP is next.


## Mux.Cool UDP and XUDP migration — 2026-10-28

Ordinary mux UDP and XUDP now select their outbounds through the shared routed
worker. New and Keep datagrams retain the authenticated connection context;
prepared routes restore FakeIP and leave domain handling to shared policy.
Handler/target changes retire the previous association. Explicit unsupported-
session results use routed roundtrip compatibility; failures never open a direct
socket. The legacy `relay_mux_cool_with_dns` argument remains accepted, but the
dispatcher owns effective DNS/FakeIP policy.

Ordinary mux scopes keep their wire session ID and default New destination;
addressed UDP Keep packets may select another destination, and unaddressed Keep
packets retain the default. Replies preserve ordinary address-free Keep framing.
XUDP still permits one active GlobalID per connection because Keep packets have
no GlobalID. Its destinations have independent routed sessions and each Keep reply
includes the original requested destination, including FakeIP. Replacing the
GlobalID or reusing a session ID retires the old UDP scope and invalidates queued
replies. End closes that scope; Keep for unknown/ended scopes is ignored.

A connection-owned UDP reply task shares the existing mux writer lock with TCP
replies. It validates and encodes a complete frame before queueing, then writes
that frame without flow-retirement cancellation. Scope retirement discards queued
frames and cancels pending enqueue/budget/lock waits. A frame whose write already
began is allowed to finish, even if a replacement New arrives meanwhile; bytes
already in flight cannot be retracted. Later retired frames are discarded. This
preserves framing without claiming that already-started old replies disappear
at GlobalID replacement. Whole-connection closure cancels the writer and all
owned UDP tasks. Writer failure also terminates demux and releases its scopes.

Ordinary End admits its optional final payload and drains already-admitted send
attempts for at most ten seconds, while suppressing new replies for the ended
scope. End does not block parsing another sub-session. Failed/timed-out sends
count as completed attempts; the deadline cancels any remaining work. XUDP End
has no destination for a final payload and retains its previous discard behavior.
GlobalID replacement cancels old work immediately rather than draining it.

Each connection admits at most 32 UDP scopes and 32 total destination flows,
including readers being cancelled or bounded End drains. Per-flow request queues
hold 16 datagrams; payload-owned reservations cap pending request bytes at 2MiB.
One 32-frame UDP reply queue plus one pending reply per active reader bounds
response buffering. These are UDP connection-local limits, not a process-wide
memory/socket guarantee or a new TCP mux admission policy. Shared dispatch retains
its ten-second deadline. A one-second timer retires destination flows after 30
seconds idle while retaining bounded scope metadata for later Keep packets.
A stateful mux reader preserves partial metadata/payload bytes across timer ticks
and rejects truncated EOF. Empty datagrams and the 65535-byte mux framing limit
remain supported; individual outbounds may have smaller packet limits.

Validation passes 176 protocol library tests, 31 core library tests and the TCP
mux integration test (208 passed total). One existing external sing-box core test
remains ignored. Ten new routed mux regressions cover unresolved domains, user/
source metadata, per-packet targets, route changes, extra/empty/maximum frames,
GlobalID replacement and End, coalesced final payload drain, in-flight frame
completion and queued reply invalidation, no-direct-send traps, explicit routed
roundtrip, blocked open/send/writer cancellation, request budgets, bounded drain
timeout and every incremental frame cancellation boundary. Existing TCP mux tests
remain passing.

A new core test starts actual VLESS listeners and performs authenticated ordinary
mux UDP and XUDP exchanges through TUIC and Hysteria2 with FakeIP, empty/4096-/
8192-byte payloads, stable peer sources and listener release after instance drop.
Existing local Vision TLS/REALITY fixtures pass as part of the core suite. This
is local native verification, not new external sing-box/Xray or WAN certification.
Scoped protocol/core Clippy (library/tests, warnings denied), formatting and diff
checks pass. Graph tools remain unavailable; source reads and tests provide current
evidence. No full workspace/production-suite pass is claimed. Client development,
privileged TUN work and client releases remain deferred. Pacing and opt-in pooling
defaults are unchanged. Native TUIC UDP inbound routing is next.


## Native TUIC UDP migration — 2026-10-28

The authenticated TUIC server now passes its dispatcher into the native UDP
service. Completed inbound packets enter association-owned destination workers
and shared route selection, including FakeIP restoration and domain policy.
Changed target/handler identity retires the old outbound session. Explicit
unsupported-session results retain routed roundtrip compatibility; errors never
bind a direct bypass socket. Replies retain the original requested destination.
The shared worker moved from the protocol crate into `blackwire-app::udp_relay`,
with a protocol re-export, so native transports can reuse it without a dependency
cycle. No client product code is changed.

Existing connection-owned association and control processing remain: 256 maximum
associations/jobs, sixteen exact four-byte Dissociate readers with five-second
deadlines, heartbeat handling, timer-driven 60-second association expiry, bounded
fragment reassembly and 8KiB closed-ID tombstones. Dissociate marks the association
retired synchronously before cancelling its job, purges only its fragments and
prevents later recreation of that ID. Reply fragment submission and retirement
share a short synchronous guard, so a complete batch already being submitted
finishes before retirement takes effect; later batches are suppressed. The wire
association ID and one shared 16-bit reply packet sequence remain per association.
The packet sequence retains TUIC's wrapping behavior and is not an AEAD nonce.

Each association has up to 32 routed destinations, each with a sixteen-packet
queue and an independent reader. The existing connection-wide 512-slot budget is
reserved before route selection/outbound opening and remains held by workers and
readers through cancellation. Direct Freedom-style routes use one connected UDP
socket per reservation, preserving the hard direct-socket admission bound. Proxy
outbounds own their internal socket/endpoint budgets; this is not a universal
512-OS-socket guarantee for arbitrary handlers. The legacy `socket_limit_drop`
metric label remains for admission failure. The shared session owner drops the
outbound reference before releasing sink-held admission reservations.

The two-MiB request-payload budget now follows payload-owned `Bytes` through outer
association queues, destination queues and handler clones. Empty payloads reserve
one byte. Overflow drops packets. Thirty-second destination-flow idle retirement
is separate from 60-second association expiry; the shared dispatch deadline is ten
seconds. Retiring/closing an association aborts blocked route opens, sends and
readers. QUIC remote-address metadata is refreshed at routing time. Authenticated
user context, upload/download budgets, user accounting and successful-send telemetry
are preserved. Each outbound controls its own additional resources and limits.

Validation passes 149 app, 194 transport, 176 protocol and 32 core library tests,
plus three TUIC integration tests (554 passed total). One existing external
sing-box core test remains ignored. Six new routed TUIC regressions cover domains,
authenticated metadata, fragmentation, extra/empty replies, changed routes,
multi-thread concurrent destination replies, explicit routed roundtrip, real
no-direct-send traps, pre-open admission, blocked open/send cancellation,
connection-wide payload reservations and per-association destination admission.
Existing Dissociate/both-family release, other-association survival, unseen closed
IDs, idle recreation, bounded control readers, tombstones and fragment-purge tests
remain passing. Obsolete inline direct-bind/DNS-selector checks are replaced by
routed pre-open admission and shared resolver coverage.

A new core fixture starts the actual TLS/authenticated TUIC listener and verifies
FakeIP plus empty/4096-/8192-byte exchanges through both TUIC and Hysteria2 outbounds,
stable peer sources and listener release after instance drop. Pool test peers now
explicitly select a direct dispatcher; all existing pooling/retirement regressions
remain passing. TCP, UDP and two-flow pooled TUIC integration tests also pass.
Scoped app/transport/protocol/core Clippy with warnings denied, formatting and
CRLF-aware diff checks pass. No full workspace/production suite, new external-peer
or WAN certification is claimed. Graph tools remain unavailable; current source
reads and tests provide evidence. Privileged TUN/client work and releases stay
deferred. Pacing and dedicated/opt-in pooling defaults are unchanged.

This completes routing migration for the paths listed in this bounded audit.
Hysteria2 still uses routed one-reply roundtrips; persistent inbound associations
and independent replies are the next server-side task. Unmodified-peer cleanup,
strict TUIC reply deadlines, broader peers and WAN validation remain open.


## Hysteria2 persistent UDP sessions — 2026-10-28

The former detached one-roundtrip workers are replaced with connection-owned
session records and shared routed destination workers. Each datagram rechecks the
selected route; unchanged routes reuse an outbound session and its independent
reader. Only an explicit unsupported-session result uses routed roundtrip
compatibility. Errors never create direct bypass sockets. Authenticated source,
inbound tag and user, user budgets, traffic accounting and original reply
addresses (including FakeIP) are preserved.

All destinations in a wire session share an atomic 16-bit reply packet sequence,
independent of incoming packet IDs. Extra/empty and delayed replies therefore
fragment under distinct reply IDs. The counter wraps as required by the wire
field and is not a cryptographic nonce. Session metadata/counters persist for
60 seconds idle; routed flows expire after 30 seconds idle, on a one-second timer.

Per QUIC connection, limits are 256 session records, 256 active/retiring flows,
32 destinations per session, 16 queued requests per flow and a 1024-item scheduled
reply channel. Two MiB of request payload reservations follow handler clones;
a separate 2MiB encoded-reply reservation follows all fragments through channel,
scheduler and QUIC queue ownership. Readers may each construct a response before
waiting for reply-byte admission. These bounds do not imply a total process-memory
or outbound socket cap. Oversized encoded replies drop without blocking later
valid replies. Existing shared dispatch deadlines remain.

The authenticated connection now owns its UDP service, which owns its scheduler
and flow workers/readers. Cancellation/expiry interrupts pending open, send,
reply-budget and enqueue waits. Queued replies carry cancellation tokens; the
scheduler skips retired packets. Already-submitted QUIC datagrams cannot be
retracted. Fragment reassembly, scheduling classes and experimental FEC policy
are retained; pooling and pacing defaults are unchanged.

Validation: 563 scoped library tests and three Hysteria2 integration tests pass;
one existing external sing-box core test remains ignored. Eleven new transport
regressions cover reuse, changed routes, independent reply IDs, metadata,
fragmentation, extra/empty replies, no-direct-send, session/destination/flow/byte
limits, retained fragment ownership, retired-queue filtering and blocked-work
cancellation. Actual HTTP/3-authenticated listeners pass FakeIP and
empty/4096-/8192-byte traffic through native TUIC/Hysteria2 peers with stable
upstream sessions. A direct-UDP fixture waits for two requests before producing
four independent replies (including empty and 8192-byte responses), then verifies
listener release. A separate experimental-FEC integration run passes all four
tests, including XOR-enabled traffic; the production FEC policy is unchanged.
Scoped Clippy (warnings denied), formatting and diff checks pass.
Graph tools remain unavailable; direct source and tests supply current evidence.
No full workspace/production suite or external-peer/WAN certification is claimed.
Client development/releases and privileged TUN work remain deferred.
