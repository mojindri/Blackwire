# Shared QUIC UDP connections: evaluation

Decision: retain dedicated connections as the default. Add an opt-in pool for
UDP associations after implementing the ownership, admission and cleanup rules
below. Start with a UDP-only pool owned by one outbound handler. Sharing the
existing TCP connection cache is a later change.

TUIC and Hysteria2 pools and opt-in configuration/revision/handover wiring are
implemented. External interoperability and performance validation remain pending.
Sharing can reduce endpoint and authentication setup for many concurrent TUN
flows, but it also couples their congestion budget and failure behavior. No
performance improvement has been measured yet.

## Baseline at evaluation and constraints

| Area | Verified baseline behavior | Requirement for sharing |
| --- | --- | --- |
| Outbound flow creation | Both handlers call their dedicated UDP session connector | Register a lease in a handler-owned pool |
| Receive ownership | Both UDP sessions directly call `Connection::read_datagram` and filter foreign association IDs | One connection reader; flow receivers read separate queues |
| Flow drop | Both UDP sessions close the QUIC connection; Hysteria2 also aborts its HTTP/3 owner | Drop unregisters only that association |
| IDs | Dedicated sessions choose a random association/session ID | Allocate collision-free IDs within a connection generation |
| Fragment state | Connection-local reassembly has 64-packet / 1 MiB bounds | Add per-association admission and explicit removal without multiplying global bounds |
| Hysteria2 authentication | TCP cached sessions authenticate without requiring UDP; dedicated UDP sessions require it | UDP pool must check remote UDP enablement and own HTTP/3 state |
| TUIC server controls | After authentication, the connection loop accepts bidirectional TCP streams; `Dissociate` has an encoder but no post-auth control receiver | Add a bounded unidirectional control receiver and shared association lifecycle |
| TUIC server sockets | Packet workers share sockets keyed by association and address family; each worker waits for one reply | Association owner, serialized creation and one persistent socket reader per family |
| TUIC server admission | Cleanup is triggered above the session threshold; socket insertion has no hard admission reservation | Reserve capacity before socket creation and bound concurrent creation |

Evidence paths: `crates/blackwire-transport/src/hysteria2.rs`,
`hysteria2/http3.rs`, `tuic.rs`, `udp_fragment.rs`, and
`quic_udp_session_tests.rs` (all under the same transport source directory).
The investigation used Verify-tier graph searches, exact snippets, call traces,
coverage checks and targeted source reads against generation
`2026-10-08T20:24:33Z`. These paths had matching metadata and no recorded gaps.
Graph call edges contain heuristic matches, so source confirms the ownership and
control-flow claims above. This is bounded evidence for these implementations,
not an exhaustive workspace audit.

The [TUIC v5 specification](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md)
puts `Dissociate` on a unidirectional stream and expects it to release the
association's UDP socket. Its heartbeat travels in a datagram. The
[Hysteria2 specification](https://v2.hysteria.network/docs/developers/Protocol/)
has no explicit UDP session close message; server cleanup relies on inactivity
or other criteria. Local lease removal must therefore discard late replies even
when the remote association outlives the local flow.

## Ownership and packet routing

The outbound handler owns a bounded pool; each pool generation owns the endpoint,
connection, protocol authentication state, receive task, association table and
shutdown state. Hysteria2's HTTP/3 owner belongs to that generation. A flow lease
keeps the generation alive and stores its immutable restored destination, wire ID,
packet counter and receive queue. The existing `UdpOutboundSession` contract and
TUN/FakeIP restoration remain unchanged.

Exactly one task reads connection datagrams. It validates protocol framing, checks
that the association is live before admitting fragment state, reassembles complete
packets, and delivers them to that association's bounded queue. Experimental FEC,
when enabled, stays with this reader and feeds decoded packets through the same
association checks; native fragments retain their existing FEC bypass.

The reader uses nonblocking queue admission. A paused or full flow cannot block
another flow's replies. Overflow drops a whole completed packet and records the
reason. Cancelling a flow receive cancels only its queue wait, leaving connection
reading and incomplete reassembly intact. Senders obtain distinct packet IDs and
use the existing protocol fragment encoders; they never read connection datagrams.

Queue and fragment accounting must hold reservations for the lifetime of retained
bytes, including bytes held by a waiting delivery. Release reservations on delivery,
drop, expiry, unregister and connection failure. Queue closure reports a terminal
transport error after any explicitly retained queued replies; it must not leave
receivers waiting indefinitely.

## Proposed bounds and ID rules

These are initial engineering limits to implement and test, not exposed settings
or measured optimal values.

| Resource | Proposed initial limit / policy |
| --- | --- |
| Pool | At most eight live/draining connection generations per outbound handler |
| Active associations | 256 per connection; explicit capacity error when all generations are full |
| Completed replies | 32 packets and 256 KiB per association; 8 MiB aggregate per connection |
| Incomplete packets | Eight per association, 64 aggregate per connection |
| Fragment bytes | Existing 1 MiB aggregate per connection; existing five-second assembly deadline |
| Packet size / fragment count | Existing 65,507-byte / 255-fragment limits |
| Control work | Fixed queue and worker bounds; no detached task for each lease drop |
| Empty pooled connection | Close after 60 seconds with no leases; cancel pending idle close when registering a lease |

Assign IDs monotonically within each connection generation, reserving zero.
Never reuse an ID on that connection, even after its lease drops: old replies and
fragments must not reach a newer flow. TUIC's 16-bit ID space eventually exhausts;
mark that generation draining and admit new leases on another generation. Apply
the same rule to Hysteria2's 32-bit IDs. Bound draining generations as part of the
pool limit rather than opening connections indefinitely.

Packet counters remain scoped to each association. Their 16-bit wire format still
wraps; fragment expiry bounds retained state but cannot distinguish arbitrarily
late fragments after packet-ID reuse. Association pooling must not claim to solve
that existing wire ambiguity. Add wrap tests and document the limitation.

Pool isolation follows outbound-handler identity and immutable configuration.
Never merge connections across credentials, remote endpoint, SNI/certificate
policy, socket protection, congestion or UDP/FEC policy. A configuration replacement
creates a new pool; old leases drain according to the existing reload ownership
contract. No automatic retry or replay of already-sent UDP packets is added.

## Cleanup, failure and protocol controls

Unregister a dropped flow immediately, close its reply queue and remove its
incomplete fragments. Late datagrams for that ID are discarded before allocation.
Other leases remain usable. The last lease starts the pool's idle timer rather
than closing a connection that could immediately serve another flow.

For TUIC, enqueue a best-effort `Dissociate` through the generation's bounded
control sender. The server control receiver must cancel the association owner,
remove both address-family sockets and fragment state, and prevent pending socket
creation or packet workers from recreating a dissociated ID. Connection-scoped
closed-ID tracking must itself be bounded by the finite ID space. Socket readers
and workers terminate with the association; deleting only the map entry is
insufficient while workers retain `Arc<UdpSocket>` handles. Add idle cleanup on a
timer even when traffic stops. Recognize valid heartbeat datagrams separately from
packet decode failures. TUIC stream-mode UDP remains a separate capability.

Hysteria2 unregister is local; it adds no private wire close message. Existing
server dispatch workers may finish and send late replies, which the local reader
drops. Preserve their existing worker bounds and make the response scheduler end
with connection shutdown.

On connection failure, mark the generation terminal, wake every association queue,
release all byte reservations and retire the connection from admission. New opens
may establish a fresh generation. Existing flows fail explicitly and let their
caller recreate the flow; they do not silently move to a new connection. Task
owners must avoid an `Arc` cycle between the generation and its reader. Shutdown
cancels and joins owned tasks, closes Quinn and drops the endpoint/auth state.

## Implementation order and acceptance gates

1. Completed: implement TUIC association ownership, post-auth `Dissociate` handling, hard
   socket admission and timer cleanup. Verify cleanup while workers are resolving,
   sending and receiving; verify one association closes while another remains live.
2. Completed: add a protocol-independent bounded association registry with monotonic IDs,
   generation identity, queues, byte reservations, fragment removal and terminal
   failure fan-out. Test ID exhaustion, drop/register races and cancellation.
3. Completed: add a TUIC UDP-only pool and single reader through the library opt-in
   constructor, preserving
   standalone `TuicUdpSession::connect` for existing callers and diagnostics.
4. Completed: add the Hysteria2 library opt-in pool with UDP-required auth, owned
   HTTP/3 lifetime, scheduler
   shutdown and the existing FEC/fragment behavior. Preserve its standalone API.
5. Completed: wire opt-in configuration, stored revisions and prepared instance
   handover. Existing FakeIP fixtures cover restored destinations and response tuples;
   simultaneous privileged TUN capture remains a rollout gate.
6. Local native/sing-box validation and measurements completed; see the
   [release-mode report](benchmarks/quic-udp-pool-2026-10-08/summary.md). WAN/loss,
   broader peers/platforms and privileged TUN capture remain open. Keep dedicated
   as the default until those results justify changing it.

Required fixtures include two associations with identical packet IDs and
interleaved/reordered fragments, a stalled/full receive queue beside an active
flow, empty and maximum-size packets, unknown/closed IDs, flow drop during receive,
connection loss, shutdown, auth cancellation, ID exhaustion, idle expiry and
configuration replacement. TUIC additionally needs multiple/delayed socket replies
and dissociation during socket creation. Hysteria2 needs remote UDP rejection and
experimental-FEC builds. Assert task/socket/accounting release, not just returned
payloads. Preserve existing dedicated-flow and real UDP relay tests.

## Implemented prerequisite: TUIC server lifecycle

The subsequent cleanup milestone implements step one in `tuic/udp_relay.rs`.
A connection-owned service owns bounded association and control tasks. Each
association serializes socket creation/sends and has persistent receive paths for
both address families. Explicit dissociation aborts the owner and clears its
fragments; an 8 KiB closed-ID bitset prevents recreation on the same connection.
A periodic sweep handles 60-second idle expiry even when no packets arrive.

Hard limits are 256 associations, 512 reserved sockets, 16 pending packets per
association and 2 MiB of aggregate pending outbound payload. Control readers are
bounded to 16 with a five-second deadline. Existing fragment limits remain.
These server bounds and the TUIC client pool/reply queue bounds are implemented. Lifecycle fixtures verify socket release,
continued use of another association, delayed/multiple replies, closed-ID drops,
idle expiry, capacity and service-owner cancellation. Async DNS cancellation does
not forcibly interrupt an already-running OS resolver call.

## Implemented prerequisite: common association registry

Step two is implemented in `quic_udp_registry.rs`, with generation-scoped keys,
monotonic non-reused IDs, fixed-destination leases and independent reply queues.
Default completed-reply bounds are 32 packets / 256 KiB per association and 8 MiB
aggregate per connection, with source-address bytes included in accounting.
Reassembly enforces eight incomplete packets per association alongside the existing
64-packet / 1 MiB connection caps. Unknown or retired IDs allocate no fragment state.

Canceled receives retain queued packets. Closing/dropping a lease purges its queue
and fragments; failure or registry-owner drop discards all retained packets and
wakes every receiver with a terminal error. The TUIC reader calls explicit fragment
expiry from its timer. The registry has no socket/task ownership or protocol control
sender; those remain pool responsibilities. TUIC integration is implemented through
`TuicOutboundHandler::new_with_udp_pool` and
`Hysteria2OutboundHandler::new_with_udp_pool`.
The default constructors still use dedicated UDP connections.


## Implemented TUIC client pool

Step three is implemented in `tuic/udp_pool.rs`. One reader demultiplexes datagrams
into generation-scoped lease queues. A separate single worker consumes a bounded
256-entry best-effort `Dissociate` queue; closing a local lease precedes enqueueing
remote cleanup. Live leases retain their generation after handler/cache drop;
generation drop fails queues, aborts reader/control tasks and closes Quinn.

Eight endpoint reservations bound live generations and canceled/draining endpoints.
A bounded reaper retains reservations through Quinn `wait_idle`; setup cancellation
therefore cannot repeatedly create endpoints beyond the cap. Setup and control
streams each have a five-second deadline. Empty generations expire after 60 seconds,
using atomic registry retirement to avoid racing a new lease. Exhausted ID spaces
close when empty; new flows use a fresh generation without reusing retired IDs.

Tests verify two flows sharing authentication, native socket isolation and cleanup,
connection failure fan-out, idle reuse/expiry, ID exhaustion, authentication rejection,
canceled setup, FakeIP restoration and reordered maximum-size replies. A core
native-server fixture verifies two simultaneous flows and continued traffic after
one drops. Standard transport tests (179), experimental-FEC tests (186), four native
integration tests and strict transport/core Clippy pass. This does not establish
external interoperability or a performance benefit. Opt-in configuration/stored-revision/handover wiring is now implemented.


## Implemented Hysteria2 client pool

Step four is implemented in `hysteria2/udp_pool.rs`, exposed through
`Hysteria2OutboundHandler::new_with_udp_pool`. It uses UDP-required HTTP/3 auth,
an owned HTTP/3 driver and one datagram reader per generation. Flow leases keep
independent queues and immutable destinations; handler drop leaves live leases
usable. Failure terminates every queue without replay, while fresh opens can use
a new generation. Default and standalone constructors remain dedicated.

The eight UDP endpoint reservations, including QUIC draining/canceled setup, now
use the same endpoint owner as TUIC. Admission is 256 associations per generation;
IDs are never reused. Setup has a five-second deadline and empty generations expire
after 60 seconds. Drop removes local state without a private wire close command.

The reader rejects closed/unknown IDs before retaining FEC input and routes
recovered packets only to their outer session. Codec maintenance purges closed
sessions and bounds each encoder/decoder to 64 groups / 1 MiB of retained input or
parity bytes, alongside the existing dedup bound. Native fragments retain their FEC
bypass. A timer expires state without new packets. The server response scheduler
is owned by the UDP reader and stops on connection closure even with live senders;
existing bounded dispatch workers may still finish independently.

Seven lifecycle fixtures, two experimental-FEC fixtures and a scheduler cleanup
fixture pass. Existing FakeIP, missing-fragment and maximum-size reordered fixtures
include pooled Hysteria2, and a native core fixture verifies two simultaneous flows
and survival after one drops. Checks pass: 187 default and 196 experimental-FEC
transport tests, five native integration tests and strict transport/core Clippy in
both builds. Configuration/revision/handover wiring is now implemented. External
interop and measured performance remain pending; no performance benefit is claimed.


## Configured opt-in and revision ownership

Set `udpPoolEnabled` in the outbound's typed `settings`:

```json
{"udpPoolEnabled": true}
```

Only TUIC/Hysteria2 outbounds accept this field. Omission or `false` uses dedicated
connections in a complete device configuration. This is separate from adaptive
TCP `pool`/`poolEnabled` settings; the current UDP admission and idle limits remain
internal engineering bounds.

MySQL schema version 19 stores a nullable `udp_pool_enabled` on outbound protocol
rows. Existing rows default to dedicated connections. Save requests that omit the
field preserve the stored policy; send explicit `false` to disable it. Snapshot
loading and revision forks retain the value, including edits to other endpoints.
Changing protocol clears an obsolete QUIC-only value.

Outbound edits use prepared instance handover. The new handler owns a fresh pool
for its immutable credentials, endpoint and transport policy. Old leases retain
their generation until flow cleanup; no pool is reused across replacement handlers
and no UDP replay is introduced. Tests observe actual endpoints for both protocols,
verify enabled versus dedicated selection and verify live leases through instance
replacement. The MySQL fixture verifies a version-18 upgrade, saves, omissions,
explicit disablement, envelope edits, immutable parents and revision copies.

Workspace/all-target compilation, 63 config/core/store library tests, 14 reload
tests, the isolated MySQL fixture and strict config/store/core Clippy pass. Six
native integration tests pass on the final combined run; a TUIC pooled fixture
had one initial timeout that did not recur in isolated/combined reruns. Its
intermittency remains unresolved. External pooled-peer and performance gates
remain open.


### External pooled-peer validation

The [probe and measurements](benchmarks/quic-udp-pool-2026-10-08/summary.md) now
cover sing-box 1.13.13 for dedicated and pooled TUIC/Hysteria2 at 4, 32 and 128
flows. All 46 supported cases pass with 19,800 exact traffic replies, independent
flow survival and local endpoint cleanup. Pooled TUIC's dissociation additionally
releases the peer upstream socket within two seconds; dedicated peer sockets
remain bound during that check. At 128 flows, pools use one endpoint versus 128
and materially lower RSS/setup time on this host. Raw failures above peer/host
payload limits are retained: Hysteria2's peer caps packets at 4,096 bytes, while
default macOS UDP sockets cannot send 65,507 bytes here. These observations do
not establish external maximum-size support or WAN behavior. Thirty additional
native TUIC repeats pass; the earlier intermittent timeout is still unresolved.
Dedicated remains the default pending loss/WAN, broader peers/platforms and
privileged TUN capture.


### Simulated network gate

The [impairment matrix](benchmarks/quic-udp-impairment-2026-10-08/summary.md) adds
25ms one-way delay, jitter/reordering and controlled encrypted-packet drops.
All 16 cases recover every flow after loss and pass survivor/cleanup checks.
However, pooled TUIC's 16-flow 4 KiB delay-only case misses 35/128 replies within
one second; a separate five-second diagnostic still misses 10/128. The dedicated
case and Hysteria2 delay-only cases receive all replies. The runner preserves
these failures and does not replay UDP. Cause and repeatability remain unresolved;
congestion/pacing and fragment/peer-drop telemetry are the next investigation.
Dedicated remains default pending that finding and real WAN, broader peer and
privileged platform validation.


### TUIC request-path isolation

[Two comparisons](benchmarks/tuic-udp-isolation-2026-10-09/findings.md) show delay
alone passes, while reordering reproduces pooled TUIC misses and dedicated mode
passes. The echo server observes 96/128 and 99/128 complete requests through
cleanup in reorder-only cases, with matching reply counts. Local pool decode,
fragment, queue and expiry drop counters stay clear; Quinn reports suspected
loss. One run also misses two recovery replies with reordering still active.
All survivor/local cleanup and pooled dissociation checks pass. Peer receive/
reassembly and Quinn pacing/congestion evidence remain necessary before a causal
fix or default change.

### Reliable TUIC outbound option

Set `settings.tuicUdpStreamRelay` to `true` on a TUIC outbound connected to
a peer that supports TUIC v5's QUIC stream relay mode, such as sing-box.
This selects stream relay regardless of the native `udpPoolEnabled` setting.
Omit it on new outbounds or set it to `false` to use the native UDP mode.
The setting requires database schema 21.

Each UDP packet uses a separate QUIC unidirectional stream. The pool admits
two active associations per connection and up to eight connections per
outbound (16 active associations). Further admissions fail while the pool
is full. QUIC can retransmit across the tunnel, but the upstream UDP hop
and the application's deadline still determine end-to-end delivery.

In two loopback runs against stock sing-box 1.13.13 and one against 1.14.4
(all CUBIC), this mode delivered 128/128 measured 4096-byte replies in each profile:
delay only, reordering only, delay with jitter, and delay with jitter and
sustained loss. All three runs had zero recovery or post-loss misses with the
original 1000 ms budget, 16 open flows and four in-flight exchanges.
With one connection, stream relay still missed deadlines under jitter and
loss. With two associations per connection, native datagrams still missed
replies under reordering and loss. Native behavior remains the default.

To repeat the stream comparison with the local peer:

```sh
cargo build --locked -p blackwire-transport --example quic_udp_pool_probe
QUIC_PROBE_TUIC_STREAM_RELAY=1 QUIC_PROBE_TUIC_POOL_LIMIT=2 \
  python3 scripts/bench/quic_udp_impairment.py matrix --isolate --diagnostic \
  --flows 16 --max-in-flight 4 --admission-deadline --reply-timeout-ms 1000 \
  --include-loss --sustained-loss --full-size-recovery --recovery-rounds 2 \
  --probe target/debug/examples/quic_udp_pool_probe --output /tmp/tuic-stream-matrix
```

### Native TUIC outbound recovery

Dedicated and pooled native senders wait for Quinn DATAGRAM queue space so a
new send cannot evict an older queued fragment. A send can time out; there is
no application packet replay. Native pools spread active associations across
up to eight connections, aiming for two per connection before opening another.
Once the endpoint budget is full they use the least-loaded available connection
and retain the existing 256-association maximum per connection. Only fragmented
packets are paced. The pool spaces their fragment admissions at least 6 ms apart
per connection, which costs throughput for large packets on clean links.

The native format has no delivery acknowledgement or retransmission. A dropped
QUIC packet can leave a TUIC datagram incomplete, including during recovery
while the test still injects loss. Report those misses separately from recovery
after injection stops.

With 16 open flows, four admitted exchanges, 4096-byte payloads, and the same
queue-inclusive 1000 ms budget, the native pooled path delivered 128/128 replies
in the delay-only, reorder-only, and delay-plus-jitter profiles against both
stock sing-box versions. The prior pooled run against 1.13.13 delivered 111/128
with reordering and 94/128 with delay and jitter.

| Native pool peer | Replies during sustained loss | Recovery misses while drops continue | Recovery misses after drops stop |
| --- | ---: | ---: | ---: |
| sing-box 1.13.13 | 102/128 | 6/32 | 0/16 |
| sing-box 1.14.4 | 108/128 | 5/32 | 0/16 |

Both sustained-loss runs still fail the strict gate. With 1.13.13, delay-only
p95 rose from 257 ms to 400 ms and timely goodput fell from about 252 to 159
KiB/s. This is a loopback workload result. To reproduce the native-pool run
use the command above without the two `QUIC_PROBE_TUIC_*` variables.
