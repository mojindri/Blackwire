# DNS query policy

The shared DNS module owns a real-address resolver and its cache. Its query
policy is fixed at construction. DNS policy changes prepare a replacement runtime
instance, so each cache belongs to one policy for its entire lifetime.

```json
{
  "dns": {
    "servers": ["udp://1.1.1.1:53", "tcp://8.8.8.8:53"],
    "query": {
      "upstreamSelection": "ordered",
      "clientSubnet": "disabled"
    }
  }
}
```

Omitting `query` retains existing behavior. Default query policy is omitted from
serialized configuration. Unknown query fields and unsupported enum values fail
deserialization.

## Upstream selection

| Mode | Behavior |
| --- | --- |
| `adaptive` (default) | Preserve Hickory/OS scheduling options. Custom upstreams use Hickory's query-statistics ordering with its default two concurrent upstream requests per DNS query. System configuration can supply different scheduling options. |
| `ordered` | Try eligible configured upstreams in their supplied order, one upstream at a time per DNS query. A and AAAA queries can still run concurrently. |

Scheduling chooses among the configured, usable DNS upstreams. Invalid entries
are skipped under the existing construction behavior. A nonempty list with no
usable upstream follows `fallback.invalidUpstreams`. Empty upstream configuration
selects system DNS as primary, including when fallback flags are disabled.

Hickory retains responsibility for transport eligibility, UDP/TCP retries,
connection deadlines, and response classification. This version advances after
connection errors/timeouts but returns DNS error responses such as `SERVFAIL`
and trusted `NXDOMAIN` directly. Ordered scheduling does not change those rules
or make all DNS errors retryable. Tests verify success stays on the first
upstream, TCP connection refusal reaches the next, and `SERVFAIL` propagates.

Selection happens inside the DNS transport. It does not select traffic outbounds
or introduce another routing engine. Outbound IP-family strategy and Happy
Eyeballs still run after DNS returns real addresses.

## Client subnet

`disabled` is the only supported client-subnet mode. Blackwire does not insert
EDNS Client Subnet (ECS) into its Hickory address queries, infer a subnet from
connection metadata, or forward a client's ECS option. EDNS remains available
for payload sizing; disabling client subnet does not disable all EDNS. Local
wire tests confirm EDNS is present without its subnet option.

Static CIDRs, automatic client inference, and ECS forwarding are rejected in
the query configuration. Enabling them later requires a transport request API,
prefix normalization/limits, response-scope handling, and cache isolation rules.
There is no experimental ECS mode hidden behind a silently ignored setting.

The cache currently keys normalized domain names within one resolver instance.
It can share real answers across routing probes, prefetch, and traffic lookups
because client subnet never varies. Selection changes replace the instance and
its cache. FakeIP allocation/reverse lookup remains separate from these real
answers; the interception policy below owns its filter decisions.

## FakeIP interception and filtering

`DnsModule::resolve` and `DestinationResolver` always return real addresses.
Intercepted address queries use `DnsModule::resolve_intercepted`, which owns the
FakeIP decision rather than asking a listener to check filters separately.

| Query | FakeIP enabled and eligible name | Bypassed name or FakeIP disabled |
| --- | --- | --- |
| A | Allocate/reuse a fake IPv4 address without querying upstream | Resolve real addresses and retain IPv4 |
| AAAA | Return `NoData`, without allocating or querying upstream | Resolve real addresses and retain IPv6 |

The pool is IPv4-only. Suppressing eligible AAAA answers keeps interception from
returning a real IPv6 address alongside synthetic IPv4. `NoData` is a policy
outcome encoded as an empty `NOERROR` answer, not a fabricated `NXDOMAIN`. Real family filtering
can also produce an empty real answer. Resolver failures for bypassed names
propagate and never trigger synthetic allocation or an implicit OS retry.

The bypass list matches exact names and subdomains at a DNS label boundary.
Matching is ASCII case-insensitive and ignores trailing DNS dots. It does not
implement glob, regex, or routing-rule syntax. Configured entries trim surrounding
whitespace; blank entries are ignored. Names use the real cache's canonical key,
so case/trailing-dot variants share one FakeIP mapping and canonical reverse
name. `resolve_fake` also enforces the filter directly. Disabled mode, empty
names, and literal IPv4/IPv6 addresses never allocate. The intercepted-query API
returns literals in the requested family without looking them up; empty names
are rejected.

The module owns filter policy and the pool owns allocation/LRU/reverse storage.
Filtered queries and eligible AAAA queries consume no pool slots. Ranges without
usable host addresses (`/31` and `/32`) are rejected. Existing eviction behavior
still recycles addresses and invalidates an evicted mapping; this milestone does
not add mapping persistence or client DNS TTL guarantees.

Core retains its existing `localhost` bypass; embedded callers can pass a bypass
list through `DnsModuleConfig`. This does not add operator-facing filter settings
or change MySQL FakeIP storage. The listener below encodes the policy outcomes.

## Client DNS listener

`blackwire-client` binds UDP and TCP on both `127.0.0.1` and `::1` at `tun.dnsPort`
before creating the TUN device or installing capture rules. All binds must
succeed before startup continues. `Instance::dns_module` exposes the same module
used by routing/destination resolution and FakeIP restoration; no second cache or
pool is created for the listener. A client config without `dns` receives a shared
system-primary module. A zero DNS port is rejected before startup.

The listener accepts single-question IN-class A/AAAA queries. It echoes the
transaction ID and question, emits real or synthetic address records, and sends
an empty `NOERROR` response for eligible FakeIP AAAA. All address records have
TTL 0: downstream caching must not extend real-cache expiry or the lifetime of
recycled FakeIP mappings. This does not prevent an already active client flow
from outliving an evicted mapping.

Other record types/opcodes receive `NOTIMP`; unsupported classes receive
`REFUSED`, malformed/multi-question messages receive `FORMERR`, and lookup errors
or timeouts receive `SERVFAIL`. The address-result abstraction does not preserve
upstream DNS error codes, so the listener does not claim NXDOMAIN forwarding.
Generic record forwarding is still pending.
Response packets are ignored rather than answered.

UDP responses respect the client's payload size (512 without EDNS, capped at
1232 with EDNS). Oversized answers set TC and omit address records, allowing a
TCP retry. TCP uses two-byte framing, supports successive requests, and handles
split reads. EDNS replies use version 0 without client options/ECS, signatures,
or asserted DNSSEC flags; unsupported EDNS versions return BADVERS.

Each address family allows at most 64 active request/connection jobs, limits
requests to 4096 bytes, and uses 5-second lookup/frame/write deadlines. UDP jobs
at capacity are dropped; excess TCP connections close. Drop cancels the accept
loops and active jobs, closing sockets. Client shutdown keeps DNS alive while
TUN routes are cleaned up, then drops DNS before the proxy runtime. A listener
failure requests TUN shutdown. Loopback binding limits the listener surface;
redirected packets may retain their original non-loopback source addresses.

Linux UDP/TCP port-53 redirect rules exclude the bypass mark used by protected
upstream sockets, preventing interception loops. Install/rollback/cleanup share
the same command builder. Linux IPv6 routing/redirects remain best-effort.
macOS PF captures IPv4 TCP DNS before the generic TCP redirect and retains IPv4
UDP DNS capture. Privileged capture on either platform has not been exercised
in this milestone. macOS IPv6 capture and Windows DNS interception remain
pending; binding `::1` alone does not complete those capture paths. Direct TUN
UDP NAT still needs integration with the shared dispatcher.

## Persistence and boundaries

MySQL migration 0018 stores `upstream_selection`, defaulting existing rows to
`adaptive`. Revision forks, snapshots, and CLI imports retain the setting.
Client subnet reconstructs as `disabled` because no other mode is accepted.
Routing/DNS API responses expose `dnsQuery`. Writes omitting it preserve the
stored policy; an explicit `{}` resets defaults. The existing frontend preserves
the policy when saving routing/DNS settings. Changing selection requires prepared
handover; edits preserving DNS can still use hot reload.

Policy applies to the shared Hickory resolver, including its system-primary and
construction-fallback instances. System-only protocol handlers, routing system
fallback and DNS-upstream hostname bootstrap use the shared system-lookup boundary described below. Hostname-capable
common dialers use that boundary too. It remains separate from configured traffic
DNS and does not inherit Blackwire upstream scheduling. The operating system and
external recursive servers have their own policies; the ECS wire guarantee concerns Blackwire-generated Hickory requests.

Domain-based DNS upstream routing, proxying DNS through selected outbounds,
client-specific ECS and live encrypted-upstream interoperability remain separate
work. Client TUN UDP now invokes the runtime dispatcher, sharing FakeIP restoration
and destination DNS policy. Replies retain the client's original peer address.
Freedom/direct UDP now uses a persistent protected socket, with stable source
ports and independent receive for multiple/unsolicited replies. Routes are checked
per send; destination/outbound changes replace the session. DNS is resolved when
opening an association and remains fixed until it reopens. Trojan outbound sessions
now carry restored domain destinations over one authenticated UDP ASSOCIATE stream,
with multiple framed replies and the original FakeIP tuple restored for TUN.
Hysteria2 and TUIC outbounds now use native QUIC UDP associations through the
same session interface. Each flow owns its authenticated connection, filters
association IDs, and closes it on cleanup. These paths retain the same domain /
FakeIP handling; no destination OS lookup is added by the adapters. Ordinary
VLESS UDP now also uses a persistent stream with the restored destination in its
request header; local TCP/TLS/WS/TLS+WS fixtures verify FakeIP reply tuples. Its
inbound relay resolves the fixed destination once per association. VLESS
Vision/XUDP now carries the restored destination in mux frames on one TLS or
REALITY connection per flow. VLESS mux inbounds use the shared DNS module when
configured; local DNS/FakeIP fixtures cover both upstream address families. Native SS2022 UDP now carries the
restored destination in encrypted packets over one protected socket, without a
local destination lookup in the outbound adapter. Its inbound relay retains the
shared DestinationResolver; a local-DNS TUN fixture verifies the original FakeIP
reply tuple and upstream source-port reuse. VMess UDP now
uses a fixed restored request destination and independent encrypted packet
replies; its TCP/TLS/WS/TLS+WS fixtures preserve the original FakeIP tuple. Its
inbound relay retains system-selected resolution once per association. Hysteria2/TUIC native fragmentation and bounded reassembly now preserve whole
UDP packets in both directions. VMess UDP fragmentation, connection-wide
association multiplexing, and platform runtime validation remain pending.


## System hostname bootstrap and socket protection — 2026-10-28

`blackwire-common::lookup_system_host` is the shared boundary for DNS-upstream
bootstrap and explicit system destination/routing fallback. The common TCP dialer
and external UDP bind helper also inspect endpoints before resolving names.
Configured traffic lookups still use the shared DNS module/cache. Bootstrap never
uses FakeIP or that module, avoiding a resolver-construction cycle.

| Outbound protection at lookup start | Hostname resolution |
| --- | --- |
| No inherited mark/interface and no explicit dialer mark | Tokio's OS lookup API, preserving OS hosts/NSS/search behavior |
| An inherited mark/interface or explicit dialer mark is present | System-configured Hickory DNS through the shared protected TCP/UDP runtime; no OS or public-default retry after failure |
| Literal IPv4/IPv6 or endpoint list | No DNS; retain port, order, IPv6 scope and typed IPv6 flow information |

The protected runtime moved from app into common and remains shared with the
configured DNS transport. It applies explicit routing marks before inherited marks
and reads inherited socket protection at socket creation. UDP protection is applied
before sending; TCP protection before connecting. DNS-upstream URLs retain TLS
identity, port and HTTPS path/query after address bootstrap.

Host lookups have a five-second awaited deadline; the TCP dialer's existing total
deadline still encloses resolution plus endpoint attempts. Routing/prefetch retain
their shorter deadlines and fallback permission flags. A timed-out opaque OS lookup
may continue in Tokio's blocking pool; activation cannot retract an OS lookup that
was already started without protection. New lookups re-evaluate protection.
Protected lookup constructs from current system DNS configuration per lookup,
uses A/AAAA and disables its response cache. It adds no process-wide resolver,
FakeIP state or competing traffic cache. Failure to read system DNS configuration
now propagates for system-primary/fallback resolver construction too, instead of
silently substituting public default servers.

Protected system DNS supports Hickory's hosts/search handling. It does not promise
all OS NSS, mDNS, per-domain VPN or platform split-DNS semantics or identical OS
answer ordering. A system stub's own upstream sockets remain outside Blackwire's
control. Bad or self-referential system DNS can fail; numeric configured upstreams
avoid hostname bootstrap. This does not introduce a new JSON/database knob or
change which proxy-server configuration fields accept hostnames.

Verified locally on macOS: both DNS socket protocols and address families, literal
and hostname endpoint forms, ordered address lists, numeric/named IPv6 scopes,
OS localhost lookup, local UDP/TCP A/AAAA responses, negative responses, bootstrap
TLS identity/ports and protection failure before peer I/O. Privileged TUN capture,
Linux/Windows runtime protection and external encrypted-upstream interoperability
remain separate validation. Client development and future releases remain deferred.

## Generic records and one shared policy — 2026-10-29

`DnsModule::query_records` performs real record queries through the existing DNS
transport and its configured upstream-selection policy. `query_intercepted_records`
owns interception decisions for every record type: eligible A/AAAA retain FakeIP /
NoData behavior; other queries use that same transport. The listener validates and
frames requests rather than reimplementing resolver selection or FakeIP policy.

Native Hickory record queries preserve answer TTLs, supported record data,
NXDOMAIN/REFUSED/SERVFAIL and available negative authority records. They bypass the
address-only cache and add no competing record cache. Traffic address lookups and
legacy address-only custom transports retain the single existing real-address
cache; custom transports can opt into structured record replies. Transport errors
and timeouts become SERVFAIL, not fabricated NXDOMAIN. Unknown custom record
capabilities return NOTIMP.

This is recursive query forwarding, not byte-for-byte packet proxying. Client
answers/additionals, ECS, signatures and DNSSEC authentication claims are not
replayed upstream or asserted downstream. IN-class queries use QUERY semantics;
zone transfers are refused. UDP replies retain 512..1232-byte negotiated limits
and truncate all record sections when necessary. TCP responses must fit the DNS
length field. Existing request/job budgets and deadlines remain in place.

DNS upstream policy selects DNS servers only. Traffic outbound selection still
belongs to the dispatcher/router; bootstrap stays on the separate protected system
boundary. No DNS-specific outbound engine, client-specific ECS or route table was
introduced. Local wire tests verify record forwarding, TTLs, negative codes,
FakeIP isolation and rejection of unsupported transfers. No client/TUN rollout or
new external encrypted-DNS certification is claimed.
