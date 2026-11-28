# Ten completed TODOs — execution record (2026-10-28–29)

The batch began with the first ten entries of the 29-item active list. Three of
those remain gated by failed TUIC criteria or unavailable WAN hosts. Three next
local items were completed instead, giving ten distinct completed tasks. Client
development, releases and privileged TUN rollout remain deferred. No failed gate
was marked complete and no production pooling/pacing default changed.

| Original list # | Work | Result |
| --- | --- | --- |
| 1 | Platform validation and socket schema mapping | Complete: scoped typed controls, platform/range checks, real socket and relational revision tests |
| 2 | Verified browser-fingerprint standard TLS backend | Complete: optional BoringSSL backend, default native TLS retained, startup capability checks |
| 3 | Captured profile handshakes and interoperability | Complete: both profile aliases, TLS 1.2/1.3, certificate/name checks and stock Xray TLS/Vision |
| 4 | QUIC metadata sniffing | Complete within documented Initial/coalesced-packet bounds; existing shared context/router integration |
| 5 | Xray and reverse-direction external UDP peers | Complete: six Xray and two sing-box scenarios per suite invocation |
| 6 | TUIC timing/congestion mitigation and recovery gates | Open: CUBIC and BBR still miss strict criteria under impairment |
| 7 | Unmodified-peer cleanup and strict reply deadlines | Open: local stock-peer cleanup passes; combined production deadline/recovery gate still fails |
| 8 | Real WAN and broader-peer validation | Open: more local peers verified; remote test-host details remain unavailable |
| 9 | Generic DNS records and upstream response codes | Complete: shared transport, typed replies/codes, FakeIP isolation, wire/resource bounds |
| 10 | DNS policy without another outbound engine | Complete: one module owns intercepted-record policy; listener handles framing only |
| 11 | Protocol/transport/security capability declarations | Complete: typed serializable registry consumed by admission validation |
| 12 | Reject unsupported combinations before startup | Complete: REALITY/transport, Vision/framed/plaintext, enabled generic mux and explicit native QUIC/TCP |
| 14 | Regression and interoperability baselines | Complete: reproducible catalog, peer identities, passing functional checks and retained failed performance gates |

The duplicate QUIC/shared-metadata checklist entry is also covered by item 4; it
is not counted as an additional distinct task in the ten above.

Implementation notes:

- [Socket policy and schema migration](socket-policy.md)
- [Browser TLS profiles and verification](tls-browser-profiles.md)
- [Bounded QUIC sniffing](quic-sniffing.md)
- [Shared DNS policy](dns-policy.md)
- [Capabilities and startup admission](runtime-capabilities.md)
- [Regression baseline](regression-baselines.md)
- [Peer, TLS, MySQL and performance evidence](benchmarks/first-ten-2026-10-28/README.md)

Codebase Memory tools remain unavailable. Direct source inspection and scoped
checks provide evidence; no graph completeness or full production/WAN certificate
is claimed. No commit, push, deployment or client release was performed.
