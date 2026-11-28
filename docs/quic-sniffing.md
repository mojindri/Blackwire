# QUIC metadata sniffing

The application sniffer authenticates QUIC v1/v2 client Initial packets, removes
header protection, decrypts Initial payloads, and extracts TLS ClientHello SNI from
CRYPTO frames. It uses the version-specific salts and labels from RFC 9001/9369.
Published client Initial vectors for both versions independently verify decryption
and `example.com` extraction; tampering and truncated/unsupported packets fail.

Enable it through an inbound's existing sniff configuration:

```json
{"enabled":true,"destOverride":["quic"]}
```

With `routeOnly: true`, metadata informs shared routing while the original target
is retained. Otherwise a complete SNI can replace an IP target, preserving its
port. FakeIP restoration remains an independent dispatch step. Disabled, metadata-only or non-QUIC configurations do not inspect datagram
payloads. Datagram bytes are forwarded unchanged.

Payload-aware route preparation feeds the existing connection context/router.
Destination-owned UDP workers retain learned metadata for subsequent encrypted
packets and recheck route selection; removing sniff configuration clears that
metadata. The original destination remains available independently of the effective
target. There is no second routing engine.

| Bound | Value |
| --- | --- |
| Input datagram | 65535 bytes |
| Coalesced Initial packets inspected | At most 8 |
| CRYPTO reconstruction | 16KiB, with conflicting overlaps rejected |
| ACK ranges parsed | At most 256 |
| Persistent raw-packet state | None |

The parser handles Initial CRYPTO split across coalesced packets within one UDP
datagram. It does not assemble ClientHellos across separate datagrams, decrypt
application traffic, or reconstruct arbitrary later packet-number epochs. An
incomplete ClientHello can supply protocol metadata without SNI. Each destination
worker retains one learned domain; this is not per-DCID routing for multiple QUIC
connections sharing one logical UDP flow. These are explicit support limits.

SNI is peer-supplied routing metadata, not authenticated peer identity. Unsupported
versions, Retry/0-RTT/short-header-only inputs do not create fresh metadata, and
remain forwardable. Client development and privileged TUN capture stay deferred.

Sources: [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html),
[RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html).
