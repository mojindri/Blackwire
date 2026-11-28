# Runtime capabilities and startup admission

The typed declarations in `blackwire-config::schema::protocol_capabilities` describe
protocol roles, UDP availability, transport ownership, stream-wrapper support,
REALITY, Vision and multiplexing. `all_protocol_capabilities` returns serializable
declarations for tooling. These are implementation declarations, not a certificate
that every combination or platform has passed external interoperability.

| Protocol | Inbound | Outbound | UDP | Transport ownership |
| --- | --- | --- | --- | --- |
| VLESS | Yes | Yes | Yes | Stream; REALITY/Vision constraints apply |
| VMess / Trojan | Yes | Yes | Yes | Stream |
| Shadowsocks (current SIP022 implementation) | Yes | Yes | Yes | Protocol framing over TCP/UDP |
| Hysteria2 / TUIC | Yes | Yes | Yes | Native QUIC with protocol-owned TLS |
| SOCKS5 | Yes | No | Yes | Local proxy inbound |
| HTTP CONNECT | Yes | No | No | Local proxy inbound |
| Freedom | No | Yes | Yes | Direct outbound |
| ShadowTLS | No | No | No standalone protocol | Security wrapper |

VLESS/VMess/Trojan use the shared outbound stream-wrapper path. VLESS owns the
implemented REALITY, Vision and inbound Mux.Cool/XUDP paths. Generic configured
outbound multiplexing is not implemented; native Vision XUDP has its own session
path and remains supported.

Both configuration validation and `Instance::from_config` apply the same admission
constraints before DNS construction, transport creation or listener binding:

- REALITY requires VLESS over raw TCP; WS, gRPC, HTTPUpgrade, SplitHTTP and QUIC
  wrappers are rejected.
- Vision requires VLESS over raw TCP with TLS or REALITY. Framed transports and
  plaintext are rejected. Supported outbound flow names are
  `xtls-rprx-vision` and `xtls-rprx-vision-udp443`.
- An explicit Hysteria2/TUIC stream transport must be `quic`; explicit TCP is
  rejected. Omitting stream settings retains protocol-native defaults.
- Generic QUIC transport on stream proxy protocols remains unsupported.
- `outbounds[].mux.enabled: true` fails deserialization. An explicit disabled
  `{"mux":{"enabled":false}}` normalizes away. Unknown mux controls are rejected;
  they are not silently interpreted as a supported generic mux engine.
- Socket policy and browser TLS profiles have their own narrower, validated scopes;
  see [socket policy](socket-policy.md) and [browser TLS](tls-browser-profiles.md).

Previously ignored combinations can now fail early. Correct the configuration;
they are not automatically reinterpreted as another transport. Admission does not
replace protocol-specific credential/certificate validation or later handshake
checks. Client/TUN platform work remains deferred.
