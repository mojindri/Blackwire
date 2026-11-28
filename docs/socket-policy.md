# Outbound TCP socket policy

`streamSettings.sockopt` maps supported typed JSON controls to the shared
`blackwire-common::SocketConfig`. It currently applies to outbound VLESS, VMess and
Trojan over raw TCP with none/TLS/ShadowTLS security. Inbounds, REALITY, native
QUIC and framed stream transports reject this setting until their paths are wired.
It cannot silently disappear into an unused wrapper.

```json
{
  "network": "tcp",
  "security": "tls",
  "tlsSettings": {"serverName": "proxy.example"},
  "sockopt": {
    "nodelay": true,
    "connectTimeoutMs": 3000,
    "recvBufferSize": 65536,
    "sendBufferSize": 65536,
    "keepalive": {"idleSecs": 60, "intervalSecs": 30}
  }
}
```

| Control | Validation / behavior |
| --- | --- |
| `nodelay` | Optional boolean; omission preserves `true` |
| `connectTimeoutMs` | 1..3600000; socket resolution/dial deadline, separate from security handshake deadlines |
| `recvBufferSize`, `sendBufferSize` | Positive byte requests; OS limits/clamping and existing best-effort tuning remain |
| `keepalive.idleSecs` | 1..86400 |
| `keepalive.intervalSecs` | 1..3600 |
| `keepalive.retries` | Optional, 1..255, exposed only on Linux; omit on macOS/Windows |
| `routingMark` | Linux only; explicit zero clears the inherited mark |
| `tcpFastOpen` | Linux only when enabled; requests the existing best-effort kernel option |

Unknown fields, zero/invalid ranges, unsupported platforms and unwired scopes fail
validation. No per-endpoint interface/source-IP knob was added. Defaults retain the
existing dialer behavior. These checks do not claim physical Linux/Windows runtime
certification or complete TCP Fast Open kernel coverage.

The core maps policy before dialing and preserves `nodelay` rather than resetting
it after connect. Supplying policy also selects the transport-aware factory for
otherwise plain VLESS/VMess/Trojan connections. Tests inspect the actual TCP socket
and verify unsupported policy fails before listener binding.

MySQL migration 0020 adds relational `socket_settings` and the TLS fingerprint
column. Save/load, revision forks, omission-preserving envelope writes, explicit
reset and endpoint-child deletion were verified in disposable MySQL 8.4. Socket or
TLS fingerprint changes require structural handover. Apply the migration through
the existing database migration workflow before activating this build. Client
configuration/releases remain deferred.
