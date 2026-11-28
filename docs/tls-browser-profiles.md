# Browser profiles for standard TLS

Standard TLS keeps the existing rustls backend when `fingerprint` is omitted or
`native`. The optional `browser-tls` build feature adds a BoringSSL backend using
pinned `boring2` / `tokio-boring2` 4.15.15. It consumes the existing
`FingerprintProfile`; profile selection and GREASE policy remain shared with the
fingerprint subsystem.

```sh
cargo build -p blackwire --features browser-tls
```

```json
{
  "network": "tcp",
  "security": "tls",
  "tlsSettings": {
    "serverName": "proxy.example",
    "fingerprint": "chrome-131"
  }
}
```

Supported browser names are `chrome` and `chrome-131`, aliases of the repository's
built-in Chrome 131 profile. Browser profiles currently require an outbound
VLESS/VMess/Trojan TLS-over-TCP stream. Unsupported names, scopes or missing build
support fail before listeners start. Existing configurations keep their native
backend and resumption configuration.

The browser backend derives ordered ciphers, groups, signature preferences,
extensions, GREASE and default ALPN from the profile. Backend mapping rejects
unsupported cipher/group/extension identifiers instead of silently approximating
them. Explicit ALPN overrides intentionally change the advertised values. Shared
connector configurations are cached by the full profile, ALPN and verification
policy; each handshake still gets its own TLS connection state.

Certificate-chain and hostname verification stay enabled, using system roots.
Selecting a profile never enables `allowInsecure`; that existing explicit option
remains a separate verification exception. No manual ClientHello rewrite is placed
in front of a different TLS transcript engine.

Local captures compare cipher suites, extension order, groups, signature schemes,
ALPN and Brotli certificate-compression advertisement for both aliases against
TLS 1.2-only and TLS 1.3 peers. Trusted TLS handshakes exchange application bytes;
untrusted certificates and wrong hostnames fail. Stock Xray TLS and Vision UDP
interoperate with the browser backend. The external self-signed fixtures use
explicit test trust exceptions; the trusted-chain and hostname tests are separate.

Captures and exact peer identifiers are in
[the batch evidence](benchmarks/first-ten-2026-10-28/README.md). These comparisons
verify the repository profile, not every contemporary browser build, transport,
platform or session-resumption case. No client rollout is included.

Backend references: [boring2 4.15.15](https://docs.rs/boring2/4.15.15/boring2/),
[tokio-boring2 4.15.15](https://docs.rs/tokio-boring2/4.15.15/tokio_boring2/).
