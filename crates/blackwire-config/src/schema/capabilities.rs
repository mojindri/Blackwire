//! Shared declarations and admission constraints; no routing or socket I/O.
use super::{EndpointSettings, NetworkType, Protocol, SecurityType, StreamSettingsConfig};
use serde::Serialize;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
/// Transport category required by a proxy protocol.
pub enum TransportRequirement {
    /// A byte-stream transport.
    Stream,
    /// A protocol-owned QUIC connection.
    NativeQuic,
    /// A direct outbound connection without a proxy transport.
    Direct,
    /// A security wrapper applied to another protocol.
    SecurityWrapper,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
/// Supported roles and transport features for one protocol.
pub struct ProtocolCapabilities {
    /// Protocol described by these capabilities.
    pub protocol: Protocol,
    /// Whether an inbound handler is available.
    pub inbound: bool,
    /// Whether an outbound handler is available.
    pub outbound: bool,
    /// Whether UDP forwarding is supported.
    pub udp: bool,
    /// Transport category used by the protocol.
    pub transport: TransportRequirement,
    /// Whether outbound streams can use security wrappers.
    pub outbound_stream_wrappers: bool,
    /// Supported security wrappers for outbound byte streams.
    pub stream_client_security: &'static [SecurityType],
    /// Whether TLS is managed by the protocol-owned QUIC connection.
    pub native_quic_tls: bool,
    /// Whether REALITY is supported for outbound streams.
    pub reality: bool,
    /// Whether VLESS Vision flow handling is supported.
    pub vision: bool,
    /// Whether the inbound accepts Mux.Cool sessions.
    pub inbound_mux_cool: bool,
    /// Whether generic outbound multiplexing is implemented.
    pub outbound_generic_mux: bool,
}
/// Return the supported roles and features of a protocol.
pub fn protocol_capabilities(protocol: &Protocol) -> ProtocolCapabilities {
    use TransportRequirement::*;
    let (inbound, outbound, udp, transport) = match protocol {
        Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks => {
            (true, true, true, Stream)
        }
        Protocol::Hysteria2 | Protocol::Tuic => (true, true, true, NativeQuic),
        Protocol::Socks => (true, false, true, Stream),
        Protocol::Http => (true, false, false, Stream),
        Protocol::Freedom => (false, true, true, Direct),
        Protocol::ShadowTls => (false, false, false, SecurityWrapper),
    };
    let stream_client_security: &'static [SecurityType] = match protocol {
        Protocol::Vless => &[
            SecurityType::None,
            SecurityType::Tls,
            SecurityType::Reality,
            SecurityType::ShadowTls,
        ],
        Protocol::Vmess | Protocol::Trojan => &[
            SecurityType::None,
            SecurityType::Tls,
            SecurityType::ShadowTls,
        ],
        _ => &[],
    };
    ProtocolCapabilities {
        protocol: protocol.clone(),
        inbound,
        outbound,
        udp,
        transport,
        outbound_stream_wrappers: !stream_client_security.is_empty(),
        stream_client_security,
        native_quic_tls: transport == NativeQuic,
        reality: stream_client_security.contains(&SecurityType::Reality),
        vision: *protocol == Protocol::Vless,
        inbound_mux_cool: *protocol == Protocol::Vless,
        outbound_generic_mux: false,
    }
}
/// Return capability declarations for all protocol variants.
pub fn all_protocol_capabilities() -> Vec<ProtocolCapabilities> {
    [
        Protocol::Vless,
        Protocol::Vmess,
        Protocol::Trojan,
        Protocol::Shadowsocks,
        Protocol::Hysteria2,
        Protocol::Tuic,
        Protocol::Socks,
        Protocol::Http,
        Protocol::Freedom,
        Protocol::ShadowTls,
    ]
    .iter()
    .map(protocol_capabilities)
    .collect()
}
/// Reject known unsupported combinations before factories create any resources.
/// An absent stream wrapper keeps protocol-native defaults (including QUIC TLS).
pub fn validate_endpoint_capabilities(
    protocol: &Protocol,
    settings: &EndpointSettings,
    stream: Option<&StreamSettingsConfig>,
    inbound: bool,
) -> Result<(), String> {
    let capabilities = protocol_capabilities(protocol);
    if (inbound && !capabilities.inbound) || (!inbound && !capabilities.outbound) {
        return Err(format!(
            "protocol {protocol:?} is not a supported standalone {}",
            if inbound { "inbound" } else { "outbound" }
        ));
    }
    if let Some(stream) = stream {
        if capabilities.transport == TransportRequirement::NativeQuic
            && stream.network != NetworkType::Quic
        {
            return Err(
                "TUIC/Hysteria2 are QUIC-only; explicit streamSettings.network must be quic".into(),
            );
        }
        if capabilities.transport != TransportRequirement::NativeQuic
            && stream.network == NetworkType::Quic
        {
            return Err("generic QUIC transport is unsupported; use TUIC/Hysteria2".into());
        }
        if stream.security == SecurityType::Reality
            && (!capabilities.reality || stream.network != NetworkType::Tcp)
        {
            return Err("REALITY requires VLESS over raw TCP".into());
        }
    }
    let flows = settings
        .users
        .iter()
        .chain(&settings.clients)
        .map(|user| user.flow.as_str())
        .chain(std::iter::once(settings.flow.as_str()));
    for flow in flows.filter(|flow| !flow.is_empty()) {
        if !capabilities.vision || !matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
            return Err(format!("unsupported flow {flow} for {protocol:?}"));
        }
        if stream.is_none_or(|stream| {
            stream.network != NetworkType::Tcp
                || !matches!(stream.security, SecurityType::Tls | SecurityType::Reality)
        }) {
            return Err("Vision requires TLS or REALITY over raw TCP; framed WS/gRPC/HTTP transports are unsupported".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn settings(flow: &str) -> EndpointSettings {
        serde_json::from_value(serde_json::json!({"users":[{"id":"11111111-1111-1111-1111-111111111111","flow":flow}]})).unwrap()
    }
    fn stream(network: &str, security: &str) -> StreamSettingsConfig {
        serde_json::from_value(serde_json::json!({"network":network,"security":security})).unwrap()
    }
    #[test]
    fn reality_rejects_non_tcp_and_non_vless_combinations() {
        for network in ["ws", "grpc", "httpupgrade", "splithttp", "quic"] {
            assert!(validate_endpoint_capabilities(
                &Protocol::Vless,
                &settings(""),
                Some(&stream(network, "reality")),
                false
            )
            .is_err());
        }
        assert!(validate_endpoint_capabilities(
            &Protocol::Trojan,
            &settings(""),
            Some(&stream("tcp", "reality")),
            false
        )
        .is_err());
        assert!(validate_endpoint_capabilities(
            &Protocol::Vless,
            &settings(""),
            Some(&stream("tcp", "reality")),
            false
        )
        .is_ok());
    }
    #[test]
    fn vision_keeps_supported_xudp_and_rejects_plain_or_framed_transports() {
        for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
            for security in ["tls", "reality"] {
                assert!(validate_endpoint_capabilities(
                    &Protocol::Vless,
                    &settings(flow),
                    Some(&stream("tcp", security)),
                    false
                )
                .is_ok());
            }
            for (network, security) in [
                ("tcp", "none"),
                ("ws", "tls"),
                ("grpc", "tls"),
                ("httpupgrade", "tls"),
                ("splithttp", "tls"),
            ] {
                assert!(validate_endpoint_capabilities(
                    &Protocol::Vless,
                    &settings(flow),
                    Some(&stream(network, security)),
                    false
                )
                .is_err());
            }
        }
    }
    #[test]
    fn native_quic_defaults_remain_valid_and_explicit_tcp_is_rejected() {
        for protocol in [Protocol::Tuic, Protocol::Hysteria2] {
            assert!(validate_endpoint_capabilities(&protocol, &settings(""), None, false).is_ok());
            assert!(validate_endpoint_capabilities(
                &protocol,
                &settings(""),
                Some(&stream("quic", "tls")),
                false
            )
            .is_ok());
            assert!(validate_endpoint_capabilities(
                &protocol,
                &settings(""),
                Some(&stream("tcp", "tls")),
                false
            )
            .is_err());
        }
    }
}
