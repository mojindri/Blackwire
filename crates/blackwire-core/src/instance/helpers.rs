//! Instance construction helpers (outbound/inbound builders, routing, geo).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use blackwire_app::dispatcher::Dispatcher;
use blackwire_app::dns::{DnsModule, DnsModuleConfig};
use blackwire_app::features::{ConnectionHandler, InboundHandler, OutboundHandler};
use blackwire_app::geo::loader::{load_geoip, load_geosite};
use blackwire_app::health::{HealthStates, OutboundState};
use blackwire_app::router::{CompiledRule, DomainMatcher, IpMatcher};
use blackwire_app::user_bandwidth::UserBandwidthLimit;
use blackwire_app::user_limits::UserConnectionLimiter;
use blackwire_common::{BoxedStream, ProxyError};
use blackwire_config::schema::{Protocol, SecurityType, StreamSettingsConfig};
use blackwire_protocol::vless::{
    VlessInbound, VlessOutbound, VlessOutboundConfig, VlessUser, VlessUserRegistry,
};
use dashmap::DashMap;

use crate::net::socket_addr_from_address_port;
use crate::outbound_transport::{uses_outbound_transport, TransportVlessOutbound};
use crate::reality::{build_reality_client, uses_reality, RealityVlessOutbound};

/// Build the startup per-user bandwidth policy table from inbound client settings.
pub(crate) fn build_user_bandwidth_policies(
    _inbounds: &[blackwire_config::schema::InboundConfig],
) -> HashMap<Arc<str>, UserBandwidthLimit> {
    HashMap::new()
}

pub(crate) fn select_balancer_outbounds(
    cfg: &blackwire_config::schema::BalancerConfig,
    outbounds: &HashMap<String, Arc<dyn OutboundHandler>>,
) -> Result<Vec<(String, Arc<dyn OutboundHandler>)>> {
    let selected_tags: Vec<&str> = if cfg.profiles.is_empty() {
        cfg.selector.iter().map(String::as_str).collect()
    } else {
        cfg.profiles
            .iter()
            .map(|profile| profile.outbound_tag.as_str())
            .collect()
    };
    if selected_tags.is_empty() {
        anyhow::bail!("balancer '{}' selector/profiles must not be empty", cfg.tag);
    }

    selected_tags
        .into_iter()
        .map(|tag| {
            let outbound = outbounds.get(tag).cloned().ok_or_else(|| {
                anyhow::anyhow!("balancer '{}' references missing outbound '{tag}'", cfg.tag)
            })?;
            Ok((tag.to_string(), outbound))
        })
        .collect()
}

pub(crate) fn initial_health_states(
    selected: &[(String, Arc<dyn OutboundHandler>)],
) -> HealthStates {
    let states = HealthStates::default();
    for (tag, _) in selected {
        states.insert(tag.clone(), OutboundState::default());
    }
    states
}

pub(crate) fn reject_unfinished_transport_settings(
    side: &str,
    tag: &str,
    protocol: Protocol,
    stream_settings: &Option<StreamSettingsConfig>,
) -> Result<()> {
    let Some(settings) = stream_settings else {
        return Ok(());
    };

    if settings.network == blackwire_config::schema::NetworkType::Quic
        && !matches!(protocol, Protocol::Hysteria2 | Protocol::Tuic)
    {
        anyhow::bail!(
            "{side} '{tag}' requests removed generic V2Ray QUIC transport; use Hysteria2/TUIC or a supported stream transport"
        );
    }

    if settings.security == SecurityType::ShadowTls {
        let shadow = settings.shadow_tls_settings.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "{side} '{tag}' requests security=shadowtls but has no shadowTlsSettings"
            )
        })?;
        if shadow.version != 3 {
            anyhow::bail!(
                "{side} '{tag}' requests unsupported ShadowTLS version {}",
                shadow.version
            );
        }
        if shadow.password.is_empty() || shadow.dest.is_empty() {
            anyhow::bail!("{side} '{tag}' ShadowTLS requires non-empty password and dest");
        }
    }

    Ok(())
}

pub(crate) fn load_geo_data(
    routing: Option<&blackwire_config::schema::RoutingConfig>,
) -> (
    HashMap<String, blackwire_app::geo::GeoIpMatcher>,
    HashMap<String, blackwire_app::geo::GeoSiteMatcher>,
) {
    let mut geoip = HashMap::new();
    let mut geosite = HashMap::new();
    if let Some(routing) = routing {
        if let Some(path) = routing.geoip_file.as_deref() {
            geoip = load_geoip(path);
        }
        if let Some(path) = routing.geosite_file.as_deref() {
            geosite = load_geosite(path);
        }
    }
    (geoip, geosite)
}

pub(crate) async fn build_dns_module(
    dns: Option<&blackwire_config::schema::DnsConfig>,
) -> Result<Option<Arc<DnsModule>>> {
    let Some(dns) = dns else {
        return Ok(None);
    };

    let fake = dns.fake_ip.as_ref();
    let fake_ip_enabled = fake.is_some_and(|cfg| cfg.enabled);
    let fake_ip_range = fake
        .map(|cfg| cfg.pool.clone())
        .unwrap_or_else(|| "198.18.0.0/15".to_string());

    let module = DnsModule::new_with_policy(
        DnsModuleConfig {
            servers: dns.servers.clone(),
            fake_ip_enabled,
            fake_ip_range,
            fake_ip_filter: vec!["localhost".into()],
        },
        dns.fallback,
        dns.query,
    )
    .await
    .map_err(|e| anyhow::anyhow!("building DNS module: {e}"))?;

    Ok(Some(Arc::new(module)))
}

/// Adapter that lets the transport layer call an `InboundHandler` through
/// the `ConnectionHandler` trait.
pub(crate) struct InboundConnectionHandler {
    pub inbound: Arc<dyn InboundHandler>,
    pub dispatcher: Arc<dyn Dispatcher>,
}

pub(crate) fn handshake_timeout_for(
    in_cfg: &blackwire_config::schema::InboundConfig,
    global: &blackwire_config::schema::LimitsConfig,
) -> Option<Duration> {
    let secs = in_cfg
        .limits
        .as_ref()
        .and_then(|limits| limits.max_handshake_seconds)
        .or(global.max_handshake_seconds)?;
    Some(Duration::from_secs(secs))
}

#[async_trait::async_trait]
impl ConnectionHandler for InboundConnectionHandler {
    async fn handle_connection(
        &self,
        stream: BoxedStream,
        source: SocketAddr,
    ) -> Result<(), ProxyError> {
        self.inbound
            .handle(stream, source, Arc::clone(&self.dispatcher))
            .await
    }
}

pub(crate) fn build_vless_outbound(
    cfg: &blackwire_config::schema::OutboundConfig,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings = &cfg.settings;

    let server_str = settings
        .address
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("VLESS outbound missing 'address'"))?;
    let port = settings
        .port
        .map(u64::from)
        .ok_or_else(|| anyhow::anyhow!("VLESS outbound missing 'port'"))?;
    let server = socket_addr_from_address_port(
        server_str,
        port,
        &format!("invalid VLESS server address for outbound '{}'", cfg.tag),
    )?;

    let uuid_str = settings
        .users
        .first()
        .and_then(|user| user.identifier())
        .ok_or_else(|| anyhow::anyhow!("VLESS outbound missing users[0].id"))?;
    let uuid = parse_uuid(uuid_str)?;

    let flow = settings
        .users
        .first()
        .map(|user| user.flow.clone())
        .unwrap_or_default();

    if uses_reality(&cfg.stream_settings) {
        let reality = build_reality_client(cfg, server)?;
        Ok(RealityVlessOutbound::new(&cfg.tag, reality, uuid, flow))
    } else if uses_outbound_transport(&cfg.stream_settings) {
        Ok(TransportVlessOutbound::new(
            &cfg.tag,
            server,
            uuid,
            flow,
            cfg.stream_settings.clone(),
        ))
    } else {
        Ok(VlessOutbound::new(
            &cfg.tag,
            VlessOutboundConfig { server, uuid, flow },
        ))
    }
}

pub(crate) fn build_vless_inbound(
    cfg: &blackwire_config::schema::InboundConfig,
    registries: &Arc<DashMap<String, Arc<VlessUserRegistry>>>,
    handshake_timeout: Option<Duration>,
    dns: Option<Arc<DnsModule>>,
    user_limiter: Option<Arc<UserConnectionLimiter>>,
) -> Result<Arc<dyn InboundHandler>> {
    validate_vless_inbound_settings(cfg)?;

    #[allow(clippy::unwrap_or_default)]
    let registry = registries
        .entry(cfg.tag.clone())
        .or_insert_with(VlessUserRegistry::new)
        .clone();
    populate_vless_registry(&registry, cfg)?;

    let fallback = cfg
        .settings
        .fallback
        .as_ref()
        .map(|fallback| fallback.dest.as_str())
        .and_then(|s| s.parse::<SocketAddr>().ok());

    Ok(VlessInbound::new(
        cfg.tag.as_str(),
        registry,
        fallback,
        handshake_timeout,
        dns,
        user_limiter,
    ))
}

fn validate_vless_inbound_settings(cfg: &blackwire_config::schema::InboundConfig) -> Result<()> {
    if let Some(decryption) = cfg.settings.decryption.as_deref() {
        if decryption != "none" {
            anyhow::bail!(
                "VLESS inbound '{}' supports only settings.decryption = \"none\"",
                cfg.tag
            );
        }
    }

    Ok(())
}

pub(crate) fn populate_vless_registry(
    registry: &VlessUserRegistry,
    cfg: &blackwire_config::schema::InboundConfig,
) -> Result<()> {
    registry.clear();
    let clients = &cfg.settings.clients;

    if clients.is_empty() {
        anyhow::bail!("VLESS inbound '{}' has no configured clients", cfg.tag);
    }

    for client in clients {
        let id_str = client
            .identifier()
            .ok_or_else(|| anyhow::anyhow!("VLESS client missing 'id'"))?;
        let uuid = parse_uuid(id_str)?;
        let email: std::sync::Arc<str> = client.email.as_deref().unwrap_or("").into();
        let flow = client.flow.clone();
        registry.add_user(VlessUser { email, uuid, flow });
    }
    Ok(())
}

pub(crate) fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let uuid = uuid::Uuid::parse_str(s).with_context(|| format!("invalid UUID '{s}'"))?;
    Ok(*uuid.as_bytes())
}

pub(crate) fn build_sniffing_map(
    inbounds: &[blackwire_config::schema::InboundConfig],
) -> std::collections::HashMap<String, Arc<blackwire_config::schema::SniffingConfig>> {
    let mut map = std::collections::HashMap::with_capacity(inbounds.len());
    for inbound in inbounds {
        if let Some(sniff) = &inbound.sniffing {
            if sniff.enabled {
                map.insert(inbound.tag.clone(), Arc::new(sniff.clone()));
            }
        }
    }
    map
}

pub(crate) fn build_rules(
    rules: &[blackwire_config::schema::RoutingRule],
    outbound_tags: &HashSet<String>,
) -> Result<Vec<CompiledRule>> {
    rules
        .iter()
        .map(|r| {
            if !outbound_tags.contains(&r.outbound_tag) {
                anyhow::bail!(
                    "routing rule references missing outboundTag '{}'",
                    r.outbound_tag
                );
            }

            let mut full = Vec::new();
            let mut suffix = Vec::new();
            let mut keywords = Vec::new();
            let mut regexes = Vec::new();
            let mut geosite_codes = Vec::new();
            let mut ip_ranges = Vec::new();
            let mut geoip_codes = Vec::new();

            for pattern in &r.domain {
                if let Some(rest) = pattern.strip_prefix("domain:") {
                    full.push(rest.to_string());
                } else if let Some(rest) = pattern.strip_prefix("suffix:") {
                    suffix.push(rest.to_string());
                } else if let Some(rest) = pattern.strip_prefix("keyword:") {
                    keywords.push(rest.to_string());
                } else if let Some(rest) = pattern.strip_prefix("regexp:") {
                    regexes.push(rest.to_string());
                } else if let Some(rest) = pattern.strip_prefix("geosite:") {
                    geosite_codes.push(rest.to_uppercase());
                } else {
                    full.push(pattern.clone());
                }
            }

            for pattern in &r.ip {
                if let Some(rest) = pattern.strip_prefix("geoip:") {
                    geoip_codes.push(rest.to_uppercase());
                } else {
                    ip_ranges.push(pattern.clone());
                }
            }

            let domain_matcher = if full.is_empty()
                && suffix.is_empty()
                && keywords.is_empty()
                && regexes.is_empty()
            {
                None
            } else {
                Some(DomainMatcher::new(full, suffix, keywords, regexes)?)
            };

            let ip_matcher = if ip_ranges.is_empty() {
                None
            } else {
                Some(IpMatcher::new(ip_ranges)?)
            };

            let port_ranges = parse_port_ranges(r.port.as_deref().unwrap_or(""))?;

            Ok(blackwire_app::router::CompiledRule {
                outbound_tag: Arc::from(r.outbound_tag.as_str()),
                domain_matcher,
                geosite_codes,
                ip_matcher,
                geoip_codes,
                port_ranges,
                inbound_tags: r.inbound_tag.clone(),
                protocols: r.protocol.clone(),
                users: r.user.clone(),
            })
        })
        .collect()
}

pub(crate) fn parse_port_ranges(s: &str) -> Result<Vec<(u16, u16)>> {
    if s.is_empty() {
        return Ok(vec![]);
    }
    s.split(',')
        .map(|part| {
            let part = part.trim();
            if let Some((lo, hi)) = part.split_once('-') {
                let lo: u16 = lo.parse().with_context(|| format!("invalid port '{lo}'"))?;
                let hi: u16 = hi.parse().with_context(|| format!("invalid port '{hi}'"))?;
                if lo > hi {
                    anyhow::bail!("invalid port range '{part}': lower bound exceeds upper bound");
                }
                Ok((lo, hi))
            } else {
                let p: u16 = part
                    .parse()
                    .with_context(|| format!("invalid port '{part}'"))?;
                Ok((p, p))
            }
        })
        .collect()
}

#[cfg(test)]
mod dns_policy_tests {
    use super::*;
    use blackwire_config::schema::{DnsConfig, DnsFallbackPolicy};

    #[tokio::test]
    async fn configured_fallback_policy_reaches_runtime_dns_construction() {
        let mut config = DnsConfig {
            servers: vec!["udp://127.0.0.1:invalid".into()],
            ..Default::default()
        };
        assert!(build_dns_module(Some(&config)).await.is_ok());
        config.fallback = DnsFallbackPolicy::STRICT;
        assert!(build_dns_module(Some(&config)).await.is_err());
        config.servers = vec!["127.0.0.1".into()];
        let module = build_dns_module(Some(&config)).await.unwrap().unwrap();
        assert_eq!(module.fallback_policy(), DnsFallbackPolicy::STRICT);
    }
}
