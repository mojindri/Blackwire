use crate::sqlx;
use blackwire_config::schema::{DnsFallbackPolicy, DnsQueryPolicy, DnsUpstreamSelection};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::{ActivationClass, ActivationState, Database, MutationResult, StoreError, StoreResult};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RoutingDnsRecord {
    pub domain_strategy: String,
    pub geoip_file: Option<String>,
    pub geosite_file: Option<String>,
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub dns_fallback: DnsFallbackPolicy,
    #[serde(default)]
    pub dns_query: DnsQueryPolicy,
    pub rules: Vec<RouteWrite>,
    pub balancers: Vec<BalancerWrite>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RoutingDnsWrite {
    pub domain_strategy: String,
    pub geoip_file: Option<String>,
    pub geosite_file: Option<String>,
    pub dns_servers: Vec<String>,
    /// None preserves the revision's existing policy for older clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_fallback: Option<DnsFallbackPolicy>,
    /// None preserves the revision's query policy for older clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_query: Option<DnsQueryPolicy>,
    pub rules: Vec<RouteWrite>,
    pub balancers: Vec<BalancerWrite>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BalancerWrite {
    pub tag: String,
    pub strategy: String,
    pub members: Vec<BalancerMemberWrite>,
    pub adaptive: Option<AdaptiveBalancerWrite>,
    pub health_check: Option<HealthCheckWrite>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BalancerMemberWrite {
    pub outbound_tag: String,
    pub profile_name: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdaptiveBalancerWrite {
    pub failure_threshold: u32,
    pub cooldown_secs: u64,
    pub ewma_alpha: f64,
    pub switch_margin: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthCheckWrite {
    pub url: String,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub max_failures: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RouteWrite {
    pub rule_type: String,
    pub port: Option<String>,
    pub outbound_tag: String,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub inbound_tags: Vec<String>,
    pub protocols: Vec<String>,
    pub users: Vec<String>,
}

impl Database {
    pub async fn routing_dns(&self, revision: i64) -> StoreResult<RoutingDnsRecord> {
        let routing = sqlx::query(
            "SELECT domain_strategy,geoip_file,geosite_file FROM routing_config WHERE revision_id=? AND enabled=TRUE",
        )
        .bind(revision)
        .fetch_optional(self.pool())
        .await?;
        let domain_strategy = routing
            .as_ref()
            .and_then(|row| {
                row.try_get::<Option<String>, _>("domain_strategy")
                    .ok()
                    .flatten()
            })
            .unwrap_or_else(|| "AsIs".into());
        let geoip_file = routing
            .as_ref()
            .and_then(|row| row.try_get("geoip_file").ok())
            .flatten();
        let geosite_file = routing
            .as_ref()
            .and_then(|row| row.try_get("geosite_file").ok())
            .flatten();
        let dns_servers = sqlx::query_scalar(
            "SELECT address FROM dns_servers WHERE revision_id=? ORDER BY position",
        )
        .bind(revision)
        .fetch_all(self.pool())
        .await?;
        let rows = sqlx::query("SELECT r.rule_id,r.rule_type,r.port_expression,o.tag outbound_tag FROM routing_rules r JOIN outbounds o ON o.revision_id=r.revision_id AND o.outbound_id=r.outbound_id WHERE r.revision_id=? ORDER BY r.position")
            .bind(revision).fetch_all(self.pool()).await?;
        let mut rules = Vec::with_capacity(rows.len());
        for row in rows {
            let rule_id: i64 = row.try_get("rule_id")?;
            let values = sqlx::query("SELECT value_kind,value_text FROM routing_rule_values WHERE revision_id=? AND rule_id=? ORDER BY value_kind,position")
                .bind(revision).bind(rule_id).fetch_all(self.pool()).await?;
            let mut rule = RouteWrite {
                rule_type: row.try_get("rule_type")?,
                port: row.try_get("port_expression")?,
                outbound_tag: row.try_get("outbound_tag")?,
                ..Default::default()
            };
            for value in values {
                let text = value.try_get("value_text")?;
                match value.try_get::<String, _>("value_kind")?.as_str() {
                    "domain" => rule.domains.push(text),
                    "ip" => rule.ips.push(text),
                    "inbound_tag" => rule.inbound_tags.push(text),
                    "protocol" => rule.protocols.push(text),
                    "user" => rule.users.push(text),
                    _ => {}
                }
            }
            rules.push(rule);
        }
        let balancer_rows = sqlx::query("SELECT balancer_id,tag,strategy,failure_threshold,cooldown_seconds,ewma_alpha,switch_margin,health_url,health_interval_seconds,health_timeout_seconds,health_max_failures FROM routing_balancers WHERE revision_id=? ORDER BY position")
            .bind(revision).fetch_all(self.pool()).await?;
        let mut balancers = Vec::with_capacity(balancer_rows.len());
        for row in balancer_rows {
            let balancer_id: i64 = row.try_get("balancer_id")?;
            let member_rows = sqlx::query("SELECT o.tag outbound_tag,m.profile_name FROM routing_balancer_members m JOIN outbounds o ON o.revision_id=m.revision_id AND o.outbound_id=m.outbound_id WHERE m.revision_id=? AND m.balancer_id=? ORDER BY m.position")
                .bind(revision).bind(balancer_id).fetch_all(self.pool()).await?;
            let members = member_rows
                .into_iter()
                .map(|member| {
                    Ok(BalancerMemberWrite {
                        outbound_tag: member.try_get("outbound_tag")?,
                        profile_name: member.try_get("profile_name")?,
                    })
                })
                .collect::<StoreResult<Vec<_>>>()?;
            let adaptive =
                row.try_get::<Option<u32>, _>("failure_threshold")?
                    .map(|failure_threshold| AdaptiveBalancerWrite {
                        failure_threshold,
                        cooldown_secs: row
                            .try_get::<Option<u64>, _>("cooldown_seconds")
                            .unwrap_or(None)
                            .unwrap_or(30),
                        ewma_alpha: row
                            .try_get::<Option<f64>, _>("ewma_alpha")
                            .unwrap_or(None)
                            .unwrap_or(0.2),
                        switch_margin: row
                            .try_get::<Option<f64>, _>("switch_margin")
                            .unwrap_or(None)
                            .unwrap_or(0.15),
                    });
            let health_check =
                row.try_get::<Option<String>, _>("health_url")?
                    .map(|url| HealthCheckWrite {
                        url,
                        interval_secs: row
                            .try_get::<Option<u64>, _>("health_interval_seconds")
                            .unwrap_or(None)
                            .unwrap_or(30),
                        timeout_secs: row
                            .try_get::<Option<u64>, _>("health_timeout_seconds")
                            .unwrap_or(None)
                            .unwrap_or(5),
                        max_failures: row
                            .try_get::<Option<u32>, _>("health_max_failures")
                            .unwrap_or(None)
                            .unwrap_or(3),
                    });
            balancers.push(BalancerWrite {
                tag: row.try_get("tag")?,
                strategy: row.try_get("strategy")?,
                members,
                adaptive,
                health_check,
            });
        }
        let (dns_fallback, dns_query) = load_dns_policy(self.pool(), revision)
            .await?
            .map(|(_, fallback, query)| (fallback, query))
            .unwrap_or_default();
        Ok(RoutingDnsRecord {
            domain_strategy,
            geoip_file,
            geosite_file,
            dns_servers,
            dns_fallback,
            dns_query,
            rules,
            balancers,
        })
    }

    pub async fn save_routing_dns(
        &self,
        actor: &str,
        expected_revision: i64,
        input: RoutingDnsWrite,
    ) -> StoreResult<MutationResult> {
        for server in &input.dns_servers {
            if server.trim().is_empty() {
                return Err(StoreError::InvalidConfiguration(
                    "DNS servers must not be empty".into(),
                ));
            }
        }
        let state = self.state().await?;
        let previous = load_dns_policy(self.pool(), expected_revision).await?;
        let previous_policy = previous.map(|(_, policy, _)| policy).unwrap_or_default();
        let previous_query = previous.map(|(_, _, query)| query).unwrap_or_default();
        let fallback = input.dns_fallback.unwrap_or(previous_policy);
        let query = input.dns_query.unwrap_or(previous_query);
        let previous_servers: Vec<String> = sqlx::query_scalar(
            "SELECT address FROM dns_servers WHERE revision_id=? ORDER BY position",
        )
        .bind(expected_revision)
        .fetch_all(self.pool())
        .await?;
        let servers: Vec<String> = input
            .dns_servers
            .iter()
            .map(|server| server.trim().to_string())
            .collect();
        let class = dns_activation_class(
            previous.map(|(enabled, _, _)| enabled).unwrap_or(false),
            &previous_servers,
            previous_policy,
            &servers,
            fallback,
            previous_query,
            query,
        );
        let (mut tx, revision) = self
            .fork_revision(expected_revision, actor, "Save routing and DNS", class)
            .await?;
        // Only replace the fields represented by this server write model.
        sqlx::query("INSERT INTO routing_config (revision_id,enabled,domain_strategy,geoip_file,geosite_file) VALUES (?,TRUE,?,?,?) ON DUPLICATE KEY UPDATE enabled=TRUE,domain_strategy=VALUES(domain_strategy),geoip_file=VALUES(geoip_file),geosite_file=VALUES(geosite_file)")
            .bind(revision).bind(input.domain_strategy).bind(trimmed_option(input.geoip_file)).bind(trimmed_option(input.geosite_file)).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO dns_config (revision_id,enabled,fallback_invalid_upstreams,fallback_routing_errors,fallback_routing_timeouts,fallback_prefetch_timeouts,upstream_selection) VALUES (?,TRUE,?,?,?,?,?) ON DUPLICATE KEY UPDATE enabled=TRUE,fallback_invalid_upstreams=VALUES(fallback_invalid_upstreams),fallback_routing_errors=VALUES(fallback_routing_errors),fallback_routing_timeouts=VALUES(fallback_routing_timeouts),fallback_prefetch_timeouts=VALUES(fallback_prefetch_timeouts),upstream_selection=VALUES(upstream_selection)")
            .bind(revision).bind(fallback.invalid_upstreams).bind(fallback.routing_errors)
            .bind(fallback.routing_timeouts).bind(fallback.prefetch_timeouts)
            .bind(match query.upstream_selection { DnsUpstreamSelection::Adaptive => "adaptive", DnsUpstreamSelection::Ordered => "ordered" })
            .execute(&mut *tx).await?;
        sqlx::query("DELETE FROM routing_rules WHERE revision_id=?")
            .bind(revision)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM dns_servers WHERE revision_id=?")
            .bind(revision)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM routing_balancers WHERE revision_id=?")
            .bind(revision)
            .execute(&mut *tx)
            .await?;
        for (position, server) in input.dns_servers.iter().enumerate() {
            sqlx::query("INSERT INTO dns_servers (revision_id,position,address) VALUES (?,?,?)")
                .bind(revision)
                .bind(position as u32)
                .bind(server.trim())
                .execute(&mut *tx)
                .await?;
        }
        for (position, rule) in input.rules.iter().enumerate() {
            if rule.outbound_tag.trim().is_empty() {
                return Err(StoreError::InvalidConfiguration(
                    "every route requires an outbound".into(),
                ));
            }
            let outbound_id = sqlx::query_scalar::<_, i64>(
                "SELECT outbound_id FROM outbounds WHERE revision_id=? AND tag=?",
            )
            .bind(revision)
            .bind(&rule.outbound_tag)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| {
                StoreError::InvalidConfiguration(format!(
                    "unknown outbound '{}'",
                    rule.outbound_tag
                ))
            })?;
            let rule_id = position as i64 + 1;
            sqlx::query("INSERT INTO routing_rules (revision_id,rule_id,position,rule_type,port_expression,outbound_id) VALUES (?,?,?,?,?,?)")
                .bind(revision).bind(rule_id).bind(position as u32).bind(if rule.rule_type.is_empty() { "field" } else { &rule.rule_type }).bind(&rule.port).bind(outbound_id).execute(&mut *tx).await?;
            for (kind, values) in [
                ("domain", &rule.domains),
                ("ip", &rule.ips),
                ("inbound_tag", &rule.inbound_tags),
                ("protocol", &rule.protocols),
                ("user", &rule.users),
            ] {
                for (value_position, value) in values
                    .iter()
                    .filter(|value| !value.trim().is_empty())
                    .enumerate()
                {
                    sqlx::query("INSERT INTO routing_rule_values (revision_id,rule_id,value_kind,position,value_text) VALUES (?,?,?,?,?)")
                        .bind(revision).bind(rule_id).bind(kind).bind(value_position as u32).bind(value.trim()).execute(&mut *tx).await?;
                }
            }
        }
        for (position, balancer) in input.balancers.iter().enumerate() {
            if balancer.tag.trim().is_empty() || balancer.members.is_empty() {
                return Err(StoreError::InvalidConfiguration(
                    "every balancer needs a tag and at least one outbound".into(),
                ));
            }
            let balancer_id = position as i64 + 1;
            let adaptive = balancer.adaptive.as_ref();
            let health = balancer.health_check.as_ref();
            sqlx::query("INSERT INTO routing_balancers (revision_id,balancer_id,tag,strategy,position,failure_threshold,cooldown_seconds,ewma_alpha,switch_margin,health_url,health_interval_seconds,health_timeout_seconds,health_max_failures) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind(revision).bind(balancer_id).bind(balancer.tag.trim()).bind(if balancer.strategy.is_empty() { "latency" } else { balancer.strategy.as_str() }).bind(position as u32)
                .bind(adaptive.map(|value| value.failure_threshold)).bind(adaptive.map(|value| value.cooldown_secs)).bind(adaptive.map(|value| value.ewma_alpha)).bind(adaptive.map(|value| value.switch_margin))
                .bind(health.map(|value| value.url.trim())).bind(health.map(|value| value.interval_secs)).bind(health.map(|value| value.timeout_secs)).bind(health.map(|value| value.max_failures))
                .execute(&mut *tx).await?;
            for (member_position, member) in balancer.members.iter().enumerate() {
                let outbound_id = sqlx::query_scalar::<_, i64>(
                    "SELECT outbound_id FROM outbounds WHERE revision_id=? AND tag=?",
                )
                .bind(revision)
                .bind(member.outbound_tag.trim())
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| {
                    StoreError::InvalidConfiguration(format!(
                        "unknown outbound '{}'",
                        member.outbound_tag
                    ))
                })?;
                sqlx::query("INSERT INTO routing_balancer_members (revision_id,balancer_id,position,outbound_id,profile_name) VALUES (?,?,?,?,?)")
                    .bind(revision).bind(balancer_id).bind(member_position as u32).bind(outbound_id).bind(trimmed_option(member.profile_name.clone())).execute(&mut *tx).await?;
            }
        }
        Database::publish_revision(&mut tx, revision, class).await?;
        tx.commit().await?;
        Ok(MutationResult {
            revision,
            parent_revision: state.desired_revision,
            active_revision: state.active_revision,
            state: ActivationState::Activating,
            activation_class: class,
            message: "Routing and DNS revision saved".into(),
        })
    }
}

fn trimmed_option(value: Option<String>) -> Option<String> {
    value.and_then(|value| (!value.trim().is_empty()).then(|| value.trim().to_owned()))
}

pub(crate) async fn load_dns_policy(
    pool: &sqlx::MySqlPool,
    revision: i64,
) -> StoreResult<Option<(bool, DnsFallbackPolicy, DnsQueryPolicy)>> {
    let row = sqlx::query("SELECT enabled,fallback_invalid_upstreams,fallback_routing_errors,fallback_routing_timeouts,fallback_prefetch_timeouts,upstream_selection FROM dns_config WHERE revision_id=?")
        .bind(revision).fetch_optional(pool).await?;
    row.map(|row| {
        Ok((
            row.try_get("enabled")?,
            DnsFallbackPolicy {
                invalid_upstreams: row.try_get("fallback_invalid_upstreams")?,
                routing_errors: row.try_get("fallback_routing_errors")?,
                routing_timeouts: row.try_get("fallback_routing_timeouts")?,
                prefetch_timeouts: row.try_get("fallback_prefetch_timeouts")?,
            },
            DnsQueryPolicy {
                upstream_selection: match row.try_get::<String, _>("upstream_selection")?.as_str() {
                    "adaptive" => DnsUpstreamSelection::Adaptive,
                    "ordered" => DnsUpstreamSelection::Ordered,
                    value => {
                        return Err(StoreError::InvalidConfiguration(format!(
                            "invalid stored DNS upstream selection: {value}"
                        )))
                    }
                },
                ..Default::default()
            },
        ))
    })
    .transpose()
}

fn dns_activation_class(
    enabled: bool,
    old_servers: &[String],
    old_policy: DnsFallbackPolicy,
    servers: &[String],
    policy: DnsFallbackPolicy,
    old_query: DnsQueryPolicy,
    query: DnsQueryPolicy,
) -> ActivationClass {
    if !enabled || old_servers != servers || old_policy != policy || old_query != query {
        ActivationClass::ListenerHandover
    } else {
        ActivationClass::HotSwap
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_writes_preserve_policy_and_explicit_empty_object_resets_defaults() {
        let legacy = serde_json::json!({"domainStrategy": "AsIs", "geoipFile": null, "geositeFile": null, "dnsServers": [], "rules": [], "balancers": []});
        let input: RoutingDnsWrite = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(input.dns_fallback, None);
        assert_eq!(input.dns_query, None);
        assert_eq!(serde_json::to_value(input).unwrap(), legacy);
        let mut explicit = legacy;
        explicit["dnsFallback"] = serde_json::json!({});
        explicit["dnsQuery"] = serde_json::json!({});
        let input: RoutingDnsWrite = serde_json::from_value(explicit).unwrap();
        assert_eq!(input.dns_fallback, Some(DnsFallbackPolicy::default()));
        assert_eq!(input.dns_query, Some(DnsQueryPolicy::default()));
    }

    #[test]
    fn dns_changes_require_handover_but_routing_only_saves_remain_hot_swappable() {
        let servers = vec!["1.1.1.1".to_string()];
        let policy = DnsFallbackPolicy::default();
        let query = DnsQueryPolicy::default();
        let ordered = DnsQueryPolicy {
            upstream_selection: DnsUpstreamSelection::Ordered,
            ..Default::default()
        };
        assert_eq!(
            dns_activation_class(true, &servers, policy, &servers, policy, query, ordered),
            ActivationClass::ListenerHandover
        );
        assert_eq!(
            dns_activation_class(
                true,
                &servers,
                policy,
                &servers,
                policy,
                DnsQueryPolicy::default(),
                DnsQueryPolicy::default()
            ),
            ActivationClass::HotSwap
        );
        assert_eq!(
            dns_activation_class(
                true,
                &servers,
                policy,
                &servers,
                DnsFallbackPolicy::STRICT,
                DnsQueryPolicy::default(),
                DnsQueryPolicy::default()
            ),
            ActivationClass::ListenerHandover
        );
        assert_eq!(
            dns_activation_class(
                false,
                &servers,
                policy,
                &servers,
                policy,
                DnsQueryPolicy::default(),
                DnsQueryPolicy::default()
            ),
            ActivationClass::ListenerHandover
        );
        assert_eq!(
            dns_activation_class(
                true,
                &servers,
                policy,
                &[],
                policy,
                DnsQueryPolicy::default(),
                DnsQueryPolicy::default()
            ),
            ActivationClass::ListenerHandover
        );
    }

    #[tokio::test]
    #[ignore = "requires an isolated MySQL 8 database in BLACKWIRE_TEST_DATABASE_URL"]
    async fn mysql_dns_policy_survives_migration_save_snapshot_and_revision_fork() {
        let url = std::env::var("BLACKWIRE_TEST_DATABASE_URL")
            .expect("isolated test database URL required");
        let database = Database::connect(crate::DatabaseOptions {
            url,
            max_connections: 4,
            acquire_timeout: std::time::Duration::from_secs(5),
        })
        .await
        .unwrap();
        database.migrate().await.unwrap();
        let revision = database.state().await.unwrap().desired_revision;
        let record = database.routing_dns(revision).await.unwrap();
        assert_eq!(record.dns_fallback, DnsFallbackPolicy::default());
        assert_eq!(record.dns_query, DnsQueryPolicy::default());
        let write = RoutingDnsWrite {
            domain_strategy: record.domain_strategy,
            geoip_file: record.geoip_file,
            geosite_file: record.geosite_file,
            dns_servers: record.dns_servers,
            dns_fallback: Some(DnsFallbackPolicy::STRICT),
            dns_query: Some(DnsQueryPolicy {
                upstream_selection: DnsUpstreamSelection::Ordered,
                ..Default::default()
            }),
            rules: record.rules,
            balancers: record.balancers,
        };
        let first = database
            .save_routing_dns("dns-policy-test", revision, write.clone())
            .await
            .unwrap();
        assert_eq!(first.activation_class, ActivationClass::ListenerHandover);
        assert_eq!(
            database
                .routing_dns(first.revision)
                .await
                .unwrap()
                .dns_fallback,
            DnsFallbackPolicy::STRICT
        );
        let snapshot = database.load_config(first.revision).await.unwrap();
        assert_eq!(
            snapshot.config.dns.as_ref().unwrap().query,
            write.dns_query.unwrap()
        );
        assert_eq!(
            snapshot.config.dns.unwrap().fallback,
            DnsFallbackPolicy::STRICT
        );
        // An old client omits the field: forked rows must retain all four values.
        let second = database
            .save_routing_dns(
                "dns-policy-test",
                first.revision,
                RoutingDnsWrite {
                    dns_fallback: None,
                    dns_query: None,
                    ..write.clone()
                },
            )
            .await
            .unwrap();
        assert_eq!(second.activation_class, ActivationClass::HotSwap);
        assert_eq!(
            database
                .routing_dns(second.revision)
                .await
                .unwrap()
                .dns_query,
            write.dns_query.unwrap()
        );
        assert_eq!(
            database
                .load_config(second.revision)
                .await
                .unwrap()
                .config
                .dns
                .unwrap()
                .query,
            write.dns_query.unwrap()
        );
        assert_eq!(
            database
                .routing_dns(second.revision)
                .await
                .unwrap()
                .dns_fallback,
            DnsFallbackPolicy::STRICT
        );
        assert_eq!(
            database
                .load_config(second.revision)
                .await
                .unwrap()
                .config
                .dns
                .unwrap()
                .fallback,
            DnsFallbackPolicy::STRICT
        );
        // Distinct values catch column ordering mistakes that STRICT cannot.
        let mixed = DnsFallbackPolicy {
            invalid_upstreams: false,
            routing_errors: true,
            routing_timeouts: false,
            prefetch_timeouts: true,
        };
        let third = database
            .save_routing_dns(
                "dns-policy-test",
                second.revision,
                RoutingDnsWrite {
                    dns_fallback: Some(mixed),
                    ..write.clone()
                },
            )
            .await
            .unwrap();
        assert_eq!(third.activation_class, ActivationClass::ListenerHandover);
        assert_eq!(
            database
                .routing_dns(third.revision)
                .await
                .unwrap()
                .dns_fallback,
            mixed
        );
        assert_eq!(
            database
                .load_config(third.revision)
                .await
                .unwrap()
                .config
                .dns
                .unwrap()
                .fallback,
            mixed
        );
        let reset = database
            .save_routing_dns(
                "dns-policy-test",
                third.revision,
                RoutingDnsWrite {
                    dns_fallback: Some(DnsFallbackPolicy::default()),
                    dns_query: Some(DnsQueryPolicy::default()),
                    ..write
                },
            )
            .await
            .unwrap();
        assert_eq!(reset.activation_class, ActivationClass::ListenerHandover);
        assert_eq!(
            database
                .routing_dns(reset.revision)
                .await
                .unwrap()
                .dns_query,
            DnsQueryPolicy::default()
        );
        assert_eq!(
            database
                .load_config(reset.revision)
                .await
                .unwrap()
                .config
                .dns
                .unwrap()
                .query,
            DnsQueryPolicy::default()
        );
        assert_eq!(
            database
                .routing_dns(reset.revision)
                .await
                .unwrap()
                .dns_fallback,
            DnsFallbackPolicy::default()
        );
        assert_eq!(
            database.routing_dns(revision).await.unwrap().dns_fallback,
            DnsFallbackPolicy::default()
        );
        assert_eq!(
            database.routing_dns(revision).await.unwrap().dns_query,
            DnsQueryPolicy::default()
        );
    }
}
