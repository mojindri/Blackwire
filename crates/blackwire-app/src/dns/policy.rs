//! Explicit fallback choices. Defaults preserve the existing routing behavior.

use std::{future::Future, net::IpAddr, time::Duration};

use blackwire_common::ProxyError;

pub use blackwire_config::schema::DnsFallbackPolicy;

use super::destination::{lookup_system_ips, LookupPurpose};

const ROUTING_DNS_TIMEOUT: Duration = Duration::from_secs(3);

/// Shared lookup path for foreground routing and background DNS prefetch.
pub(crate) async fn lookup_for_routing(
    dns: Option<&super::DnsModule>,
    domain: &str,
    purpose: LookupPurpose,
) -> Result<Vec<IpAddr>, ProxyError> {
    let system = lookup_system_ips(domain);
    match dns {
        Some(dns) => {
            resolve_with_fallback(
                dns.resolve(domain),
                system,
                dns.fallback_policy(),
                purpose,
                ROUTING_DNS_TIMEOUT,
            )
            .await
        }
        // No configured resolver means system DNS is the primary lookup.
        None => tokio::time::timeout(ROUTING_DNS_TIMEOUT, system)
            .await
            .map_err(|_| ProxyError::Timeout)?,
    }
}

async fn resolve_with_fallback<P, S>(
    primary: P,
    system: S,
    policy: DnsFallbackPolicy,
    purpose: LookupPurpose,
    wait: Duration,
) -> Result<Vec<IpAddr>, ProxyError>
where
    P: Future<Output = Result<Vec<IpAddr>, ProxyError>>,
    S: Future<Output = Result<Vec<IpAddr>, ProxyError>>,
{
    let result = tokio::time::timeout(wait, primary).await;
    let (error, fallback) = match result {
        Ok(Ok(ips)) if !ips.is_empty() => return Ok(ips),
        Ok(Ok(_)) => (
            ProxyError::DnsResolutionFailed("no records returned".into()),
            policy.routing_errors,
        ),
        Ok(Err(error)) => (error, policy.routing_errors),
        Err(_) => (
            ProxyError::Timeout,
            match purpose {
                LookupPurpose::Routing => policy.routing_timeouts,
                LookupPurpose::Prefetch => policy.prefetch_timeouts,
                LookupPurpose::Destination => false,
            },
        ),
    };
    if !fallback {
        return Err(error);
    }
    tokio::time::timeout(wait, system)
        .await
        .map_err(|_| ProxyError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn ips() -> Vec<IpAddr> {
        vec!["192.0.2.42".parse().unwrap()]
    }

    #[tokio::test]
    async fn successful_configured_lookup_never_polls_system_fallback() {
        for policy in [DnsFallbackPolicy::default(), DnsFallbackPolicy::STRICT] {
            let result = resolve_with_fallback(
                async { Ok(ips()) },
                async { panic!("system lookup must remain lazy") },
                policy,
                LookupPurpose::Routing,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            assert_eq!(result, ips());
        }
    }

    #[tokio::test]
    async fn error_and_empty_answer_fallback_obey_policy_for_both_purposes() {
        for purpose in [LookupPurpose::Routing, LookupPurpose::Prefetch] {
            for empty in [false, true] {
                for policy in [DnsFallbackPolicy::default(), DnsFallbackPolicy::STRICT] {
                    let calls = AtomicUsize::new(0);
                    let primary = async {
                        if empty {
                            Ok(Vec::new())
                        } else {
                            Err(ProxyError::DnsResolutionFailed("configured failure".into()))
                        }
                    };
                    let system = async {
                        calls.fetch_add(1, Ordering::Relaxed);
                        Ok(ips())
                    };
                    let result = resolve_with_fallback(
                        primary,
                        system,
                        policy,
                        purpose,
                        Duration::from_secs(1),
                    )
                    .await;
                    assert_eq!(
                        calls.load(Ordering::Relaxed),
                        usize::from(policy.routing_errors)
                    );
                    if policy.routing_errors {
                        assert_eq!(result.unwrap(), ips());
                    } else {
                        let reason = if empty {
                            "no records returned"
                        } else {
                            "configured failure"
                        };
                        assert!(
                            matches!(result, Err(ProxyError::DnsResolutionFailed(message)) if message == reason)
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn timeouts_preserve_foreground_and_prefetch_defaults_and_allow_opt_in() {
        for (policy, purpose, fallback) in [
            (DnsFallbackPolicy::default(), LookupPurpose::Routing, true),
            (DnsFallbackPolicy::default(), LookupPurpose::Prefetch, false),
            (DnsFallbackPolicy::STRICT, LookupPurpose::Routing, false),
            (DnsFallbackPolicy::STRICT, LookupPurpose::Prefetch, false),
            (
                DnsFallbackPolicy {
                    prefetch_timeouts: true,
                    ..DnsFallbackPolicy::STRICT
                },
                LookupPurpose::Prefetch,
                true,
            ),
        ] {
            let calls = AtomicUsize::new(0);
            let primary = std::future::pending();
            let system = async {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(ips())
            };
            let result =
                resolve_with_fallback(primary, system, policy, purpose, Duration::ZERO).await;
            assert_eq!(calls.load(Ordering::Relaxed), usize::from(fallback));
            if fallback {
                assert_eq!(result.unwrap(), ips());
            } else {
                assert!(matches!(result, Err(ProxyError::Timeout)));
            }
        }
    }

    #[tokio::test]
    async fn fallback_errors_and_timeouts_are_returned_without_retry_loops() {
        let result = resolve_with_fallback(
            async { Err(ProxyError::Timeout) },
            async { Err(ProxyError::DnsResolutionFailed("system failure".into())) },
            DnsFallbackPolicy::default(),
            LookupPurpose::Routing,
            Duration::from_secs(1),
        )
        .await;
        assert!(
            matches!(result, Err(ProxyError::DnsResolutionFailed(message)) if message == "system failure")
        );
        let result = resolve_with_fallback(
            async { Err(ProxyError::Timeout) },
            std::future::pending(),
            DnsFallbackPolicy::default(),
            LookupPurpose::Routing,
            Duration::ZERO,
        )
        .await;
        assert!(matches!(result, Err(ProxyError::Timeout)));
    }
}
