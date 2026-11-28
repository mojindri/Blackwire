//! Exercise the same impaired peer fixture through application routing reload.
#![recursion_limit = "256"]
use anyhow::{ensure, Context as _, Result};
use blackwire_app::{
    dispatcher::Dispatcher,
    features::{OutboundHandler, UdpOutboundSession},
    Context,
};
use blackwire_common::{Address, BoxedStream, ProxyError};
use blackwire_config::schema::Config;
use blackwire_core::{requires_instance_handover, Instance};
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

#[path = "../../blackwire-transport/examples/quic_udp_pool_probe.rs"]
#[allow(unused_attributes)]
mod probe;

struct State {
    instance: Instance,
    config: Config,
}
#[derive(Default)]
struct Reload {
    state: Mutex<Option<State>>,
    evidence: Mutex<Value>,
}
struct Routed {
    dispatcher: Arc<dyn Dispatcher>,
}

#[async_trait::async_trait]
impl OutboundHandler for Routed {
    fn tag(&self) -> &str {
        "application-reload-probe"
    }
    async fn connect(&self, _: &Context, _: &Address) -> Result<BoxedStream, ProxyError> {
        Err(ProxyError::Protocol("UDP-only diagnostic adapter".into()))
    }
    async fn open_udp_session(
        &self,
        context: &Context,
        destination: &Address,
    ) -> Result<Option<Arc<dyn UdpOutboundSession>>, ProxyError> {
        let route = self
            .dispatcher
            .prepare_udp_route(context.clone(), destination.clone())
            .await?
            .ok_or_else(|| ProxyError::Protocol("application route unavailable".into()))?;
        route.open_session().await
    }
}

fn config(server: SocketAddr) -> Result<Config> {
    let settings = json!({"address":server.ip().to_string(),"port":server.port(),
        "serverName":"localhost","skipCertVerify":true,
        "uuid":"00000000-0000-0000-0000-000000000001","password":"probe-secret",
        "udpPoolEnabled":true});
    Ok(serde_json::from_value(json!({"inbounds":[],"dns":null,
        "outbounds":[{"tag":"old","protocol":"tuic","settings":settings},
                     {"tag":"new","protocol":"tuic","settings":settings}],
        "routing":{"rules":[{"type":"field","ip":["0.0.0.0/0"],"outboundTag":"old"}]}}))?)
}

#[async_trait::async_trait]
impl probe::ReloadDriver for Reload {
    async fn initialize(&self, server: SocketAddr) -> Result<Arc<dyn OutboundHandler>> {
        let config = config(server)?;
        let instance = Instance::from_config(Arc::new(config.clone())).await?;
        let handler = Arc::new(Routed {
            dispatcher: instance.dispatcher(),
        });
        *self.state.lock().unwrap() = Some(State { instance, config });
        Ok(handler)
    }
    async fn reload(&self, destination: &Address) -> Result<Arc<dyn UdpOutboundSession>> {
        let dispatcher = self
            .state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .instance
            .dispatcher();
        let pinned = dispatcher
            .prepare_udp_route(Context::default(), destination.clone())
            .await?
            .context("pre-reload route unavailable")?;
        ensure!(
            pinned.outbound_tag.as_ref() == "old",
            "initial routing incorrect"
        );
        {
            let mut state = self.state.lock().unwrap();
            let state = state.as_mut().unwrap();
            let mut invalid = state.config.clone();
            invalid.routing.as_mut().unwrap().rules[0].outbound_tag = "missing".into();
            ensure!(
                state.instance.reload.apply(&invalid).is_err(),
                "invalid reload unexpectedly accepted"
            );
        }
        let after_rejection = dispatcher
            .prepare_udp_route(Context::default(), destination.clone())
            .await?
            .context("route lost after rejected reload")?;
        ensure!(
            after_rejection.outbound_tag.as_ref() == "old",
            "rejected reload changed routing"
        );
        let handover;
        {
            let mut state = self.state.lock().unwrap();
            let state = state.as_mut().unwrap();
            let mut next = state.config.clone();
            next.routing.as_mut().unwrap().rules[0].outbound_tag = "new".into();
            handover = requires_instance_handover(&state.config, &next);
            ensure!(
                !handover,
                "routing-only reload unexpectedly requires instance handover"
            );
            state.instance.reload.apply(&next)?;
            state.config = next;
        }
        let fresh = dispatcher
            .prepare_udp_route(Context::default(), destination.clone())
            .await?
            .context("post-reload route unavailable")?;
        ensure!(
            fresh.outbound_tag.as_ref() == "new",
            "reload did not change new routes"
        );
        *self.evidence.lock().unwrap() = json!({"api":"ReloadState::apply",
            "invalid_reload_rejected":true,"route_after_rejection":"old",
            "prepared_route_after_reload":pinned.outbound_tag.as_ref(),
            "new_route_after_reload":fresh.outbound_tag.as_ref(),"requires_instance_handover":handover});
        // Open only after applying the new router: prepared contexts must stay pinned.
        pinned
            .open_session()
            .await?
            .context("pinned native UDP unavailable")
    }
    fn snapshot(&self) -> Value {
        self.evidence.lock().unwrap().clone()
    }
    fn finish(&self) {
        self.state.lock().unwrap().take();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    probe::run(Some(Arc::new(Reload::default()))).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejected_reload_keeps_routes_and_valid_reload_preserves_prepared_context() {
        let initial = config("127.0.0.1:9".parse().unwrap()).unwrap();
        let instance = Instance::from_config(Arc::new(initial.clone()))
            .await
            .unwrap();
        let dispatcher = instance.dispatcher();
        let destination = Address::from("127.0.0.1:12345".parse::<SocketAddr>().unwrap());
        let pinned = dispatcher
            .prepare_udp_route(Context::default(), destination.clone())
            .await
            .unwrap()
            .unwrap();
        let mut invalid = initial.clone();
        invalid.routing.as_mut().unwrap().rules[0].outbound_tag = "missing".into();
        assert!(instance.reload.apply(&invalid).is_err());
        let retained = dispatcher
            .prepare_udp_route(Context::default(), destination.clone())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retained.outbound_tag.as_ref(), "old");
        assert!(Arc::ptr_eq(&retained.handler, &pinned.handler));
        let mut next = initial.clone();
        next.routing.as_mut().unwrap().rules[0].outbound_tag = "new".into();
        assert!(!requires_instance_handover(&initial, &next));
        instance.reload.apply(&next).unwrap();
        let fresh = dispatcher
            .prepare_udp_route(Context::default(), destination)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fresh.outbound_tag.as_ref(), "new");
        assert_eq!(pinned.outbound_tag.as_ref(), "old");
        assert!(!Arc::ptr_eq(&fresh.handler, &pinned.handler));
    }
}
