use crate::{
    context::Context,
    dispatcher::DefaultDispatcher,
    features::{OutboundHandler, UdpOutboundResponse},
    router::{Route, Router, RoutingContext},
    udp_relay::{routed_worker, Flow, UdpReplySink},
};
use async_trait::async_trait;
use blackwire_common::{Address, BoxedStream, ProxyError};
use bytes::Bytes;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
struct TestRouter;
impl Router for TestRouter {
    fn pick_route_match(&self, _: &RoutingContext<'_>) -> (Route, bool) {
        (
            Route {
                outbound_tag: Arc::from("chosen"),
            },
            true,
        )
    }
}
struct Outbound(tokio::sync::mpsc::UnboundedSender<(Context, Address, Bytes)>);
#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        "chosen"
    }
    async fn connect(&self, _: &Context, _: &Address) -> Result<BoxedStream, ProxyError> {
        panic!("UDP must not connect TCP")
    }
    async fn udp_roundtrip(
        &self,
        context: &Context,
        target: &Address,
        payload: Bytes,
    ) -> Result<Option<UdpOutboundResponse>, ProxyError> {
        self.0
            .send((context.clone(), target.clone(), payload))
            .unwrap();
        Ok(None)
    }
}
struct Sink;
#[async_trait]
impl UdpReplySink for Sink {
    async fn send(&self, _: &Context, _: &Address, _: Bytes) -> Result<(), ProxyError> {
        panic!("test sends no replies")
    }
}
#[tokio::test]
async fn udp_quic_metadata_survives_later_packets_and_hot_reload_disables_it() {
    for route_only in [false, true] {
        let (observed, mut packets) = tokio::sync::mpsc::unbounded_channel();
        let outbounds = HashMap::from([(
            "chosen".into(),
            Arc::new(Outbound(observed)) as Arc<dyn OutboundHandler>,
        )]);
        let sniffing = Arc::new(arc_swap::ArcSwap::from_pointee(HashMap::from([(
            "inbound".into(),
            Arc::new(blackwire_config::schema::SniffingConfig {
                enabled: true,
                route_only,
                dest_override: vec!["quic".into()],
                ..Default::default()
            }),
        )])));
        let dispatcher =
            DefaultDispatcher::new_with_sniffing(Arc::new(TestRouter), outbounds, sniffing.clone());
        let target = Address::Ipv4("192.0.2.1".parse().unwrap(), 443);
        let context = Context {
            inbound_tag: Arc::from("inbound"),
            ..Default::default()
        };
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let activity = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let _flow = Flow {
            packets: tx.clone(),
            task: tokio::spawn(routed_worker(
                dispatcher,
                context,
                target.clone(),
                Arc::new(Sink),
                rx,
                activity.clone(),
            )),
            activity,
        };
        let text: String = include_str!("sniff/testdata/rfc9001-client-initial.hex")
            .split_whitespace()
            .collect();
        let initial = Bytes::from(
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>(),
        );
        for data in [initial, Bytes::from_static(b"later encrypted packet")] {
            tx.send(data.clone()).await.unwrap();
            let (ctx, address, unchanged) =
                tokio::time::timeout(std::time::Duration::from_secs(2), packets.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                address,
                if route_only {
                    target.clone()
                } else {
                    Address::Domain("example.com".into(), 443)
                }
            );
            assert_eq!(ctx.sniffed_protocol.as_deref(), Some("quic"));
            assert_eq!(ctx.original_destination, Some(target.clone()));
            assert_eq!(unchanged, data);
        }
        sniffing.store(Arc::new(HashMap::new()));
        tx.send(Bytes::from_static(b"disabled")).await.unwrap();
        let (ctx, address, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), packets.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(address, target);
        assert!(ctx.sniffed_protocol.is_none());
    }
}
