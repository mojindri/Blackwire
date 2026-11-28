//! Fixed-destination VMess UDP inbound using shared routing and owned sessions.
use super::stream::VmessStream;
use crate::udp_relay::{routed_worker, Flow, UdpReplySink, FLOW_IDLE, FLOW_QUEUE};
use async_trait::async_trait;
use blackwire_app::{
    context::Context, dispatcher::Dispatcher, runtime_stats, wait_for_user_write_budget,
    UserBandwidthDirection,
};
use blackwire_common::{Address, ProxyError};
use bytes::Bytes;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::Instant,
};

struct ReplySink {
    packets: mpsc::Sender<Bytes>,
    maximum: usize,
}
#[async_trait]
impl UdpReplySink for ReplySink {
    async fn send(&self, _: &Context, _: &Address, payload: Bytes) -> Result<(), ProxyError> {
        // Empty VMess chunks signal EOF. Oversized UDP replies cannot be split
        // across chunks without changing packet boundaries. Drop both before
        // touching the AEAD writer, preserving the live association.
        if payload.is_empty() || payload.len() > self.maximum {
            return Ok(());
        }
        self.packets
            .send(payload)
            .await
            .map_err(|_| ProxyError::Transport("VMess UDP response writer closed".into()))
    }
}

pub(crate) async fn relay_vmess_udp(
    client: VmessStream,
    destination: Address,
    context: Context,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<(), ProxyError> {
    let maximum = client.max_datagram_payload();
    let (mut reader, mut writer) = tokio::io::split(client.into_datagram_mode());
    let (tx, mut replies) = mpsc::channel(32);
    let sink: Arc<dyn UdpReplySink> = Arc::new(ReplySink {
        packets: tx,
        maximum,
    });
    let (tx, rx) = mpsc::channel(FLOW_QUEUE);
    let activity = Arc::new(Mutex::new(Instant::now()));
    let task = tokio::spawn(routed_worker(
        dispatcher,
        context.clone(),
        destination,
        sink,
        rx,
        activity.clone(),
    ));
    let flow = Flow {
        packets: tx,
        task,
        activity,
    };
    let upload = async {
        let mut packet = vec![0; 65535];
        loop {
            let deadline = *flow.activity.lock().unwrap() + FLOW_IDLE;
            let n = tokio::select! {
                result = reader.read(&mut packet) => result?,
                _ = tokio::time::sleep_until(deadline) => {
                    if flow.activity.lock().unwrap().elapsed() >= FLOW_IDLE {
                        return Ok::<(), ProxyError>(());
                    }
                    continue;
                }
            };
            if n == 0 {
                return Ok(());
            }
            // Datagram mode reads exactly one complete AEAD body chunk.
            // Overflow drops that packet; it never concatenates or splits it.
            if flow
                .packets
                .try_send(Bytes::copy_from_slice(&packet[..n]))
                .is_ok()
            {
                *flow.activity.lock().unwrap() = Instant::now();
            }
        }
    };
    let download = async {
        while let Some(reply) = replies.recv().await {
            wait_for_user_write_budget(
                context.user.as_deref(),
                UserBandwidthDirection::Download,
                reply.len(),
            )
            .await;
            writer.write_all(&reply).await?;
            writer.flush().await?;
            *flow.activity.lock().unwrap() = Instant::now();
            runtime_stats::record_relay_traffic(
                &context.inbound_tag,
                context.user.as_deref(),
                0,
                reply.len() as u64,
            );
        }
        Ok::<(), ProxyError>(())
    };
    tokio::select! { result = upload => result, result = download => result }
}

#[cfg(test)]
#[path = "udp_tests.rs"]
mod tests;
