//! Routed Trojan UDP ASSOCIATE over an authenticated stream.
//! Framing remains `SOCKS5 address | u16 length | CRLF | payload` (max 8192).

use super::codec::{encode_udp_datagram, try_parse_udp_datagram};
use crate::udp_relay::{routed_worker, Flow, UdpReplySink, FLOW_IDLE, FLOW_QUEUE, MAX_FLOWS};
use async_trait::async_trait;
use blackwire_app::{
    context::Context, dispatcher::Dispatcher, runtime_stats, wait_for_user_write_budget,
    UserBandwidthDirection,
};
use blackwire_common::{Address, BoxedStream, ProxyError};
use bytes::{Bytes, BytesMut};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::Instant,
};

/// Cancellation-safe reader retaining partial frames across expiry timer ticks.
struct PacketReader<R> {
    stream: R,
    buffered: BytesMut,
}
impl<R: AsyncRead + Unpin> PacketReader<R> {
    fn new(stream: R) -> Self {
        Self {
            stream,
            buffered: BytesMut::new(),
        }
    }
    async fn next(&mut self) -> Result<Option<(Address, Bytes)>, ProxyError> {
        loop {
            if let Some(frame) = try_parse_udp_datagram(&self.buffered)? {
                let offset = frame.consumed - frame.payload.len();
                let destination = frame.address;
                let consumed = frame.consumed;
                return Ok(Some((
                    destination,
                    self.buffered.split_to(consumed).freeze().slice(offset..),
                )));
            }
            // Parsing bounds both header and payload before requesting more bytes.
            let mut chunk = [0; 4096];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return if self.buffered.is_empty() {
                    Ok(None)
                } else {
                    Err(ProxyError::Protocol("truncated Trojan UDP frame".into()))
                };
            }
            self.buffered.extend_from_slice(&chunk[..n]);
        }
    }
}

struct Reply {
    frame: Vec<u8>,
    payload_len: usize,
}
struct StreamReplySink(mpsc::Sender<Reply>);
#[async_trait]
impl UdpReplySink for StreamReplySink {
    async fn send(
        &self,
        _: &Context,
        destination: &Address,
        payload: Bytes,
    ) -> Result<(), ProxyError> {
        // Validate/encode before queueing, including the protocol's 8192-byte cap.
        let frame = encode_udp_datagram(destination, &payload)?;
        self.0
            .send(Reply {
                frame,
                payload_len: payload.len(),
            })
            .await
            .map_err(|_| ProxyError::Transport("Trojan UDP response writer closed".into()))
    }
}

/// Shared route selection per datagram, with bounded destination workers and
/// independent session replies. No failure path opens a direct socket.
pub async fn relay_trojan_udp(
    stream: BoxedStream,
    context: Context,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<(), ProxyError> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = PacketReader::new(reader);
    let (tx, mut replies) = mpsc::channel::<Reply>(32);
    let sink: Arc<dyn UdpReplySink> = Arc::new(StreamReplySink(tx));
    let upload = async {
        let mut flows = HashMap::<Address, Flow>::new();
        let mut expiry = tokio::time::interval(Duration::from_secs(1));
        expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = expiry.tick() => {
                    flows.retain(|_, flow| !flow.task.is_finished()
                        && flow.activity.lock().unwrap().elapsed() < FLOW_IDLE);
                }
                packet = reader.next() => {
                    let Some((destination, payload)) = packet? else { return Ok::<(), ProxyError>(()); };
                    flows.retain(|_, flow| !flow.task.is_finished()
                        && flow.activity.lock().unwrap().elapsed() < FLOW_IDLE);
                    if !flows.contains_key(&destination) {
                        if flows.len() >= MAX_FLOWS { continue; }
                        let (tx, rx) = mpsc::channel(FLOW_QUEUE);
                        let activity = Arc::new(Mutex::new(Instant::now()));
                        let task = tokio::spawn(routed_worker(dispatcher.clone(), context.clone(),
                            destination.clone(), sink.clone(), rx, activity.clone()));
                        flows.insert(destination.clone(), Flow { packets: tx, task, activity });
                    }
                    let flow = flows.get(&destination).expect("admitted Trojan UDP flow");
                    if flow.packets.try_send(payload).is_ok() {
                        *flow.activity.lock().unwrap() = Instant::now();
                    }
                }
            }
        }
    };
    let download = async {
        while let Some(reply) = replies.recv().await {
            wait_for_user_write_budget(
                context.user.as_deref(),
                UserBandwidthDirection::Download,
                reply.payload_len,
            )
            .await;
            writer.write_all(&reply.frame).await?;
            writer.flush().await?;
            runtime_stats::record_relay_traffic(
                &context.inbound_tag,
                context.user.as_deref(),
                0,
                reply.payload_len as u64,
            );
        }
        Ok::<(), ProxyError>(())
    };
    tokio::select! { result = upload => result, result = download => result }
}

#[cfg(test)]
#[path = "udp_tests.rs"]
mod tests;
