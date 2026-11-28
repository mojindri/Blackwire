//! SOCKS5 UDP ASSOCIATE relay (RFC 1928 UDP framing).
//!
//! After UDP ASSOCIATE, the client sends datagrams to the bound relay address:
//! `RSV(2) | FRAG(1) | ATYP | DST.ADDR | DST.PORT | DATA`.

use std::net::SocketAddr;

use bytes::BytesMut;
use std::sync::Arc;

#[cfg(test)]
use blackwire_app::features::UdpOutboundSession;
use blackwire_app::{context::Context, dispatcher::Dispatcher, runtime_stats};
use bytes::Bytes;
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
#[cfg(test)]
use tokio::task::JoinHandle;
use tokio::{sync::mpsc, time::Instant};

use blackwire_common::{
    decode_socks5_address, write_socks5_address, Address, BoxedStream, ProxyError,
};

use crate::udp_relay::{routed_worker, Flow, UdpReplySink, FLOW_IDLE, FLOW_QUEUE, MAX_FLOWS};

const SOCKS_UDP_HEADER: usize = 3;

/// Parse a SOCKS5 UDP datagram; returns destination and payload slice.
pub fn parse_udp_datagram(buf: &[u8]) -> Result<(Address, &[u8]), ProxyError> {
    if buf.len() <= SOCKS_UDP_HEADER {
        return Err(ProxyError::Protocol("SOCKS5 UDP datagram too short".into()));
    }
    if buf[0] != 0 || buf[1] != 0 {
        return Err(ProxyError::Protocol("SOCKS5 UDP RSV must be zero".into()));
    }
    if buf[2] != 0 {
        return Err(ProxyError::Protocol(format!(
            "SOCKS5 UDP fragment {:#x} not supported",
            buf[2]
        )));
    }
    let atyp = buf[3];
    let (dest, consumed) = decode_socks5_address(&buf[4..], atyp, "SOCKS5 UDP")?;
    let off = 4 + consumed;
    if off > buf.len() {
        return Err(ProxyError::Protocol("SOCKS5 UDP truncated payload".into()));
    }
    Ok((dest, &buf[off..]))
}

/// Encode a SOCKS5 UDP response datagram.
pub fn encode_udp_datagram(dest: &Address, payload: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let mut buf = BytesMut::with_capacity(SOCKS_UDP_HEADER + 256 + payload.len());
    buf.extend_from_slice(&[0, 0, 0]);
    write_socks5_address(&mut buf, dest)?;
    buf.extend_from_slice(payload);
    Ok(buf.into())
}

/// Zero-allocation variant: encodes the datagram into a caller-supplied `buf` (cleared first).
/// Use this in hot loops where the buffer can be reused across calls.
pub fn encode_udp_datagram_into(
    dest: &Address,
    payload: &[u8],
    buf: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    buf.clear();
    buf.extend_from_slice(&[0, 0, 0]);
    write_socks5_address(buf, dest)?;
    buf.extend_from_slice(payload);
    Ok(())
}

/// Relay until TCP control closes. Every destination uses shared routing;
/// session-capable outbounds preserve independent, extra and empty replies.
/// Flow/task drop cancels blocked route selection, sends and response reads.
pub async fn relay_socks5_udp(
    mut control: BoxedStream,
    udp: UdpSocket,
    client_ip: std::net::IpAddr,
    inbound_tag: Arc<str>,
    dispatcher: Arc<dyn Dispatcher>,
) -> Result<(), ProxyError> {
    let udp = Arc::new(udp);
    let replies: Arc<dyn UdpReplySink> = Arc::new(SocksReplySink(udp.clone()));
    let mut flows: HashMap<(SocketAddr, Address), Flow> = HashMap::new();
    let mut buffer = vec![0; 65535];
    let mut ctrl = [0; 64];
    let mut expiry = tokio::time::interval(Duration::from_secs(1));
    expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            res = control.read(&mut ctrl) => {
                match res { Ok(0) | Err(_) => break, Ok(_) => {} }
            }
            _ = expiry.tick() => {
                flows.retain(|_, flow| !flow.task.is_finished()
                    && flow.activity.lock().unwrap().elapsed() < FLOW_IDLE);
            }
            res = udp.recv_from(&mut buffer) => {
                let (n, peer) = res?;
                if peer.ip() != client_ip { continue; }
                let (destination, payload) = match parse_udp_datagram(&buffer[..n]) {
                    Ok(packet) => packet,
                    Err(_) => continue,
                };
                let key = (peer, destination.clone());
                flows.retain(|_, flow| !flow.task.is_finished()
                    && flow.activity.lock().unwrap().elapsed() < FLOW_IDLE);
                if !flows.contains_key(&key) {
                    if flows.len() >= MAX_FLOWS { continue; }
                    let (tx, rx) = mpsc::channel(FLOW_QUEUE);
                    let activity = Arc::new(Mutex::new(Instant::now()));
                    let task = tokio::spawn(routed_worker(
                        dispatcher.clone(), Context::new(inbound_tag.clone(), peer),
                        destination, replies.clone(), rx, activity.clone(),
                    ));
                    flows.insert(key.clone(), Flow { packets: tx, task, activity });
                }
                let flow = flows.get(&key).expect("admitted SOCKS UDP flow");
                if flow.packets.try_send(Bytes::copy_from_slice(payload)).is_ok() {
                    *flow.activity.lock().unwrap() = Instant::now();
                }
            }
        }
    }
    Ok(())
}

struct SocksReplySink(Arc<UdpSocket>);

#[async_trait::async_trait]
impl UdpReplySink for SocksReplySink {
    async fn send(
        &self,
        context: &Context,
        destination: &Address,
        payload: Bytes,
    ) -> Result<(), ProxyError> {
        let frame = encode_udp_datagram(destination, &payload)?;
        self.0
            .send_to(&frame, context.source.expect("SOCKS UDP peer"))
            .await?;
        runtime_stats::record_relay_traffic(
            &context.inbound_tag,
            context.user.as_deref(),
            0,
            payload.len() as u64,
        );
        Ok(())
    }
}

#[cfg(test)]
#[path = "socks5_udp_tests.rs"]
mod tests;
