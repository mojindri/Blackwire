//! Local external-peer probe. No TUN routes, remote hosts, or automatic UDP replay.
#![recursion_limit = "256"]
use anyhow::{bail, Context as _, Result};
use blackwire_app::{
    features::{OutboundHandler, UdpOutboundSession},
    Context,
};
use blackwire_common::Address;
use blackwire_transport::{hysteria2, quic, tuic};
use bytes::Bytes;
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, task::JoinSet, time::timeout};

#[path = "quic_udp_pool_probe/diagnostics.rs"]
mod diagnostics;

struct Peer {
    child: Child,
    directory: PathBuf,
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::env::var_os("QUIC_PROBE_KEEP_PEER").is_some() {
            eprintln!("peer files retained: {}", self.directory.display());
        } else {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}
fn sockets() -> Result<HashSet<String>> {
    let result = Command::new("lsof")
        .args([
            "-nP",
            "-a",
            "-p",
            &std::process::id().to_string(),
            "-iUDP",
            "-Fn",
        ])
        .output()?;
    if !result.status.success() && result.status.code() != Some(1) {
        bail!("lsof failed");
    }
    Ok(String::from_utf8(result.stdout)?
        .lines()
        .filter(|line| line.starts_with('n'))
        .map(str::to_owned)
        .collect())
}
fn rss_kib() -> Result<u64> {
    let result = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()?;
    if !result.status.success() {
        bail!("ps failed");
    }
    Ok(String::from_utf8(result.stdout)?.trim().parse()?)
}
fn percentile(samples: &mut [f64], percentile: f64) -> Option<f64> {
    samples.sort_by(f64::total_cmp);
    (!samples.is_empty()).then(|| {
        samples[((samples.len() as f64 * percentile).ceil() as usize)
            .saturating_sub(1)
            .min(samples.len() - 1)]
    })
}
fn reply_timeout() -> Duration {
    let deadline = std::env::var("QUIC_PROBE_REPLY_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1000)
        .clamp(1, 10000);
    Duration::from_millis(deadline)
}
async fn exchange(flow: Arc<dyn UdpOutboundSession>, payload: Bytes) -> (Option<f64>, usize, bool) {
    exchange_with_budget(flow, payload, reply_timeout()).await
}
async fn exchange_with_budget(
    flow: Arc<dyn UdpOutboundSession>,
    payload: Bytes,
    budget: Duration,
) -> (Option<f64>, usize, bool) {
    let start = Instant::now();
    timeline("exchange_start", &payload);
    exchange_from_start(flow, payload, start, budget).await
}
async fn admitted_exchange(
    flow: Arc<dyn UdpOutboundSession>,
    payload: Bytes,
    admission: Arc<tokio::sync::Semaphore>,
    budget: Duration,
    includes_admission: bool,
) -> (Option<f64>, usize, bool) {
    let start = Instant::now();
    timeline("admission_start", &payload);
    if includes_admission {
        timeline("exchange_start", &payload);
    }
    let permit = if includes_admission {
        match tokio::time::timeout_at(
            tokio::time::Instant::from_std(start + budget),
            admission.acquire(),
        )
        .await
        {
            Ok(permit) => permit.expect("probe admission stays open"),
            Err(_) => {
                timeline("admission_timeout", &payload);
                timeline("exchange_timeout_or_error", &payload);
                return (None, 0, false);
            }
        }
    } else {
        admission
            .acquire()
            .await
            .expect("probe admission stays open")
    };
    timeline("admission_acquired", &payload);
    let result = if includes_admission {
        if start.elapsed() >= budget {
            timeline("admission_timeout", &payload);
            timeline("exchange_timeout_or_error", &payload);
            (None, 0, false)
        } else {
            exchange_from_start(flow, payload, start, budget).await
        }
    } else {
        exchange_with_budget(flow, payload, budget).await
    };
    drop(permit);
    result
}
async fn exchange_from_start(
    flow: Arc<dyn UdpOutboundSession>,
    payload: Bytes,
    start: Instant,
    budget: Duration,
) -> (Option<f64>, usize, bool) {
    let deadline = tokio::time::Instant::from_std(start + budget);
    match tokio::time::timeout_at(deadline, flow.send(payload.clone())).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            timeline("send_failed", &payload);
            return (None, 0, true);
        }
        Err(_) => {
            timeline("send_timeout", &payload);
            timeline("exchange_timeout_or_error", &payload);
            return (None, 0, false);
        }
    }
    timeline("send_accepted", &payload);
    if start.elapsed() >= budget {
        timeline("exchange_timeout_or_error", &payload);
        return (None, 0, false);
    }
    let mut stale = 0;
    let result = tokio::time::timeout_at(deadline, async {
        loop {
            match flow.recv().await {
                Ok(reply) if reply.data == payload => {
                    let elapsed = start.elapsed();
                    if elapsed > budget {
                        timeline("late_reply_received", &reply.data);
                        return None;
                    }
                    timeline("reply_received", &reply.data);
                    return Some(elapsed.as_secs_f64() * 1000.0);
                }
                Ok(reply) => {
                    timeline("stale_reply_received", &reply.data);
                    if stale == 0 {
                        eprintln!(
                            "mismatch: sent={} received={}",
                            payload.len(),
                            reply.data.len()
                        );
                    }
                    stale += 1;
                }
                Err(_) => return None,
            }
        }
    })
    .await
    .ok()
    .flatten();
    if result.is_none() {
        timeline("exchange_timeout_or_error", &payload);
    }
    (result, stale, false)
}
fn timeline(stage: &str, payload: &[u8]) {
    if std::env::var_os("QUIC_PROBE_TIMELINE").is_none() {
        return;
    }
    let tag: String = payload
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("probe clock is after epoch")
        .as_nanos();
    eprintln!(
        "BW_CLIENT {}",
        json!({"stage":stage,"tag":tag,"bytes":payload.len(),"time_ns":nanos})
    );
}
async fn relay_control(command: &[u8]) -> Result<()> {
    if let Ok(address) = std::env::var("QUIC_PROBE_CONTROL_ADDR") {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(address).await?;
        socket.send(command).await?;
        let mut ack = [0; 16];
        let count = timeout(Duration::from_secs(1), socket.recv(&mut ack)).await??;
        if &ack[..count] != command {
            bail!("invalid relay acknowledgement");
        }
    }
    Ok(())
}
fn recovery_payload(index: usize, round: usize, full_size: bool) -> Bytes {
    if !full_size {
        return Bytes::from(format!("recovery-{index}"));
    }
    let mut payload: Vec<u8> = (0..4096).map(|n| (n % 251) as u8).collect();
    // Reserve a namespace outside the measured flow indices, including round ID.
    payload[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    payload[4..8].copy_from_slice(&(((round as u32) << 16) | index as u32).to_be_bytes());
    Bytes::from(payload)
}

fn submission_indices(flows: usize, round: usize, order: &str) -> Vec<usize> {
    match order {
        "reverse" => (0..flows).rev().collect(),
        // Spread the first position across the flow set over the measured rounds.
        "rotate" => (0..flows)
            .map(|index| (index + round * (flows / 8).max(1)) % flows)
            .collect(),
        _ => (0..flows).collect(),
    }
}
/// Example-only bridge: the core probe supplies real application reload handles.
#[async_trait::async_trait]
pub trait ReloadDriver: Send + Sync {
    async fn initialize(&self, server: std::net::SocketAddr) -> Result<Arc<dyn OutboundHandler>>;
    async fn reload(&self, destination: &Address) -> Result<Arc<dyn UdpOutboundSession>>;
    fn snapshot(&self) -> serde_json::Value;
    fn finish(&self);
}

#[tokio::main]
#[allow(dead_code)]
pub async fn main() -> Result<()> {
    run(None).await
}

pub async fn run(reload_driver: Option<Arc<dyn ReloadDriver>>) -> Result<()> {
    let counters = diagnostics::Counters::default();
    if std::env::var_os("QUIC_PROBE_DIAGNOSTICS").is_some() {
        metrics::set_global_recorder(counters.clone())
            .map_err(|_| anyhow::anyhow!("probe recorder already installed"))?;
    }
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 6 {
        bail!("usage: quic_udp_pool_probe <tuic|hysteria2> <dedicated|pooled> <flows> <rounds> <payload-bytes>; SING_BOX_BIN overrides sing-box");
    }
    let protocol = &args[1];
    let pooled = match args[2].as_str() {
        "pooled" => true,
        "dedicated" => false,
        _ => bail!("invalid mode"),
    };
    if !matches!(protocol.as_str(), "tuic" | "hysteria2") {
        bail!("invalid protocol");
    }
    let flows: usize = args[3].parse()?;
    let rounds: usize = args[4].parse()?;
    let size: usize = args[5].parse()?;
    if !(2..=256).contains(&flows) || rounds == 0 || rounds > 1000 || size > 65507 {
        bail!("invalid limits (2..256 flows, 1..1000 rounds, 0..65507 bytes)");
    }
    // Diagnostic offered-load control only: every flow still sends every round.
    let max_in_flight = match std::env::var("QUIC_PROBE_MAX_IN_FLIGHT") {
        Ok(value) => value.parse::<usize>()?,
        Err(_) => flows,
    };
    if max_in_flight == 0 || max_in_flight > flows {
        bail!("QUIC_PROBE_MAX_IN_FLIGHT must be between 1 and the flow count");
    }
    let traffic_admission = Arc::new(tokio::sync::Semaphore::new(max_in_flight));
    let deadline_includes_admission =
        std::env::var("QUIC_PROBE_ADMISSION_DEADLINE").as_deref() == Ok("1");
    let sustained_loss = std::env::var("QUIC_PROBE_SUSTAINED_LOSS").as_deref() == Ok("1");
    let full_size_recovery = std::env::var("QUIC_PROBE_FULL_SIZE_RECOVERY").as_deref() == Ok("1");
    let handover = std::env::var("QUIC_PROBE_HANDLER_HANDOVER").as_deref() == Ok("1");
    let application_reload = std::env::var("QUIC_PROBE_APPLICATION_RELOAD").as_deref() == Ok("1");
    if application_reload && (!handover || reload_driver.is_none()) {
        bail!("application reload requires the core probe and handler-handover mode");
    }
    let submission_order =
        std::env::var("QUIC_PROBE_SUBMISSION_ORDER").unwrap_or_else(|_| "forward".into());
    if !matches!(submission_order.as_str(), "forward" | "reverse" | "rotate") {
        bail!("invalid submission order");
    }
    if handover && (protocol != "tuic" || !pooled || !flows.is_multiple_of(2)) {
        bail!("handler handover requires pooled TUIC and an even flow count");
    }
    let recovery_rounds: usize = std::env::var("QUIC_PROBE_RECOVERY_ROUNDS")
        .unwrap_or_else(|_| "1".into())
        .parse()?;
    if !(1..=8).contains(&recovery_rounds) {
        bail!("recovery rounds must be between 1 and 8");
    }
    let executable = std::env::var("SING_BOX_BIN").unwrap_or_else(|_| "sing-box".into());
    let peer_congestion =
        std::env::var("QUIC_PROBE_PEER_CONGESTION").unwrap_or_else(|_| "cubic".into());
    if !matches!(peer_congestion.as_str(), "cubic" | "new_reno" | "bbr") {
        bail!("unsupported probe peer congestion algorithm");
    }
    let version = Command::new(&executable)
        .arg("version")
        .output()
        .context("sing-box unavailable")?;
    if !version.status.success() {
        bail!("sing-box version failed");
    }
    let version = String::from_utf8(version.stdout)?
        .lines()
        .next()
        .unwrap_or("unknown")
        .to_owned();
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let destination = Address::from(echo.local_addr()?);
    let upstreams = Arc::new(Mutex::new(HashMap::new()));
    let observed = Arc::clone(&upstreams);
    let upstream_packets = Arc::new(Mutex::new(HashSet::new()));
    let packet_observer = Arc::clone(&upstream_packets);
    let echo_task = tokio::spawn(async move {
        let mut raw = [0; 65535];
        while let Ok((n, source)) = echo.recv_from(&mut raw).await {
            if n == size && n >= 8 {
                let index = u32::from_be_bytes(raw[..4].try_into().unwrap());
                let round = u32::from_be_bytes(raw[4..8].try_into().unwrap());
                if (index as usize) < flows && (round as usize) < rounds {
                    packet_observer.lock().unwrap().insert((index, round));
                }
            }
            if let Some(index) = std::str::from_utf8(&raw[..n])
                .ok()
                .and_then(|value| value.strip_prefix("warmup-"))
                .and_then(|value| value.parse::<usize>().ok())
            {
                observed.lock().unwrap().insert(index, source);
            }
            if let Err(error) = echo.send_to(&raw[..n], source).await {
                eprintln!("echo send failed ({n} bytes): {error}");
            }
        }
    });
    let reserve = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let mut server = reserve.local_addr()?;
    drop(reserve);
    if let Ok(port) = std::env::var("QUIC_PROBE_PEER_PORT") {
        server.set_port(port.parse()?);
    }
    let directory =
        std::env::temp_dir().join(format!("blackwire-quic-probe-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&directory)?;
    let (cert, key) = quic::dev_self_signed()?;
    fs::write(directory.join("cert.pem"), cert)?;
    fs::write(directory.join("key.pem"), key)?;
    let mut inbound = json!({"type":protocol,"tag":"peer","listen":"127.0.0.1","listen_port":server.port(),
        "tls":{"enabled":true,"alpn":["h3"],"certificate_path":directory.join("cert.pem"),"key_path":directory.join("key.pem")}});
    inbound["users"] = if protocol == "tuic" {
        json!([{"uuid":"00000000-0000-0000-0000-000000000001","password":"probe-secret"}])
    } else {
        json!([{"password":"probe-secret"}])
    };
    if protocol == "tuic" {
        inbound["congestion_control"] = json!(peer_congestion);
    }
    fs::write(
        directory.join("peer.json"),
        serde_json::to_vec(
            &json!({"log":{"level":"error"},"inbounds":[inbound],"outbounds":[{"type":"direct","tag":"direct"}]}),
        )?,
    )?;
    let checked = Command::new(&executable)
        .args(["check", "-c"])
        .arg(directory.join("peer.json"))
        .output()?;
    if !checked.status.success() {
        bail!(
            "sing-box config: {}",
            String::from_utf8_lossy(&checked.stderr)
        );
    }
    let log = fs::File::create(directory.join("peer.log"))?;
    let child = Command::new(&executable)
        .args(["run", "-c"])
        .arg(directory.join("peer.json"))
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .spawn()?;
    let mut peer = Peer { child, directory };
    tokio::time::sleep(Duration::from_millis(200)).await;
    if let Some(exit) = peer.child.try_wait()? {
        bail!("sing-box exited: {exit}");
    }
    if let Ok(address) = std::env::var("QUIC_PROBE_SERVER_ADDR") {
        server = address.parse()?;
    }
    let tuic_pool_limit = std::env::var("QUIC_PROBE_TUIC_POOL_LIMIT")
        .ok()
        .map(|value| value.parse::<std::num::NonZeroUsize>())
        .transpose()?;
    let make_handler = |server| -> Arc<dyn OutboundHandler> {
        if protocol == "tuic" {
            let cfg = tuic::TuicClientConfig {
                server,
                server_name: "localhost".into(),
                uuid: uuid::Uuid::from_u128(1),
                password: "probe-secret".into(),
                skip_cert_verify: true,
                endpoint_shards: 1,
                socket: quic::QuicSocketConfig::default(),
                enable_udp: true,
            };
            if pooled && std::env::var_os("QUIC_PROBE_TUIC_STREAM_RELAY").is_some() {
                tuic::TuicOutboundHandler::new_with_udp_stream_pool(
                    cfg,
                    "probe".into(),
                    tuic_pool_limit,
                )
            } else if let Some(limit) = tuic_pool_limit.filter(|_| pooled) {
                tuic::TuicOutboundHandler::new_with_bounded_udp_pool(cfg, "probe".into(), limit)
            } else if pooled {
                tuic::TuicOutboundHandler::new_with_udp_pool(cfg, "probe".into())
            } else {
                tuic::TuicOutboundHandler::new(cfg, "probe".into())
            }
        } else {
            let cfg = hysteria2::Hysteria2ClientConfig {
                server,
                server_name: "localhost".into(),
                password: "probe-secret".into(),
                skip_cert_verify: true,
                up_mbps: 100,
                down_mbps: 100,
                congestion: quic::CongestionConfig::default(),
                endpoint_shards: 1,
                socket: quic::QuicSocketConfig::default(),
                datagram_enabled: true,
                fec: hysteria2::FecPolicy::default(),
                datagram_policy: hysteria2::DatagramPolicy::default(),
            };
            if pooled {
                hysteria2::Hysteria2OutboundHandler::new_with_udp_pool(cfg, "probe".into())
            } else {
                hysteria2::Hysteria2OutboundHandler::new(cfg, "probe".into())
            }
        }
    };
    let mut handler = if application_reload {
        reload_driver.as_ref().unwrap().initialize(server).await?
    } else {
        make_handler(server)
    };
    // Constructor TCP endpoints/prewarm and echo are excluded from UDP-flow deltas.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before_sockets = sockets()?;
    let before_rss = rss_kib()?;
    let setup = Instant::now();
    let mut opened = JoinSet::new();
    let initial_flows = if handover { flows / 2 } else { flows };
    for _ in 0..initial_flows {
        let handler = Arc::clone(&handler);
        let dest = destination.clone();
        opened.spawn(async move { handler.open_udp_session(&Context::default(), &dest).await });
    }
    let mut sessions = Vec::new();
    while let Some(flow) = opened.join_next().await {
        sessions.push(flow??.context("native UDP session unavailable")?);
    }
    let open_ms = setup.elapsed().as_secs_f64() * 1000.0;
    let after_rss = rss_kib()?;
    let mut warmup_failures = 0;
    for (index, flow) in sessions.iter().enumerate() {
        let payload = Bytes::from(format!("warmup-{index}"));
        if exchange(Arc::clone(flow), payload).await.0.is_none() {
            warmup_failures += 1;
        }
    }
    let mut cancelled_setup_released = None;
    let mut handover_old_lease_ok = None;
    let mut pinned_route_after_reload_ok = None;
    if handover {
        // Confirm setup is pending by receiving its Initial at a blackhole,
        // then cancel the future and verify that its actual endpoint is released.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await?;
        let cancelled_handler = make_handler(blackhole.local_addr()?);
        let context = Context::default();
        let mut pending = Box::pin(cancelled_handler.open_udp_session(&context, &destination));
        let mut buffer = [0; 2048];
        let (_, source) = timeout(Duration::from_secs(2), async {
            tokio::select! {
                result = pending.as_mut() => bail!("blackhole setup completed unexpectedly: {}", result.is_ok()),
                packet = blackhole.recv_from(&mut buffer) => Ok(packet?),
            }
        }).await??;
        drop(pending);
        drop(cancelled_handler);
        cancelled_setup_released = Some(
            timeout(Duration::from_secs(6), async {
                loop {
                    if let Ok(socket) = std::net::UdpSocket::bind(source) {
                        drop(socket);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok(),
        );
        drop(blackhole);
        // Existing leases own their generations after the old handler is dropped.
        if application_reload {
            // Replace one old lease with the route prepared before reload so
            // this extra diagnostic association does not create an idle generation.
            drop(sessions.pop());
            let pinned = reload_driver.as_ref().unwrap().reload(&destination).await?;
            pinned_route_after_reload_ok = Some(
                exchange(Arc::clone(&pinned), recovery_payload(0, 6, true))
                    .await
                    .0
                    .is_some(),
            );
            if exchange(
                Arc::clone(&pinned),
                Bytes::from(format!("warmup-{}", initial_flows - 1)),
            )
            .await
            .0
            .is_none()
            {
                warmup_failures += 1;
            }
            sessions.push(pinned);
        } else {
            drop(handler);
            handler = make_handler(server);
        }
        handover_old_lease_ok = Some(
            exchange(Arc::clone(&sessions[0]), recovery_payload(0, 7, true))
                .await
                .0
                .is_some(),
        );
        for index in initial_flows..flows {
            let flow = handler
                .open_udp_session(&Context::default(), &destination)
                .await?
                .context("replacement UDP session unavailable")?;
            if exchange(Arc::clone(&flow), Bytes::from(format!("warmup-{index}")))
                .await
                .0
                .is_none()
            {
                warmup_failures += 1;
            }
            sessions.push(flow);
        }
    }
    let new_sockets = sockets()?.difference(&before_sockets).count();
    let setup_to_echo_ms = setup.elapsed().as_secs_f64() * 1000.0;
    // The relay delays setup too, but enables packet loss only for measured traffic.
    relay_control(b"arm").await?;
    let traffic_started = Instant::now();
    let mut latencies = Vec::new();
    let mut measured_received_by_flow = vec![0usize; flows];
    let mut measured_received_by_round_and_flow = vec![vec![0usize; flows]; rounds];
    let mut failed = 0;
    let mut send_errors = 0;
    let mut stale = 0;
    for (round, received_in_round) in measured_received_by_round_and_flow.iter_mut().enumerate() {
        let mut work = JoinSet::new();
        for index in submission_indices(flows, round, &submission_order) {
            let flow = &sessions[index];
            let mut payload: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
            if payload.len() >= 8 {
                payload[..4].copy_from_slice(&(index as u32).to_be_bytes());
                payload[4..8].copy_from_slice(&(round as u32).to_be_bytes());
            }
            let admission = Arc::clone(&traffic_admission);
            let flow = Arc::clone(flow);
            work.spawn(async move {
                let result = admitted_exchange(
                    flow,
                    Bytes::from(payload),
                    admission,
                    reply_timeout(),
                    deadline_includes_admission,
                )
                .await;
                (index, result)
            });
        }
        while let Some(result) = work.join_next().await {
            let (index, (latency, mismatches, send_error)) = result?;
            stale += mismatches;
            send_errors += usize::from(send_error);
            if let Some(latency) = latency {
                latencies.push(latency);
                measured_received_by_flow[index] += 1;
                received_in_round[index] += 1;
            } else {
                failed += 1;
            }
        }
    }
    let traffic_ms = traffic_started.elapsed().as_secs_f64() * 1000.0;
    relay_control(if sustained_loss {
        b"recovery"
    } else {
        b"disarm"
    })
    .await?;
    let mut recovery_failures = 0;
    let mut recovery_round_received = Vec::new();
    if std::env::var_os("QUIC_PROBE_CONTROL_ADDR").is_some() {
        for round in 0..recovery_rounds {
            let mut recovery = JoinSet::new();
            for (index, flow) in sessions.iter().enumerate() {
                recovery.spawn(exchange(
                    Arc::clone(flow),
                    recovery_payload(index, round, full_size_recovery),
                ));
            }
            let mut received = 0;
            while let Some(result) = recovery.join_next().await {
                if result?.0.is_none() {
                    recovery_failures += 1;
                } else {
                    received += 1;
                }
            }
            recovery_round_received.push(received);
        }
    }
    let mut post_loss_recovery_failures = 0;
    if sustained_loss {
        relay_control(b"settle").await?;
        let mut recovery = JoinSet::new();
        for (index, flow) in sessions.iter().enumerate() {
            recovery.spawn(exchange(
                Arc::clone(flow),
                recovery_payload(index, recovery_rounds, full_size_recovery),
            ));
        }
        while let Some(result) = recovery.join_next().await {
            if result?.0.is_none() {
                post_loss_recovery_failures += 1;
            }
        }
    }
    let rss_after_traffic = rss_kib()?;
    let live_sockets = sockets()?;
    // Dropping one association must leave another flow usable on the shared connection.
    drop(sessions.remove(0));
    let remote_dissociate_ok = if protocol == "tuic" {
        let address = upstreams.lock().unwrap().get(&0).copied();
        if let Some(address) = address {
            timeout(Duration::from_secs(2), async {
                loop {
                    if std::net::UdpSocket::bind(address).is_ok() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok()
        } else {
            false
        }
    } else {
        true
    };
    let survivor = exchange(
        Arc::clone(sessions.last().unwrap()),
        Bytes::from_static(b"survivor"),
    )
    .await
    .0
    .is_some();
    drop(sessions);
    drop(handler);
    let application_reload_evidence = reload_driver.as_ref().map(|driver| driver.snapshot());
    if let Some(driver) = &reload_driver {
        driver.finish();
    }
    let close_started = Instant::now();
    let released = timeout(Duration::from_secs(6), async {
        loop {
            let current = sockets()?;
            if live_sockets
                .difference(&before_sockets)
                .all(|socket| !current.contains(socket))
            {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let cleanup_ok = matches!(released, Ok(Ok(())));
    let cleanup_ms = close_started.elapsed().as_secs_f64() * 1000.0;
    echo_task.abort();
    println!(
        "{}",
        json!({"peer":version,"protocol":protocol,"mode":args[2],"flows":flows,"rounds":rounds,"payload_bytes":size,
        "flow_open_ms":open_ms,"setup_to_all_warmup_echoes_ms":setup_to_echo_ms,"new_udp_sockets":new_sockets,
        "rss_before_kib":before_rss,"rss_after_open_kib":after_rss,"rss_delta_kib":after_rss.saturating_sub(before_rss),
        "warmup_failures":warmup_failures,"sent":flows*rounds,"received":latencies.len(),"failed":failed,"send_errors":send_errors,"stale_or_mismatched":stale,
        "traffic_ms":traffic_ms,"rss_after_traffic_kib":rss_after_traffic,
        "network_profile":std::env::var("QUIC_PROBE_NETWORK").unwrap_or_else(|_| "direct".into()),
        "recovery_failures":recovery_failures,
        "recovery_sent":flows*recovery_round_received.len(),
        "recovery_round_received":recovery_round_received,
        "recovery_payload_bytes":if full_size_recovery { Some(4096) } else { None },
        "sustained_loss":sustained_loss,
        "post_loss_recovery_sent":if sustained_loss { flows } else { 0 },
        "post_loss_recovery_failures":post_loss_recovery_failures,
        "max_in_flight":max_in_flight,
        "peer_congestion":if protocol == "tuic" { Some(peer_congestion) } else { None },
        "upstream_unique_packets_observed":upstream_packets.lock().unwrap().len(),
        "diagnostic_counters":counters.snapshot(),
        "reply_timeout_ms":reply_timeout().as_millis(),
        "deadline_includes_send":true,
        "deadline_includes_admission":deadline_includes_admission,
        "handler_handover":handover,
        "application_reload":application_reload,
        "application_reload_evidence":application_reload_evidence,
        "pinned_route_after_reload_ok":pinned_route_after_reload_ok,
        "submission_order":submission_order,
        "measured_received_by_flow":measured_received_by_flow,
        "measured_received_by_round_and_flow":measured_received_by_round_and_flow,
        "old_handler_measured_flows":if handover { initial_flows } else { 0 },
        "replacement_handler_measured_flows":if handover { flows-initial_flows } else { 0 },
        "cancelled_setup_released":cancelled_setup_released,
        "handover_old_lease_ok":handover_old_lease_ok,
        "latency_p50_ms":percentile(&mut latencies,0.5),"latency_p95_ms":percentile(&mut latencies,0.95),"latency_p99_ms":percentile(&mut latencies,0.99),
        "survivor_ok":survivor,"remote_tuic_socket_released":if protocol == "tuic" { Some(remote_dissociate_ok) } else { None },"udp_flow_sockets_released":cleanup_ok,"cleanup_ms":cleanup_ms})
    );
    if !cleanup_ok
        || cancelled_setup_released == Some(false)
        || handover_old_lease_ok == Some(false)
        || pinned_route_after_reload_ok == Some(false)
        || !survivor
        || (pooled && !remote_dissociate_ok)
        || warmup_failures != 0
        || recovery_failures != 0
        || post_loss_recovery_failures != 0
        || send_errors != 0
        || latencies.is_empty()
        || (failed != 0
            && !(std::env::var_os("QUIC_PROBE_ALLOW_LOSS").is_some()
                && std::env::var_os("QUIC_PROBE_CONTROL_ADDR").is_some()))
    {
        bail!("probe recorded failures");
    }
    Ok(())
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[test]
    fn rotated_submissions_balance_first_admission_positions_across_cohorts() {
        let mut first = [0; 32];
        let mut ranks = [0; 2];
        for round in 0..8 {
            let order = submission_indices(32, round, "rotate");
            assert_eq!(order.iter().copied().collect::<HashSet<_>>().len(), 32);
            for (rank, index) in order.into_iter().enumerate() {
                ranks[index / 16] += rank;
                if rank < 4 {
                    first[index] += 1;
                }
            }
        }
        assert!(first.into_iter().all(|count| count == 1));
        assert_eq!(ranks[0], ranks[1]);
        assert_eq!(
            submission_indices(32, 0, "reverse"),
            (0..32).rev().collect::<Vec<_>>()
        );
    }
    use blackwire_app::features::UdpOutboundResponse;

    struct SlowFlow {
        send_delay: Duration,
        receive_delay: Duration,
    }
    struct NonYieldingSend;
    struct NeverSent;
    #[async_trait::async_trait]
    impl UdpOutboundSession for NeverSent {
        async fn send(&self, _: Bytes) -> Result<(), blackwire_common::ProxyError> {
            panic!("expired admission must not send")
        }
        async fn recv(&self) -> Result<UdpOutboundResponse, blackwire_common::ProxyError> {
            panic!("expired admission must not receive")
        }
    }
    #[tokio::test]
    async fn expired_admission_cancels_wait_without_consuming_a_permit() {
        let admission = Arc::new(tokio::sync::Semaphore::new(1));
        let held = Arc::clone(&admission).acquire_owned().await.unwrap();
        assert_eq!(
            admitted_exchange(
                Arc::new(NeverSent),
                Bytes::from_static(b"deadline"),
                Arc::clone(&admission),
                Duration::from_millis(10),
                true,
            )
            .await,
            (None, 0, false)
        );
        drop(held);
        let result = admitted_exchange(
            Arc::new(SlowFlow {
                send_delay: Duration::ZERO,
                receive_delay: Duration::ZERO,
            }),
            Bytes::from_static(b"deadline"),
            Arc::clone(&admission),
            Duration::from_millis(100),
            true,
        )
        .await;
        assert!(result.0.is_some());
        assert_eq!(admission.available_permits(), 1);
    }
    #[tokio::test]
    async fn admission_send_and_receive_share_one_budget() {
        let admission = Arc::new(tokio::sync::Semaphore::new(1));
        let held = Arc::clone(&admission).acquire_owned().await.unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(held);
        });
        let result = admitted_exchange(
            Arc::new(SlowFlow {
                send_delay: Duration::from_millis(20),
                receive_delay: Duration::from_millis(20),
            }),
            Bytes::from_static(b"deadline"),
            Arc::clone(&admission),
            Duration::from_millis(60),
            true,
        )
        .await;
        assert_eq!(result, (None, 0, false));
        assert_eq!(admission.available_permits(), 1);
    }
    #[async_trait::async_trait]
    impl UdpOutboundSession for NonYieldingSend {
        async fn send(&self, _: Bytes) -> Result<(), blackwire_common::ProxyError> {
            std::thread::sleep(Duration::from_millis(20));
            Ok(())
        }
        async fn recv(&self) -> Result<UdpOutboundResponse, blackwire_common::ProxyError> {
            panic!("an over-budget send must not enter receive")
        }
    }
    #[tokio::test]
    async fn ready_send_that_overruns_budget_is_rejected() {
        let result = exchange_with_budget(
            Arc::new(NonYieldingSend),
            Bytes::from_static(b"deadline"),
            Duration::from_millis(5),
        )
        .await;
        assert_eq!(result, (None, 0, false));
    }
    #[async_trait::async_trait]
    impl UdpOutboundSession for SlowFlow {
        async fn send(&self, _: Bytes) -> Result<(), blackwire_common::ProxyError> {
            tokio::time::sleep(self.send_delay).await;
            Ok(())
        }
        async fn recv(&self) -> Result<UdpOutboundResponse, blackwire_common::ProxyError> {
            tokio::time::sleep(self.receive_delay).await;
            Ok(UdpOutboundResponse {
                source: Address::from("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap()),
                data: Bytes::from_static(b"deadline"),
            })
        }
    }
    #[tokio::test]
    async fn paced_send_and_receive_share_one_budget() {
        let flow = Arc::new(SlowFlow {
            send_delay: Duration::from_millis(40),
            receive_delay: Duration::from_millis(40),
        });
        let result = exchange_with_budget(
            flow,
            Bytes::from_static(b"deadline"),
            Duration::from_millis(60),
        )
        .await;
        assert_eq!(result, (None, 0, false));
    }
    #[tokio::test]
    async fn stalled_send_expires_before_receive() {
        let flow = Arc::new(SlowFlow {
            send_delay: Duration::from_secs(30),
            receive_delay: Duration::ZERO,
        });
        let result = exchange_with_budget(
            flow,
            Bytes::from_static(b"deadline"),
            Duration::from_millis(10),
        )
        .await;
        assert_eq!(result, (None, 0, false));
    }
}
