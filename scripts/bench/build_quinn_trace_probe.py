#!/usr/bin/env python3
"""Build an isolated workspace snapshot with pinned Quinn queue/loss/ACK logging."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tomllib


def replace(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise RuntimeError(f'unexpected pinned source: {path}: {old!r}')
    path.write_text(text.replace(old, new))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--packet-threshold', type=int, choices=(3, 8, 16, 32), default=3)
    parser.add_argument('--time-threshold', type=float, choices=(1.125, 1.5, 2.0), default=1.125)
    parser.add_argument('--fragment-spacing-ms', type=int, choices=(0, 1, 2, 5), default=0,
                        help='private pooled TUIC fragment enqueue pacer, shared per connection')
    parser.add_argument('--datagram-queue-bytes', type=int, choices=(0, 1100, 4400), default=0,
                        help='private client DATAGRAM queue cap with pooled send_datagram_wait; zero keeps normal policy')
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--application-reload', action='store_true', help='build the core application reload example using the shared peer fixture')
    parser.add_argument('--pool-associations-per-generation', type=int, choices=(8, 256), default=256,
                        help='private TUIC rollover cap; production remains 256')
    parser.add_argument('--packet-spacing-ms', type=int, choices=(0, 1, 2, 5), default=0,
                        help='private client socket pacer for all encrypted UDP datagrams; disables GSO')
    args = parser.parse_args()
    root = args.output.resolve()
    repo = Path(__file__).resolve().parents[2]
    if root.is_relative_to(repo):
        raise ValueError('diagnostic workspace must be outside the repository')
    target = args.target_dir.resolve() if args.target_dir else root / 'workspace/target'
    if target.is_relative_to(repo):
        raise ValueError('diagnostic target must be outside the repository')
    root.mkdir(parents=True, exist_ok=False)
    workspace = root / 'workspace'
    workspace.mkdir()
    config = tomllib.loads((repo / 'Cargo.toml').read_text())
    ignore = shutil.ignore_patterns('target', 'node_modules', '.git', '__pycache__')
    for member in config['workspace']['members']:
        shutil.copytree(repo / member, workspace / member, ignore=ignore)
    if (repo / 'fingerprints').exists():
        shutil.copytree(repo / 'fingerprints', workspace / 'fingerprints', ignore=ignore)
    for filename in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy2(repo / filename, workspace / filename)
    if args.pool_associations_per_generation != 256:
        replace(workspace / 'crates/blackwire-transport/src/tuic/udp_pool.rs',
                'usage.active_associations >= 256',
                f'usage.active_associations >= {args.pool_associations_per_generation}')
    if args.packet_spacing_ms:
        module = workspace / 'crates/blackwire-transport/src/quic/diagnostic_packet_pacer.rs'
        shutil.copy2(Path(__file__).with_name('quic_packet_pacer.rs'), module)
        quic = workspace / 'crates/blackwire-transport/src/quic.rs'
        replace(quic, 'mod brutal_cc;', 'mod brutal_cc;\nmod diagnostic_packet_pacer;')
        replace(quic, '    Endpoint::new(EndpointConfig::default(), None, socket, runtime)',
                f'''    let socket = diagnostic_packet_pacer::PacketPacer::new(
        runtime.wrap_udp_socket(socket)?, Duration::from_millis({args.packet_spacing_ms}));
    Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, runtime)''')
    if args.fragment_spacing_ms:
        pool = workspace / 'crates/blackwire-transport/src/tuic/udp_pool.rs'
        replace(pool, '    owner: ConnectionOwner,',
                '    owner: ConnectionOwner,\n    fragment_pacer: Mutex<Option<tokio::time::Instant>>,')
        replace(pool, '        Ok(Self {\n            owner,',
                '        Ok(Self {\n            owner,\n            fragment_pacer: Mutex::new(None),')
        replace(pool, '            conn.send_datagram(wire)', f'''            let mut last = self.generation.fragment_pacer.lock().await;
            if let Some(previous) = *last {{
                tokio::time::sleep_until(previous + Duration::from_millis({args.fragment_spacing_ms})).await;
            }}
            conn.send_datagram(wire)''')
        replace(pool, '            record_tuic_udp_event("pool_wire_tx");',
                '            *last = Some(tokio::time::Instant::now());\n            drop(last);\n            record_tuic_udp_event("pool_wire_tx");')
    if args.datagram_queue_bytes:
        pool = workspace / 'crates/blackwire-transport/src/tuic/udp_pool.rs'
        replace(pool, '            conn.send_datagram(wire)',
                '            conn.send_datagram_wait(wire).await')
        replace(workspace / 'crates/blackwire-transport/src/quic.rs',
                '    transport.datagram_send_buffer_size(2 * 1024 * 1024);\n    client_config.transport_config(Arc::new(transport));',
                f'    transport.datagram_send_buffer_size({args.datagram_queue_bytes});\n    client_config.transport_config(Arc::new(transport));')
        if args.fragment_spacing_ms:
            replace(pool, '    async fn server() -> (SocketAddr, mpsc::Receiver<Connection>, PeerOwner) {', r'''
    #[tokio::test]
    async fn diagnostic_cancelled_backpressure_and_pacer_leave_pool_usable() {
        let (address, mut accepted, _owner) = server().await;
        let pool = Pool::new(config(address));
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let session = pool.open(Address::from(peer.local_addr().unwrap())).await.unwrap();
        let _connection = accepted.recv().await.unwrap();
        let conn = &session.generation.owner.conn;
        let packet = TuicUdpPacket {
            assoc_id: session.lease.key().wire_id() as u16,
            pkt_id: 60000,
            addr: session.lease.destination().clone(),
            data: Bytes::from(vec![1; 4096]),
        };
        let wire = encode_udp_fragments(&packet, 1100).unwrap().remove(0);
        // No await yields after filling the queue: the connection driver cannot
        // drain it on this test's current-thread runtime before the next poll.
        for _ in 0..DIAGNOSTIC_QUEUE_BYTES / wire.len() {
            conn.send_datagram_wait(wire.clone()).await.unwrap();
        }
        let mut blocked = Box::pin(conn.send_datagram_wait(wire));
        assert!(futures::poll!(blocked.as_mut()).is_pending());
        drop(blocked);
        let guard = session.generation.fragment_pacer.lock().await;
        let mut paced = Box::pin(session.send(Bytes::from_static(b"cancelled")));
        assert!(futures::poll!(paced.as_mut()).is_pending());
        drop(paced);
        drop(guard);
        timeout(Duration::from_secs(2), session.send(Bytes::from_static(b"after-cancel")))
            .await.unwrap().unwrap();
        let (data, source) = received(&peer).await;
        assert_eq!(data.as_ref(), b"after-cancel");
        peer.send_to(&data, source).await.unwrap();
        assert_eq!(timeout(Duration::from_secs(2), session.recv()).await.unwrap().unwrap().data, data);
    }
    async fn server() -> (SocketAddr, mpsc::Receiver<Connection>, PeerOwner) {'''.replace(
                'DIAGNOSTIC_QUEUE_BYTES', str(args.datagram_queue_bytes)))
    metadata = json.loads(subprocess.check_output(
        ['cargo', 'metadata', '--format-version', '1', '--locked', '--offline'], cwd=repo, text=True))
    package = next(p for p in metadata['packages'] if p['name'] == 'quinn-proto' and p['version'] == '0.11.14')
    source = Path(package['manifest_path']).parent
    quinn = root / 'quinn-proto'
    shutil.copytree(source, quinn)
    if args.packet_threshold != 3:
        replace(quinn / 'src/config/transport.rs', 'packet_threshold: 3,',
                f'packet_threshold: {args.packet_threshold},')
    if args.time_threshold != 1.125:
        replace(quinn / 'src/config/transport.rs', 'time_threshold: 9.0 / 8.0,',
                f'time_threshold: {args.time_threshold},')
    datagrams = quinn / 'src/connection/datagrams.rs'
    with datagrams.open('a') as stream:
        stream.write('''
pub(super) fn trace_frame(stage: &str, data: &[u8], queued: usize) {
    let header: String = data.iter().take(8).map(|byte| format!("{byte:02x}")).collect();
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    eprintln!("BW_QUINN {{\\"stage\\":\\"{}\\",\\"header\\":\\"{}\\",\\"queued_bytes\\":{},\\"time_ns\\":{}}}", stage, header, queued, nanos);
}
pub(super) fn trace_gate(stage: &str, queued: usize, cwnd: u64, in_flight: u64, rtt_us: u128) {
    if queued == 0 { return; }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    eprintln!("BW_QUINN {{\\"stage\\":\\"{}\\",\\"queued_bytes\\":{},\\"cwnd\\":{},\\"in_flight\\":{},\\"rtt_us\\":{},\\"time_ns\\":{}}}", stage, queued, cwnd, in_flight, rtt_us, nanos);
}
pub(super) fn trace_detail(stage: &str, fields: &str) {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    eprintln!("BW_QUINN {{\\"stage\\":\\"{}\\",{},\\"time_ns\\":{}}}", stage, fields, nanos);
}
''')
    replace(datagrams, 'self.conn.datagrams.outgoing.push_back(Datagram { data });',
            'trace_frame("client_queued", &data, self.conn.datagrams.outgoing_total);\n        self.conn.datagrams.outgoing.push_back(Datagram { data });')
    replace(datagrams, 'datagram.encode(true, buf);',
            'trace_frame("client_packed", &datagram.data, self.outgoing_total);\n        datagram.encode(true, buf);')
    connection = quinn / 'src/connection/mod.rs'
    for message, stage in [('blocked by congestion control', 'client_congestion_blocked'), ('blocked by pacing', 'client_pacing_blocked')]:
        old = f'trace!("{message}");'
        new = f'datagrams::trace_gate("{stage}", self.datagrams.outgoing_total, self.path.congestion.window(), self.path.in_flight.bytes, self.path.rtt.get().as_micros());\n                        {old}'
        replace(connection, old, new)
    replace(connection, '        let new_largest = {', r'''        datagrams::trace_detail("client_ack", &format!(
            "\"space\":\"{:?}\",\"largest\":{},\"ack_delay_encoded\":{},\"ranges\":{},\"queued_bytes\":{},\"cwnd\":{}",
            space, ack.largest, ack.delay, ack.iter().count(), self.datagrams.outgoing_total, self.path.congestion.window()));
        let new_largest = {''')
    replace(connection, '            self.path.rtt.update(ack_delay, rtt);', r'''            self.path.rtt.update(ack_delay, rtt);
            datagrams::trace_detail("client_rtt_sample", &format!(
                "\"space\":\"{:?}\",\"largest\":{},\"sample_us\":{},\"ack_delay_us\":{},\"rtt_us\":{},\"conservative_rtt_us\":{}",
                space, ack.largest, rtt.as_micros(), ack_delay.as_micros(), self.path.rtt.get().as_micros(), self.path.rtt.conservative().as_micros()));''')
    replace(connection, '                    lost_packets.push(packet);', r'''                    datagrams::trace_detail("client_packet_lost", &format!(
                        "\"space\":\"{:?}\",\"packet\":{},\"largest_acked\":{},\"gap\":{},\"age_us\":{},\"loss_delay_us\":{},\"time_lost\":{},\"packet_lost\":{},\"due_to_ack\":{},\"ack_eliciting\":{},\"bytes\":{}",
                        pn_space, packet, largest_acked_packet, largest_acked_packet - packet,
                        instant_saturating_sub(now, info.time_sent).as_micros(), loss_delay.as_micros(),
                        info.time_sent <= lost_send_time, largest_acked_packet >= packet + packet_threshold,
                        due_to_ack, info.ack_eliciting, info.size));
                    lost_packets.push(packet);''')
    replace(connection, '                self.path.congestion.on_congestion_event(', r'''                let trace_cwnd_before = self.path.congestion.window();
                self.path.congestion.on_congestion_event(''')
    replace(connection, '                    size_of_lost_packets,\n                );', r'''                    size_of_lost_packets,
                );
                datagrams::trace_detail("client_congestion_event", &format!(
                    "\"space\":\"{:?}\",\"lost_packets\":{},\"lost_bytes\":{},\"persistent\":{},\"cwnd_before\":{},\"cwnd_after\":{},\"queued_bytes\":{}",
                    pn_space, lost_packets.len(), size_of_lost_packets, in_persistent_congestion,
                    trace_cwnd_before, self.path.congestion.window(), self.datagrams.outgoing_total));''')
    with (workspace / 'Cargo.toml').open('a') as stream:
        stream.write(f'\n[patch.crates-io]\nquinn-proto = {{ path = {json.dumps(str(quinn))} }}\n')
    manifest = {'quinn_proto_version': package['version'], 'source': package['source'],
                'crate_revision': json.loads((source / '.cargo_vcs_info.json').read_text()),
                'packet_threshold': args.packet_threshold,
                'time_threshold': args.time_threshold,
                'fragment_spacing_ms': args.fragment_spacing_ms,
                'packet_spacing_ms': args.packet_spacing_ms,
                'pool_associations_per_generation': args.pool_associations_per_generation,
                'datagram_queue_bytes': args.datagram_queue_bytes or 2 * 1024 * 1024,
                'datagram_send_wait': bool(args.datagram_queue_bytes),
                'deadline_includes_send': True,
                'deadline_can_include_admission': True,
                'full_size_recovery_available': True,
                'sustained_loss_recovery_available': True,
                'handler_handover_available': True,
                'application_reload_available': args.application_reload,
                'submission_order_available': True,
                'deadline_rejects_ready_overruns': True,
                'workspace_snapshot': str(workspace)}
    (root / 'sources.json').write_text(json.dumps(manifest, indent=2)+'\n')
    package_name = 'blackwire-core' if args.application_reload else 'blackwire-transport'
    example_name = 'quic_udp_reload_probe' if args.application_reload else 'quic_udp_pool_probe'
    subprocess.run(['cargo', 'build', '--offline', '-p', package_name, '--example',
                    example_name, '--release', '--target-dir', str(target)], cwd=workspace, check=True)
    def versions(path):
        return sorted((p['name'], p['version']) for p in tomllib.loads(path.read_text())['package'])
    manifest['dependency_versions_unchanged'] = versions(workspace / 'Cargo.lock') == versions(repo / 'Cargo.lock')
    if not manifest['dependency_versions_unchanged']:
        raise RuntimeError('isolated patch changed dependency versions')
    (root / 'sources.json').write_text(json.dumps(manifest, indent=2)+'\n')
    shutil.copy2(target / 'release/examples' / example_name, root / 'quic_udp_pool_probe')
    print(root / 'quic_udp_pool_probe')


if __name__ == '__main__':
    main()
