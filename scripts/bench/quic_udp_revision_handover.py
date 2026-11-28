#!/usr/bin/env python3
"""Disposable MySQL + real CLI revision handover with loopback TUIC loss.

Build blackwire first. Never points at an existing database; owns its container.
This is a correctness fixture, not a throughput benchmark or WAN/TUN certification.
"""
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import time
import uuid

from quic_udp_impairment import Relay, Front

USER = '00000000-0000-0000-0000-000000000001'


def port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


async def command(*args, env=None):
    proc = await asyncio.create_subprocess_exec(*map(str, args), env=env,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), 60)
    except BaseException:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        raise
    if proc.returncode:
        raise RuntimeError(f'{args[0]} exited {proc.returncode}: {err.decode()} {out.decode()}')
    return out.decode().strip()


class RetirementRelay(Relay):
    """Example-only targeted encrypted losses, in addition to periodic loss."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.retirement_drops = set()
        self.backend_sources = {}

    def target_retirement(self, sources):
        if not self.armed:
            raise ValueError('targeted retirement loss requires an armed relay')
        self.backend_sources = {self.clients[source]: source for source in sources}
        self.retirement_drops = {(source, direction) for source in sources for direction in ('up', 'down')}

    def forward(self, data, direction, transport, destination=None):
        source = self.backend_sources.get(transport) if direction == 'up' else destination
        key = (source, direction)
        if self.armed and key in self.retirement_drops:
            self.retirement_drops.remove(key)
            self.stats[f'{direction}_packets'] += 1
            self.stats[f'{direction}_dropped'] += 1
            self.counts[direction] += 1
            self.record(dict(stage='relay_drop', direction=direction,
                ordinal=self.stats[f'{direction}_packets'], hash=hashlib.sha256(data).hexdigest(),
                source=source, forced_retirement=True, phase=self.phase, time_ns=time.time_ns()))
            return
        super().forward(data, direction, transport, destination)


def udp_ports(raw, pid):
    """Parse numeric local UDP ports for one owned process from lsof -Fpcn."""
    current, ports = None, set()
    for line in raw.splitlines():
        if line.startswith('p'):
            current = int(line[1:])
        elif line.startswith('n') and current == pid:
            address = line[1:].split('->', 1)[0]
            if ':' not in address:
                raise ValueError(f'unparseable UDP endpoint: {address}')
            ports.add(int(address.rsplit(':', 1)[1]))
    return ports


async def probe_released(sources, timeout=5):
    released, pending = set(), set(sources)
    end = asyncio.get_running_loop().time() + timeout
    while pending and asyncio.get_running_loop().time() < end:
        for source in list(pending):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind(source)
                released.add(source)
                pending.remove(source)
            except OSError:
                pass
            finally:
                sock.close()
        if pending:
            await asyncio.sleep(.05)
    return sorted(released), sorted(pending)


class Echo(asyncio.DatagramProtocol):
    def __init__(self):
        self.receipts = {}
        self.held = {}
        self.hold = set()
        self.sources = set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, source):
        self.sources.add(source)
        self.receipts[data[:8]] = (time.time_ns(), source)
        if data[:8] in self.hold:
            self.held[data[:8]] = (data, source)
        else:
            self.transport.sendto(data, source)

    def release(self, key):
        data, source = self.held.pop(key)
        self.hold.remove(key)
        self.transport.sendto(data, source)


class Flow:
    @classmethod
    async def open(cls, inbound, echo):
        self = cls()
        self.reader, self.writer = await asyncio.open_connection('127.0.0.1', inbound)
        # VLESS version, UUID, no addons, UDP command, destination port, IPv4.
        self.writer.write(b'\0' + uuid.UUID(USER).bytes + b'\0\2' +
                          struct.pack('!H', echo) + b'\1\x7f\0\0\1')
        await self.writer.drain()
        self.header = True
        return self

    async def send(self, data):
        self.writer.write(struct.pack('!H', len(data)) + data)
        await self.writer.drain()

    async def receive(self):
        if self.header:
            version, length = await self.reader.readexactly(2)
            assert version == 0
            await self.reader.readexactly(length)
            self.header = False
        size = struct.unpack('!H', await self.reader.readexactly(2))[0]
        return await self.reader.readexactly(size)

    async def exchange(self, data, timeout=5):
        await self.send(data)
        async def matching():
            while True:
                reply = await self.receive()
                if reply == data:
                    return reply
        return await asyncio.wait_for(matching(), timeout)

    async def close(self):
        self.writer.close()
        await self.writer.wait_closed()


def payload(flow, sequence):
    return struct.pack('!II', flow, sequence) + bytes([flow % 251]) * 4088


async def until(predicate, timeout=15):
    end = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() >= end:
            raise TimeoutError('fixture condition did not become true')
        await asyncio.sleep(.02)


async def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    binary, peer_binary = args.blackwire.resolve(), args.peer.resolve()
    container = 'blackwire-revision-' + uuid.uuid4().hex[:12]
    processes, files, flows, workers = [], [], [], []
    transports = []
    relay = None
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(('127.0.0.1', 0))
    blocker.listen()
    mysql_port, peer_port, front_port = port(), port(socket.SOCK_DGRAM), port(socket.SOCK_DGRAM)
    a_port, b_port = port(), port()
    result = {'checks': [], 'phases': [], 'traffic': {'sent': 0, 'received': 0, 'missed': 0}, 'fresh_timeouts': [], 'held_timeouts': [], 'setup_timeouts': [],
              'fixture': 'real CLI + disposable MySQL + external TUIC peer', 'success': False, 'drop_every': args.drop_every, 'retire_under_loss': args.retire_under_loss, 'force_retirement_drops': args.force_retirement_drops}
    env = dict(os.environ, BLACKWIRE_DATABASE_URL=f'mysql://root@127.0.0.1:{mysql_port}/blackwire',
               BLACKWIRE_INSTANCE_ID=container, RUST_LOG='debug')

    async def mysql(sql):
        return await command('docker', 'exec', container, 'mysql', '-N', '-B', '-uroot',
                             '--protocol=TCP', '-h127.0.0.1', '-P3306', 'blackwire', '-e', sql)

    async def state():
        raw = await mysql("SELECT desired_revision, COALESCE(active_revision,0), activation_state, COALESCE(last_error,'') FROM configuration_state WHERE singleton_id=1")
        desired, active, status, *error = raw.split('\t')
        return {'desired': int(desired), 'active': int(active), 'status': status,
                'error': '\t'.join(error)}

    async def wait_state(status, revision):
        end = asyncio.get_running_loop().time() + 15
        while True:
            current = await state()
            if current['status'] == status and current['desired'] == revision:
                return current
            if asyncio.get_running_loop().time() > end:
                raise TimeoutError(f'revision {revision} did not reach {status}: {current}')
            await asyncio.sleep(.1)

    async def spawn(argv, name, child_env=None):
        log = (output / name).open('w')
        files.append(log)
        process = await asyncio.create_subprocess_exec(*map(str, argv), env=child_env,
            stdout=log, stderr=asyncio.subprocess.STDOUT)
        processes.append(process)
        return process

    try:
        await command('docker', 'run', '-d', '--rm', '--name', container,
            '-p', f'127.0.0.1:{mysql_port}:3306', '-e', 'MYSQL_ALLOW_EMPTY_PASSWORD=yes',
            '-e', 'MYSQL_ROOT_HOST=%', '-e', 'MYSQL_DATABASE=blackwire', 'mysql:8.4')
        for _ in range(60):
            try:
                await mysql('SELECT 1')
                break
            except RuntimeError:
                await asyncio.sleep(.5)
        else:
            raise TimeoutError('MySQL startup')
        await command(binary, 'db', 'init', env=env)
        await command('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
            '-keyout', output / 'key.pem', '-out', output / 'cert.pem', '-days', '1', '-subj', '/CN=localhost')
        peer_config = {'log': {'level': 'error'}, 'inbounds': [{'type': 'tuic', 'tag': 'peer',
            'listen': '127.0.0.1', 'listen_port': peer_port,
            'users': [{'uuid': USER, 'password': 'probe-secret'}], 'congestion_control': 'cubic',
            'tls': {'enabled': True, 'alpn': ['h3'], 'certificate_path': str(output / 'cert.pem'),
                    'key_path': str(output / 'key.pem')}}], 'outbounds': [{'type': 'direct'}]}
        (output / 'peer.json').write_text(json.dumps(peer_config))
        await command(peer_binary, 'check', '-c', output / 'peer.json')
        result['peer_version'] = await command(peer_binary, 'version')
        peer = await spawn([peer_binary, 'run', '-c', output / 'peer.json'], 'peer.log')
        await asyncio.sleep(.3)
        assert peer.returncode is None
        loop = asyncio.get_running_loop()
        echo = Echo()
        echo_transport, _ = await loop.create_datagram_endpoint(lambda: echo, local_addr=('127.0.0.1', 0))
        transports.append(echo_transport)
        echo_port = echo_transport.get_extra_info('sockname')[1]
        trace = (output / 'relay.jsonl').open('w', buffering=1)
        files.append(trace)
        relay = RetirementRelay(loop, ('127.0.0.1', peer_port), .020, args.drop_every, jitter=.005, trace=trace)
        front, _ = await loop.create_datagram_endpoint(lambda: Front(relay), local_addr=('127.0.0.1', front_port))
        transports.append(front)
        revisions = {}
        for name, listen, metrics in [('initial', a_port, None), ('replacement', b_port, None),
                ('bind-failure', blocker.getsockname()[1], None),
                ('service-failure', b_port, 'invalid-metrics-address')]:
            config = {'inbounds': [{'tag': 'vless', 'listen': '127.0.0.1', 'port': listen,
                'protocol': 'vless', 'settings': {'clients': [{'id': USER}]}}],
                'outbounds': [{'tag': name, 'protocol': 'tuic', 'settings': {
                    'address': '127.0.0.1', 'port': front_port, 'serverName': 'localhost',
                    'skipCertVerify': True, 'uuid': USER, 'password': 'probe-secret', 'udpPoolEnabled': True}}],
                'dns': None, 'metricsAddr': metrics}
            path = output / f'{name}.json'
            path.write_text(json.dumps(config))
            await command(binary, 'db', 'import-fixture', path, '--replace', env=env)
            revisions[name] = (await state())['desired']
        await command(binary, 'db', 'rollback', revisions['initial'], env=env)
        initial_revision = (await state())['desired']
        proxy = await spawn([binary, 'run'], 'blackwire.log', env)
        initial = await wait_state('active', initial_revision)
        assert initial['active'] == initial_revision
        for index in range(8):
            flow = await Flow.open(a_port, echo_port)
            flows.append(flow)
            await flow.exchange(payload(index, 0))
        flow_sources = [echo.receipts[payload(index, 0)[:8]][1] for index in range(8)]
        initial_source = echo.receipts[payload(0, 0)[:8]][1]
        assert relay.stats['up_packets'] > 0 and relay.stats['down_packets'] > 0, 'UDP bypassed TUIC relay'
        result['checks'].append('eight full-size initial TUIC routes')
        relay.armed, relay.phase = True, 'active-loss' if args.drop_every else 'no-loss-control'
        stop = asyncio.Event()
        async def traffic(index, flow):
            sequence = 1
            while not stop.is_set():
                result['traffic']['sent'] += 1
                try:
                    await flow.exchange(payload(index, sequence), 1)
                    result['traffic']['received'] += 1
                except asyncio.TimeoutError:
                    result['traffic']['missed'] += 1
                sequence += 1
                await asyncio.sleep(.03)
        workers = [asyncio.create_task(traffic(index, flows[index])) for index in range(1, 8)]
        if args.drop_every:
            await until(lambda: relay.stats['up_dropped'] + relay.stats['down_dropped'] > 0)

        active_revision = initial_revision
        for number, name in enumerate(['replacement', 'bind-failure', 'service-failure', 'initial'], 1):
            start = time.time_ns()
            drops_before = relay.stats['up_dropped'] + relay.stats['down_dropped']
            candidates = []
            for setup_attempt in range(8):
                held = payload(0, number * 100 + setup_attempt)
                candidates.append(held[:8])
                echo.hold.add(held[:8])
                await flows[0].send(held)
                try:
                    await until(lambda: held[:8] in echo.held, 1)
                    break
                except asyncio.TimeoutError:
                    result['setup_timeouts'].append({'phase': name, 'attempt': setup_attempt})
            else:
                raise AssertionError(f'no peer-confirmed request after eight distinct probes: {name}')
            receipt_ns, held_source = echo.receipts[held[:8]]
            assert held_source == initial_source, 'retained flow changed its peer association'
            await command(binary, 'db', 'rollback', revisions[name], env=env)
            desired = (await state())['desired']
            expected = 'failed' if 'failure' in name else 'active'
            current = await wait_state(expected, desired)
            if expected == 'active':
                assert current['active'] == desired
                active_revision = desired
            else:
                assert current['active'] == active_revision and current['error']
            activated_ns = time.time_ns()
            echo.release(held[:8])
            for candidate in candidates:
                if candidate == held[:8]:
                    continue
                if candidate in echo.held:
                    echo.release(candidate)
                else:
                    echo.hold.discard(candidate)
            async def held_reply():
                while await flows[0].receive() != held:
                    pass
            held_received = True
            try:
                await asyncio.wait_for(held_reply(), 5)
            except asyncio.TimeoutError:
                held_received = False
                result['held_timeouts'].append(name)
            fresh = await Flow.open(a_port if name == 'initial' else b_port, echo_port)
            flows.append(fresh)
            for attempt in range(8):
                key = payload(8 + number, attempt)
                try:
                    await fresh.exchange(key, 1)
                    break
                except asyncio.TimeoutError:
                    result['fresh_timeouts'].append({'phase': name, 'attempt': attempt, 'bytes': len(key)})
            else:
                raise AssertionError(f'no full-size fresh reply after eight distinct requests: {name}')
            fresh_source = echo.receipts[key[:8]][1]
            flow_sources.append(fresh_source)
            if expected == 'active':
                assert fresh_source != initial_source, 'new revision reused old association'
            if args.drop_every:
                await until(lambda: relay.stats['up_dropped'] + relay.stats['down_dropped'] > drops_before)
            result['phases'].append({'name': name, 'start_ns': start, 'end_ns': time.time_ns(),
                'peer_receipt_ns': receipt_ns, 'activation_observed_ns': activated_ns,
                'state': current, 'held_reply_bytes': len(held), 'held_reply_received': held_received, 'old_peer_source': held_source,
                'new_peer_source': fresh_source, 'drops': relay.stats['up_dropped'] + relay.stats['down_dropped'] - drops_before})
            assert relay.armed
            assert proxy.returncode is None
        stop.set()
        await asyncio.gather(*workers)
        workers.clear()
        if args.retire_under_loss:
            assert relay.armed and peer.returncode is None and proxy.returncode is None
            # Three previous instances are retained only by these eleven flows.
            # The fourth endpoint belongs to the currently active instance.
            retired_clients = list(relay.clients)[:-1]
            assert len(retired_clients) == 3 and len(flows) == 12
            before = await command('lsof', '-nP', '-a', '-p', f'{peer.pid},{proxy.pid}', '-iUDP', '-Fpcn')
            retired_ports = {source[1] for source in retired_clients}
            assert retired_ports <= udp_ports(before, proxy.pid), 'retired endpoint inventory incomplete'
            relay.phase = 'active-retirement'
            start = time.time_ns()
            drops_before = relay.stats['up_dropped'] + relay.stats['down_dropped']
            if args.force_retirement_drops:
                relay.target_retirement(retired_clients)
            stop.clear()
            workers = [asyncio.create_task(traffic(99, flows[-1]))]
            retired_flows, flows = flows[:-1], flows[-1:]
            await asyncio.gather(*(flow.close() for flow in retired_flows))
            released, pending = await probe_released(flow_sources[:-1])
            local_deadline = loop.time() + 6
            while True:
                inventory = await command('lsof', '-nP', '-a', '-p', f'{peer.pid},{proxy.pid}', '-iUDP', '-Fpcn')
                remaining = retired_ports & udp_ports(inventory, proxy.pid)
                if not remaining or loop.time() >= local_deadline:
                    break
                await asyncio.sleep(.1)
            assert relay.armed and peer.returncode is None and proxy.returncode is None
            stop.set()
            await asyncio.gather(*workers)
            workers.clear()
            window_drops = relay.stats['up_dropped'] + relay.stats['down_dropped'] - drops_before
            result['active_retirement'] = dict(start_ns=start, end_ns=time.time_ns(), armed=True,
                retired_clients=retired_clients, released_peer_upstreams=released,
                pending_peer_upstreams=pending, remaining_local_ports=sorted(remaining),
                forced_drops_remaining=sorted(relay.retirement_drops), window_drops=window_drops,
                before_process_udp=before, after_process_udp=inventory)
            result['active_retirement_passed'] = not pending and not remaining and window_drops > 0 and not relay.retirement_drops
        relay.armed, relay.phase = False, 'post-loss'
        for index, flow in enumerate(flows):
            await flow.exchange(payload(index, 0xfffffffe))
        result['checks'].append('surviving current flow recovers full-size after active-loss retirement' if args.retire_under_loss else 'all retained and replacement flows recover full-size after loss')
        await asyncio.gather(*(flow.close() for flow in flows))
        flows.clear()
        await asyncio.sleep(.2)
        released, pending = await probe_released(echo.sources)
        result['released_peer_upstreams'] = sorted(released)
        result['unreleased_peer_upstreams'] = sorted(pending)
        result['echo_source_tags'] = [{
            'source': source, 'tags': [key.hex() for key, (_, address) in echo.receipts.items() if address == source]
        } for source in sorted(echo.sources)]
        result['cleanup_process_udp'] = await command('lsof', '-nP', '-a', '-p',
            f'{peer.pid},{proxy.pid}', '-iUDP', '-Fpcn')

        result['relay'] = dict(relay.stats, upstream_sockets=len(relay.clients))
        assert not any(relay.stats[key] for key in ['queue_dropped', 'socket_errors', 'admission_dropped', 'trace_dropped'])
        if not pending:
            result['checks'].append('peer upstream ports released before stopping peer or proxy')
        result['cleanup_passed'] = not pending
        result['lifecycle_passed'] = not pending and not result['held_timeouts'] and result.get('active_retirement_passed', True)
        result['strict_deadlines_passed'] = not result['fresh_timeouts'] and not result['setup_timeouts'] and not result['held_timeouts'] and not result['traffic']['missed']
        if not result['lifecycle_passed'] or not result['strict_deadlines_passed']:
            raise AssertionError(f"cleanup failures={len(pending)}, held reply timeouts={result['held_timeouts']}, strict deadlines={result['strict_deadlines_passed']}")
        result['success'] = True
    except Exception as error:
        result['error'] = repr(error)
        raise
    finally:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        await asyncio.gather(*(flow.close() for flow in flows), return_exceptions=True)
        for process in reversed(processes):
            if process.returncode is None:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), 10)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
        if relay:
            result['relay'] = dict(relay.stats, upstream_sockets=len(relay.clients))
            relay.close()
        for transport in transports:
            transport.close()
        blocker.close()
        await command('docker', 'rm', '-f', container)
        for file in files:
            file.close()
        result['binaries'] = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in [binary, peer_binary]}
        result['strict_deadlines_passed'] = not result['fresh_timeouts'] and not result['setup_timeouts'] and not result['held_timeouts'] and not result['traffic']['missed']
        result['traffic']['unfinished'] = result['traffic']['sent'] - result['traffic']['received'] - result['traffic']['missed']
        (output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
        # Fixture key is temporary material and is not needed for replay.
        (output / 'key.pem').unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--blackwire', type=Path, default=Path('target/debug/blackwire'))
    parser.add_argument('--peer', type=Path, default=Path('/opt/homebrew/bin/sing-box'))
    parser.add_argument('--drop-every', type=int, default=50)
    parser.add_argument('--retire-under-loss', action='store_true', help='close retired-instance leases while periodic loss remains armed')
    parser.add_argument('--force-retirement-drops', action='store_true', help='also drop one encrypted packet per direction on each retiring endpoint')
    args = parser.parse_args()
    if args.drop_every != 0 and args.drop_every < 2:
        parser.error('drop-every must be zero (control) or at least two')
    if args.retire_under_loss and not args.drop_every:
        parser.error('--retire-under-loss requires nonzero --drop-every')
    if args.force_retirement_drops and not args.retire_under_loss:
        parser.error('--force-retirement-drops requires --retire-under-loss')
    asyncio.run(run(args))


if __name__ == '__main__':
    main()
