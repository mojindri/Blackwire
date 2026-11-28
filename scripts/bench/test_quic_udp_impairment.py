"""Exercise the network injector independently of QUIC implementation behavior."""
import asyncio
import json
import io
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest

from quic_udp_impairment import Front, Relay, Control, collect_peer_trace
from tuic_reply_timeline import summarize, summarize_request_path, summarize_client_queue, summarize_client_loss, summarize_fragment_cadence
from tuic_reply_timeline import summarize_socket_packets
from tuic_reply_timeline import summarize_peer_loss
from tuic_reply_timeline import summarize_peer_reply_congestion
from tuic_reply_timeline import summarize_confirmed_peer_drops


class ReplyTimingTests(unittest.TestCase):
    def test_raw_relay_trace_requires_isolated_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'not-created'
            result = subprocess.run([sys.executable, str(Path(__file__).with_name('quic_udp_impairment.py')),
                'matrix', '--output', str(output), '--relay-trace'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('--relay-trace requires --isolate --diagnostic', result.stderr)
            self.assertFalse(output.exists())

    def test_application_reload_requires_handover_before_creating_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'not-created'
            result = subprocess.run([sys.executable, str(Path(__file__).with_name('quic_udp_impairment.py')),
                'matrix', '--output', str(output), '--application-reload'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('requires --handler-handover', result.stderr)
            self.assertFalse(output.exists())

    def test_handover_rejects_single_connection_correlator_before_creating_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'not-created'
            result = subprocess.run([sys.executable, str(Path(__file__).with_name('quic_udp_impairment.py')),
                'matrix', '--output', str(output), '--isolate', '--diagnostic', '--handler-handover',
                '--peer-trace'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('single-connection', result.stderr)
            self.assertFalse(output.exists())

    def test_private_rollover_manifest_rejects_single_connection_correlator(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'sources.json').write_text(json.dumps({'pool_associations_per_generation': 8}))
            output = root / 'not-created'
            result = subprocess.run([sys.executable, str(Path(__file__).with_name('quic_udp_impairment.py')),
                'matrix', '--output', str(output), '--probe', str(root / 'probe'), '--isolate',
                '--diagnostic', '--peer-trace', '--flows', '32'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('multiple generations', result.stderr)
            self.assertFalse(output.exists())

    def test_confirmed_drops_join_ciphertext_handler_space_and_packet(self):
        packet = dict(stage='packet_packed', hash='a', handler='one', space='0-RTT', packet=7,
                      ack_eliciting=True, path_probe=False, mtu_probe=False, time_ns=0)
        loss = dict(stage='packet_lost', handler='one', space='1-RTT', packet=7, time_ns=140000000,
                    time_lost=True, packet_lost=False, due_to_ack=False, gap=1)
        peer = [packet, loss, dict(packet, hash='b', packet=8, ack_eliciting=False),
                dict(stage='spurious_loss', handler='other', space='1-RTT', packet=7)]
        relay = [dict(stage='relay_drop', direction='down', hash=hash_, time_ns=40000000, phase='recovery')
                 for hash_ in ('a', 'b', 'unknown')]
        stats, rows = summarize_confirmed_peer_drops(peer, relay)
        self.assertEqual((stats['matched_packets'], stats['unmatched_packets']), (2, 1))
        self.assertEqual((stats['eligible_packets'], stats['eligible_declared']), (1, 1))
        self.assertEqual(stats['drop_to_declaration_ms']['p95'], 100)
        self.assertEqual(stats['observed_spurious'], 0)
        self.assertEqual(rows[0]['phase'], 'recovery')
        stats, _ = summarize_confirmed_peer_drops([packet, dict(loss, handler='other')], relay)
        self.assertEqual(stats['eligible_without_observed_declaration'], 1)
        with self.assertRaisesRegex(ValueError, 'duplicate peer ciphertext'):
            summarize_confirmed_peer_drops([packet, packet], relay)
        with self.assertRaisesRegex(ValueError, 'forwarded peer ciphertext'):
            summarize_confirmed_peer_drops(peer, relay + [dict(stage='relay_forward', direction='down', hash='a')])

    def test_full_size_recovery_namespace_is_excluded_from_measured_timing(self):
        client = [dict(stage='exchange_start', bytes=4096, tag=tag, time_ns=0)
                  for tag in ('0000000100000000', 'ffffffff00000001')]
        stats, rows = summarize([], [], client)
        self.assertEqual(stats['requests'], 1)
        self.assertEqual(rows[0]['tag'], '0000000100000000')

    def test_loss_continues_into_recovery_and_stops_for_final_round(self):
        trace = io.StringIO()
        relay = Relay(None, ('127.0.0.1', 1), 0, 1, trace=trace)
        control = Control(relay)
        class Transport:
            def sendto(self, command, address):
                pass
        control.transport = Transport()
        control.datagram_received(b'arm', None)
        relay.forward(b'one', 'down', None)
        control.datagram_received(b'recovery', None)
        relay.forward(b'two', 'down', None)
        self.assertEqual(relay.counts['down'], 2)
        events = [json.loads(line) for line in trace.getvalue().splitlines()]
        self.assertEqual([event['phase'] for event in events], ['measured', 'recovery'])
        self.assertTrue(all(event['stage']=='relay_drop' and event['hash'] for event in events))
        control.datagram_received(b'settle', None)
        self.assertFalse(relay.armed)
        self.assertEqual(relay.phase, 'post_loss')

    def test_reply_wait_correlates_only_events_inside_its_interval(self):
        rows = [dict(reply_created_ns=10, last_fragment_packed_ns=30)]
        events = [dict(handler='one', stage='congestion_event', time_ns=t, cwnd_before=10000, cwnd_after=7000)
                  for t in (5, 20, 35)]
        events += [dict(handler='one', stage='congestion_blocked', time_ns=15, cwnd=7000)]
        stats = summarize_peer_reply_congestion(rows, events)
        self.assertEqual(rows[0]['peer_window_reductions_during_reply_wait'], 1)
        self.assertEqual(rows[0]['peer_min_cwnd_during_reply_wait'], 7000)
        self.assertEqual(stats['requests_with_congestion_block'], 1)
        with self.assertRaisesRegex(ValueError, 'one peer handler'):
            summarize_peer_reply_congestion(rows, events + [dict(handler='two', stage='ack')])

    def test_peer_spurious_losses_join_by_handler_and_shared_application_space(self):
        lost = dict(stage='packet_lost', handler='one', space='0-RTT', packet=7,
                    time_lost=True, packet_lost=True, due_to_ack=False,
                    ack_eliciting=True, path_probe=False, mtu_probe=False, age_us=50000, loss_delay_us=49000)
        events = [lost, dict(stage='spurious_loss', handler='one', space='1-RTT', packet=7),
                  dict(stage='spurious_loss', handler='two', space='1-RTT', packet=7),
                  dict(stage='congestion_event', handler='one', space='1-RTT', packet=7,
                       cwnd_before=10000, cwnd_after=7000)]
        stats = summarize_peer_loss(events)['1-RTT']
        self.assertEqual(stats['spurious_observed'], 2)
        self.assertEqual(stats['spurious_with_traced_loss'], 1)
        self.assertEqual(stats['spurious_cc_eligible'], 1)
        self.assertEqual(stats['spurious_both'], 1)
        self.assertEqual(stats['window_reductions'], 1)
        self.assertEqual(stats['spurious_window_reductions'], 1)
        lost['mtu_probe'] = True
        self.assertEqual(summarize_peer_loss(events)['1-RTT']['spurious_cc_eligible'], 0)

    def test_socket_spacing_and_relay_hashes_are_independent_of_frame_packing(self):
        events = [dict(stage='packet_sent', hash=h, time_ns=t, bytes=1200)
                  for h, t in [('a', 0), ('b', 2000000), ('c', 4000000)]]
        relay = [dict(stage='relay_arrival', direction=d, hash=h)
                 for h, d in [('a', 'up'), ('b', 'up'), ('c', 'down')]]
        stats = summarize_socket_packets(events, relay)
        self.assertEqual(stats['min_interval_ms'], 2)
        self.assertEqual(stats['relay_matched'], 2)
        self.assertEqual(stats['relay_unmatched'], 1)
        self.assertEqual(stats['bytes'], 3600)

    def test_paced_enqueues_can_still_pack_in_a_burst(self):
        events = [dict(stage='client_queued', header='0502000300090200', time_ns=t)
                  for t in (0, 2000000, 4000000)]
        events += [dict(stage='client_packed', header='0502000300090200', time_ns=t)
                   for t in (10000000, 10010000, 10020000)]
        events.append(dict(stage='client_queued', header='0504', time_ns=5000000))
        stats = summarize_fragment_cadence(events)
        self.assertEqual(stats['client_queued']['min_ms'], 2)
        self.assertEqual(stats['client_queued']['below_one_ms'], 0)
        self.assertEqual(stats['client_packed']['below_one_ms'], 2)
        events.append(dict(stage='client_packed', header='0502', time_ns=0))
        with self.assertRaisesRegex(ValueError, 'backwards'):
            summarize_fragment_cadence(events)

    def test_loss_predicates_overlap_and_congestion_event_may_leave_window_unchanged(self):
        events = [dict(stage='client_packet_lost', space='Data', time_ns=i,
                       time_lost=t, packet_lost=p, due_to_ack=i != 2,
                       ack_eliciting=i != 0, age_us=20000, loss_delay_us=19000, gap=4)
                  for i, (t, p) in enumerate([(True, False), (False, True), (True, True)])]
        events += [dict(stage='client_congestion_event', space='Data', time_ns=4,
                        cwnd_before=10000, cwnd_after=7000, persistent=False),
                   dict(stage='client_congestion_event', space='Data', time_ns=5,
                        cwnd_before=7000, cwnd_after=7000, persistent=False)]
        result = summarize_client_loss(events)['Data']
        for key in ('time_only', 'packet_only', 'both', 'window_reductions', 'window_unchanged', 'loss_from_timer', 'ack_only_losses'):
            self.assertEqual(result[key], 1)
        self.assertEqual(result['loss_from_ack'], 2)
        events[0]['time_lost'] = False
        with self.assertRaisesRegex(ValueError, 'neither predicate'):
            summarize_client_loss(events)

    def test_client_queue_wait_is_separate_from_post_pack_host_delay(self):
        header = '0502000300090200'
        rows = [dict(limiting_header=header, limiting_relay_arrival_ns=1050000000)]
        events = [dict(stage='client_queued', header=header, time_ns=1000000),
                  dict(stage='client_queued', header='0504', time_ns=1000000),
                  dict(stage='client_queued', header='0504', time_ns=2000000),
                  dict(stage='client_packed', header=header, time_ns=1000000000),
                  dict(stage='client_congestion_blocked', time_ns=100000000,
                       cwnd=2400, in_flight=2200, queued_bytes=32000)]
        stats, result = summarize_client_queue(rows, events)
        self.assertEqual(stats['matched_requests'], 1)
        self.assertEqual(result[0]['limiting_client_queue_to_packed_ms'], 999)
        self.assertEqual(result[0]['limiting_client_packed_to_relay_arrival_ms'], 50)
        self.assertEqual(stats['client_congestion_blocked']['count'], 1)
        self.assertEqual(stats['client_congestion_blocked']['cwnd']['p50'], 2400)
        with self.assertRaisesRegex(ValueError, 'header reused'):
            summarize_client_queue(rows, events + [events[0]])

    def test_request_path_uses_last_peer_frame_when_relay_arrivals_reorder(self):
        tag = "0000000100000002"
        def event(stage, ms, **fields):
            return dict(stage=stage, time_ns=int(ms * 1000000), **fields)
        peer = [event("delivered", 31, assoc=3, packet=9, bytes=4096, tag=tag)]
        client = [event("exchange_start", 0, tag=tag, bytes=4096),
                  event("send_accepted", 0.1, tag=tag, bytes=4096)]
        quic = [event("packet_start", 19.9, hash="b"),
                event("request_frame", 20, header="0502000300090201"),
                event("packet_end", 20.1, hash="b"),
                event("packet_start", 29.9, hash="a"),
                event("request_frame", 30, header="0502000300090200"),
                event("packet_end", 30.1, hash="a")]
        relay = [event("relay_arrival", 1, hash="a", direction="up"),
                 event("relay_arrival", 10, hash="b", direction="up"),
                 event("relay_forward", 15, hash="b", direction="up"),
                 event("relay_forward", 21, hash="a", direction="up")]
        stats, rows = summarize_request_path(peer, quic, client, relay)
        self.assertEqual(stats["matched_requests"], 1)
        self.assertEqual(rows[0]["limiting_packet_hash"], "a")
        fields = ["start_to_limiting_relay_arrival_ms", "limiting_relay_residence_ms",
                  "relay_forward_to_peer_frame_ms", "peer_frame_to_delivery_ms"]
        self.assertEqual([rows[0][field] for field in fields], [1, 20, 9, 1])
        self.assertEqual(sum(rows[0][field] for field in fields), rows[0]["start_to_peer_delivery_ms"])
        with self.assertRaisesRegex(ValueError, "duplicate encrypted packet hash"):
            summarize_request_path(peer, quic, client, relay + [relay[0]])
        with self.assertRaisesRegex(ValueError, "overlapping packet contexts"):
            summarize_request_path(peer, [quic[0], quic[3]], client, relay)

    def test_blocked_enqueue_packing_and_late_client_read_are_separate(self):
        tag = "0000000100000002"
        def event(stage, milliseconds, **fields):
            return dict(stage=stage, time_ns=milliseconds * 1000000, **fields)
        peer = [event("delivered", 99, assoc=3, packet=9, bytes=4096, tag=tag),
                event("reply_created", 100, assoc=3, packet=4, bytes=4096, tag=tag),
                event("reply_fragment_accepted", 900, assoc=3, packet=4)]
        quic = [event("reply_queued", 200, hash="a"),
                event("reply_queued", 400, hash="b"),
                event("reply_packed", 500, hash="a", header="0502000300040200"),
                event("reply_packed", 1100, hash="b", header="0502000300040201"),
                event("reply_queued", 1150, hash="unfinished")]
        client = [event("exchange_start", 0, tag=tag, bytes=4096),
                  event("exchange_timeout_or_error", 1000, tag=tag, bytes=4096),
                  event("stale_reply_received", 1200, tag=tag, bytes=4096)]
        stats, rows = summarize(peer, quic, client)
        self.assertEqual(rows[0]["reply_created_to_accepted_ms"], 800)
        self.assertEqual(rows[0]["peer_delivery_to_reply_created_ms"], 1)
        self.assertEqual(rows[0]["reply_created_to_packed_ms"], 1000)
        self.assertEqual(rows[0]["packed_to_client_read_ms"], 100)
        self.assertEqual(stats["frame_queue_to_packed_ms"], dict(count=2, p50=300, p95=700, max=700))
        self.assertEqual(stats["frames_queued_without_packing"], 1)
        self.assertEqual(stats["timeout_reply_packed_after_deadline"], 1)
        self.assertEqual(stats["client_reads_observed"], 1)


class PeerTraceTests(unittest.TestCase):
    def test_missing_first_fragment_duplicates_and_delivery_counts(self):
        with tempfile.TemporaryDirectory(prefix="blackwire-quic-probe-") as peer:
            with tempfile.TemporaryDirectory() as output:
                events = [
                    dict(stage="fragment", assoc=1, packet=7, fragment=1, total=2, bytes=100),
                    dict(stage="fragment", assoc=1, packet=7, fragment=1, total=2, bytes=100),
                    dict(stage="fragment", assoc=2, packet=7, fragment=0, total=2, bytes=100),
                    dict(stage="fragment", assoc=2, packet=7, fragment=1, total=2, bytes=100),
                    dict(stage="assembled", assoc=2, packet=7, bytes=4096),
                    dict(stage="delivered", assoc=2, packet=7, bytes=4096),
                    dict(stage="delivered", assoc=2, packet=8, bytes=16),
                    dict(stage="channel_drop", assoc=3, packet=9, bytes=4096),
                ]
                Path(peer, "peer.log").write_text(
                    "".join("BW_TRACE " + json.dumps(event) + "\n" for event in events)
                    + ''.join('BW_QUIC ' + json.dumps(event) + '\n' for event in [
                        dict(stage="history_check", history="a", packet=9, floor=10),
                        dict(stage="history_check", history="b", packet=9, floor=0),
                        dict(stage="below_history_floor", history="a", packet=9, floor=10),
                        dict(stage="history_check", history="a", packet=9, floor=10),
                        dict(stage="below_history_floor", history="a", packet=9, floor=10),
                    ])
                    + "Dropping (potentially) duplicate packet\n"
                    + "Discarding received DATAGRAM: queue full\n"
                    + "Dropping packet that could not be unpacked\n")
                destination = Path(output, "trace.jsonl")
                counts = collect_peer_trace(f"peer files retained: {peer}", destination)
                self.assertEqual(counts["incomplete_fragment_sets"], 1)
                self.assertEqual(counts["unique_fragments"], 3)
                self.assertEqual(counts["fragment"], 4)
                self.assertEqual(counts["measured_assembled"], 1)
                self.assertEqual(counts["measured_delivered"], 1)
                self.assertEqual(counts["channel_drop"], 1)
                self.assertEqual(counts["quic_below_history_floor"], 2)
                self.assertEqual(counts["quic_below_history_floor_first_seen"], 1)
                for key in ("quic_duplicate_packet_drops", "quic_datagram_queue_drops", "quic_unpack_drops"):
                    self.assertEqual(counts[key], 1)
                self.assertEqual(len(destination.read_text().splitlines()), len(events))
                self.assertFalse(Path(peer).exists())

    def test_unexpected_retained_path_is_rejected_without_removal(self):
        with tempfile.TemporaryDirectory(prefix="unrelated-peer-") as peer:
            with self.assertRaisesRegex(RuntimeError, "unexpected retained peer directory"):
                collect_peer_trace(f"peer files retained: {peer}", Path(peer, "trace.jsonl"))
            self.assertTrue(Path(peer).exists())


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.transport.sendto(data, address)


class Client(asyncio.DatagramProtocol):
    def __init__(self):
        self.replies = asyncio.Queue()

    def datagram_received(self, data, _address):
        self.replies.put_nowait(data)


class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def test_trace_limit_is_reported(self):
        output = io.StringIO()
        relay = Relay(asyncio.get_running_loop(), ("127.0.0.1", 1), 0, 0, trace=output)
        for _ in range(20001):
            relay.record(dict(stage="test"))
        self.assertEqual(len(output.getvalue().splitlines()), 20000)
        self.assertEqual(relay.stats["trace_dropped"], 1)
        relay.close()

    async def test_upstream_spacing_retains_reordering_and_separates_clients(self):
        class Clock:
            def __init__(self):
                self.calls = []
            def time(self):
                return 0.0
            def call_later(self, delay, callback):
                self.calls.append((delay, callback))
                return len(self.calls)
        class Sink:
            def __init__(self):
                self.packets = []
            def sendto(self, data):
                self.packets.append(data)
        clock, first, second = Clock(), Sink(), Sink()
        relay = Relay(clock, ("127.0.0.1", 1), 0, 0, upstream_spacing=0.002)
        for index in range(4):
            relay.forward(bytes([index]), "up", first)
        # Alternating 0/5ms delay remains able to overtake spaced packets.
        self.assertEqual([round(delay, 3) for delay, _ in clock.calls], [0.005, 0.002, 0.009, 0.006])
        relay.forward(b"other", "up", second)
        self.assertAlmostEqual(clock.calls[-1][0], 0.005)
        relay.forward(b"reply", "down", first)
        self.assertAlmostEqual(clock.calls[-1][0], 0.005)
        for _, callback in sorted(clock.calls, key=lambda call: call[0]):
            callback()
        self.assertEqual(first.packets[:2], [b"\x01", b"\x00"])
        self.assertEqual(relay.stats["up_reordered"], 2)
        self.assertFalse(relay.pending)
        relay.close()
        self.assertFalse(relay.next_upstream)
        self.assertFalse(relay.last_forwarded)

    async def test_delayed_queue_is_bounded_and_cancelled(self):
        class Sink:
            def sendto(self, _data):
                raise AssertionError("cancelled packets must not be forwarded")
        relay = Relay(asyncio.get_running_loop(), ("127.0.0.1", 1), 10, 0)
        for _ in range(5000):
            relay.forward(b"packet", "up", Sink())
        self.assertEqual(len(relay.pending), 4096)
        self.assertEqual(relay.stats["queue_dropped"], 904)
        relay.close()
        self.assertFalse(relay.pending)

    async def test_loss_reordering_recovery_and_cleanup(self):
        loop = asyncio.get_running_loop()
        peer, _ = await loop.create_datagram_endpoint(Echo, local_addr=("127.0.0.1", 0))
        relay = Relay(loop, peer.get_extra_info("sockname"), 0.025, 50)
        front, _ = await loop.create_datagram_endpoint(lambda: Front(relay), local_addr=("127.0.0.1", 0))
        client, replies = await loop.create_datagram_endpoint(Client, remote_addr=front.get_extra_info("sockname"))
        async def receive():
            return await asyncio.wait_for(replies.replies.get(), 1)
        try:
            client.sendto(b"warmup")
            self.assertEqual(await receive(), b"warmup")
            relay.armed = True
            for index in range(125):
                client.sendto(index.to_bytes(2, "big"))
            packets = [await receive() for _ in range(121)]
            self.assertEqual(len(set(packets)), 121)
            self.assertEqual(relay.stats["up_dropped"], 2)
            self.assertEqual(relay.stats["down_dropped"], 2)
            self.assertNotEqual(packets, sorted(packets))
            self.assertEqual(relay.stats["queue_dropped"], 0)
            self.assertEqual(relay.stats["socket_errors"], 0)
            relay.armed = False
            client.sendto(b"recovery")
            self.assertEqual(await receive(), b"recovery")
        finally:
            ports = [transport.get_extra_info("sockname") for transport in relay.clients.values()]
            relay.close()
            front.close()
            peer.close()
            client.close()
            await asyncio.sleep(0.02)
        self.assertFalse(relay.pending)
        self.assertFalse(relay.creating)
        # Bound upstream sockets have actually been released after transport close.
        for address in ports:
            transport, _ = await loop.create_datagram_endpoint(Echo, local_addr=address)
            transport.close()


if __name__ == "__main__":
    unittest.main()
