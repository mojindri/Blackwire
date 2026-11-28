import asyncio
import io
import json
import unittest

from quic_udp_revision_handover import RetirementRelay, udp_ports


class RetirementEvidenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_targeted_losses_are_once_per_direction_and_exclude_survivor(self):
        trace = io.StringIO()
        loop = asyncio.get_running_loop()
        relay = RetirementRelay(loop, ('127.0.0.1', 1), 0, 0, jitter=0, trace=trace)
        class Transport:
            def __init__(self):
                self.sent = []
            def close(self):
                pass
            def sendto(self, data, destination=None):
                self.sent.append((data, destination))
        old, current, front = Transport(), Transport(), Transport()
        retired, survivor = ('127.0.0.1', 1111), ('127.0.0.1', 2222)
        relay.clients = {retired: old, survivor: current}
        relay.front = front
        relay.armed, relay.phase = True, 'active-retirement'
        relay.target_retirement([retired])
        relay.forward(b'lost-control', 'up', old)
        relay.forward(b'lost-ack', 'down', front, retired)
        relay.forward(b'surviving-flow', 'up', current)
        relay.forward(b'retransmitted-control', 'up', old)
        relay.forward(b'retransmitted-ack', 'down', front, retired)
        await asyncio.sleep(.01)
        events = [json.loads(line) for line in trace.getvalue().splitlines()]
        drops = [event for event in events if event['stage'] == 'relay_drop']
        self.assertEqual(len(drops), 2)
        self.assertTrue(all(event['forced_retirement'] and event['source'] == list(retired) for event in drops))
        self.assertEqual(relay.retirement_drops, set())
        self.assertEqual([packet[0] for packet in old.sent], [b'retransmitted-control'])
        self.assertEqual([packet[0] for packet in current.sent], [b'surviving-flow'])
        self.assertEqual([packet[0] for packet in front.sent], [b'retransmitted-ack'])
        self.assertEqual((relay.stats['up_packets'], relay.stats['down_packets']), (3, 2))
        self.assertEqual((relay.stats['up_dropped'], relay.stats['down_dropped']), (1, 1))
        relay.close()

    async def test_forced_targets_require_loss_to_be_armed(self):
        relay = RetirementRelay(asyncio.get_running_loop(), ('127.0.0.1', 1), 0, 50)
        with self.assertRaisesRegex(ValueError, 'armed'):
            relay.target_retirement([])

    async def test_local_endpoint_inventory_is_pid_scoped_and_uses_local_port(self):
        raw = 'p10\ncsing-box\nf4\nn127.0.0.1:444\np20\ncblackwire\nf5\nn*:555\nf6\nn[::1]:666->127.0.0.1:777\n'
        self.assertEqual(udp_ports(raw, 20), {555, 666})
        self.assertEqual(udp_ports(raw, 10), {444})
        self.assertEqual(udp_ports(raw, 30), set())
        with self.assertRaises(ValueError):
            udp_ports('p20\nnunparseable-address', 20)


if __name__ == '__main__':
    unittest.main()
