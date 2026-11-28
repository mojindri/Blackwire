import unittest
from capture_peer import correlate


class CiphertextAuditTests(unittest.TestCase):
    def fixture(self):
        sends = [dict(success=True,kind='normal',conn='one',hash=hash_,attempt_ns=time)
                 for hash_,time in [('a',5_000_000),('b',10_000_000)]]
        packet = dict(stage='packet_packed',handler='one',space='0-RTT',packet=7,hash='a',time_ns=0)
        loss = dict(stage='packet_lost',handler='one',space='1-RTT',packet=7,time_ns=4_000_000,
                    ack_eliciting=True,path_probe=False,mtu_probe=False)
        relay = [dict(direction='down',stage='relay_drop',hash='a',time_ns=6_000_000)]
        return sends,[packet,loss],relay

    def test_exact_ciphertext_and_shared_application_space(self):
        sends,peer,relay=self.fixture()
        stats=correlate(sends,peer,relay,5)
        self.assertEqual(stats['losses_declared_before_socket_attempt'],1)
        self.assertEqual(stats['relay_down_matched'],1)
        peer[1]['handler']='other'
        self.assertEqual(correlate(sends,peer,relay,5)['eligible_losses_matched_to_write'],0)

    def test_ambiguous_repeated_ciphertext_remains_unmatched(self):
        sends,peer,relay=self.fixture()
        sends.append(dict(sends[0],attempt_ns=15_000_000))
        stats=correlate(sends,peer,relay,5)
        self.assertEqual(stats['eligible_losses_matched_to_write'],0)
        self.assertEqual(stats['losses_declared_before_socket_attempt'],0)

    def test_bad_cadence_and_impossible_ciphertext_timing_are_rejected(self):
        sends,peer,relay=self.fixture()
        with self.assertRaises(AssertionError):
            correlate(sends,peer,relay,10)
        relay[0]['time_ns']=1
        with self.assertRaises(AssertionError):
            correlate(sends,peer,relay,5)


if __name__=='__main__':
    unittest.main()
