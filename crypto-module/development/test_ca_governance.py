"""State-machine safety and progress tests without Charm."""
from copy import deepcopy
import random
import unittest

from ca_governance import CAGovernance


class CAGovernanceTests(unittest.TestCase):
    def election(self, count=5):
        return CAGovernance(['AA%d' % i for i in range(count)], rng=random.Random(42))

    def test_initial_election_and_heartbeats_keep_leader(self):
        election = self.election()
        self.assertIsNone(election.snapshot()['CA'])
        self.assertTrue(all(n['role'] == 'AA' and n['term'] == 0
                            and 100 <= n['election_deadline'] <= 500
                            for n in election.state['nodes'].values()))
        leader = election.Genca(500)
        self.assertIsNotNone(leader)
        elected = [e for e in election.events if e['type'] == 'elected']
        self.assertEqual(len(elected), 1)
        self.assertGreaterEqual(len(elected[0]['votes']), election.quorum)
        term = election.snapshot()['term']
        self.assertEqual(election.Genca(5000), leader)
        self.assertEqual(election.snapshot()['term'], term)
        self.assertEqual(sum(n['role'] == 'CA' for n in election.state['nodes'].values()), 1)

    def test_crash_failover_and_old_ca_rejoins_as_follower(self):
        election = self.election()
        leader = election.Genca(500)
        old_term = election.snapshot()['term']
        election.set_online(leader, False)
        self.assertIsNone(election.snapshot()['CA'])
        replacement = election.Genca(1000)
        self.assertIsNotNone(replacement)
        self.assertNotEqual(replacement, leader)
        self.assertGreater(election.snapshot()['term'], old_term)
        election.set_online(leader, True)
        self.assertEqual(election.snapshot()['CA'], replacement)
        self.assertEqual(election.state['nodes'][leader]['role'], 'AA')
        self.assertEqual(election.state['nodes'][leader]['term'], election.snapshot()['term'])

    def test_no_majority_no_ca_then_recovers(self):
        election = self.election()
        for name in ['AA0', 'AA1', 'AA2']:
            election.set_online(name, False)
        self.assertIsNone(election.Genca(2000))
        self.assertFalse(election.snapshot()['quorum_available'])
        self.assertFalse(any(e['type'] == 'elected' for e in election.events))
        election.set_online('AA0', True)
        self.assertIsNotNone(election.Genca(3000))

    def test_simultaneous_timeouts_split_vote_and_retry(self):
        election = self.election(3)
        for node in election.state['nodes'].values():
            node['election_deadline'] = 100
        self.assertIsNone(election.Genca(100))
        self.assertTrue(all(n['role'] == 'candidate' and n['term'] == 1
                            and len(n['votes']) == 1 for n in election.state['nodes'].values()))
        self.assertIsNotNone(election.Genca(1000))
        self.assertGreaterEqual(election.snapshot()['term'], 2)

    def test_one_vote_per_term_and_lower_term_is_rejected(self):
        election = self.election(3)
        self.assertTrue(election._request_vote('AA0', 'AA1', 2))
        self.assertFalse(election._request_vote('AA0', 'AA2', 2))
        self.assertFalse(election._request_vote('AA0', 'AA2', 1))
        self.assertEqual(election.state['nodes']['AA0']['voted_for'], 'AA1')
        restored = CAGovernance.restore(election.state)
        self.assertFalse(restored._request_vote('AA0', 'AA2', 2))
        self.assertTrue(restored._request_vote('AA0', 'AA2', 3))

    def test_higher_term_heartbeat_reply_demotes_old_leader(self):
        election = self.election(3)
        leader = election.Genca(500)
        follower = next(name for name in election.state['nodes'] if name != leader)
        election.state['nodes'][follower]['term'] += 2
        election._heartbeat(leader)
        self.assertEqual(election.state['nodes'][leader]['role'], 'AA')
        self.assertEqual(election.state['nodes'][leader]['term'], election.state['nodes'][follower]['term'])
        self.assertIsNotNone(election.Genca(1500))

    def test_random_failures_never_elect_two_cas_in_same_term(self):
        for seed in range(20):
            election = CAGovernance(['AA0', 'AA1', 'AA2', 'AA3', 'AA4'], rng=random.Random(seed))
            elected_terms = {}
            for tick in range(1, 30):
                election.events = []
                if tick % 5 == 0:
                    election.set_online('AA0', tick % 10 == 0)
                election.Genca(tick * 200)
                leaders = [n for n in election.state['nodes'].values() if n['online'] and n['role'] == 'CA']
                self.assertLessEqual(len(leaders), 1)
                for event in election.events:
                    if event['type'] == 'elected':
                        self.assertEqual(elected_terms.setdefault(event['term'], event['authority']), event['authority'])
                        self.assertGreaterEqual(len(set(event['votes'])), 3)

    def test_validation_and_restore(self):
        for roster in (['AA1'], ['AA1', 'AA1'], ['AA1', 'bad name'], [None, 'AA1']):
            with self.assertRaises(ValueError):
                CAGovernance(roster)
        for options in ({'timestamp': True}, {'election_timeout_min_ms': 99},
                        {'election_timeout_max_ms': 501}, {'heartbeat_interval_ms': 100},
                        {'election_timeout_min_ms': 500}):
            with self.assertRaises(ValueError):
                CAGovernance(['AA1', 'AA2'], **options)
        election = self.election()
        election.Genca(500)
        saved = deepcopy(election.state)
        for timestamp in (True, 499, '500', 500.0, 60501):
            with self.assertRaises(ValueError):
                election.Genca(timestamp)
            self.assertEqual(election.state, saved)
        restored = CAGovernance.restore(saved)
        self.assertEqual(restored.state, saved)
        self.assertEqual(restored.Genca(1000), election.snapshot()['CA'])


if __name__ == '__main__':
    unittest.main()
