"""HTTP simulation inputs, persistence, and compatibility with DACF objects."""
import json
import random
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from DACF import CAGovernance, create_app


class GencaTests(unittest.TestCase):
    PATH = '/v1/algorithm/genca'

    def test_openapi_numbers_follow_election_first_workflow(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = create_app(directory).openapi()['paths']
            expected = ('genca', 'instance', 'global-setup', 'auth-setup', 'keygen',
                        'hybrid-encrypt', 'hybrid-decrypt', 'key-update', 'key-revoke')
            self.assertEqual(tuple(path.rsplit('/', 1)[-1] for path in paths), expected)
            self.assertEqual([paths['/v1/algorithm/' + action]['post']['summary'].split()[0]
                              for action in expected], ['API-%02d' % number for number in range(1, 10)])

    def init(self, client):
        with patch('ca_governance.random.SystemRandom', return_value=random.Random(42)):
            response = client.post(self.PATH, json={'action': 'init',
                'authorities': ['AA1', 'AA2', 'AA3'], 'time': 0,
                'election_timeout_min_ms': 100, 'election_timeout_max_ms': 500,
                'heartbeat_interval_ms': 50})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def advance(self, client, timestamp):
        response = client.post(self.PATH, json={'action': 'advance', 'time': timestamp})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        return response.json()

    def test_fresh_system_requires_ca_then_instance_then_global_and_each_aa(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(directory)) as client:
                self.assertEqual(client.post('/v1/algorithm/instance').status_code, 409)
                self.assertEqual(client.post('/v1/algorithm/global-setup').status_code, 409)
                self.assertEqual(client.post('/v1/algorithm/auth-setup', json={'name': 'AA1'}).status_code, 409)
                with client.app.state.service.db() as conn:
                    self.assertIsNone(conn.execute("SELECT value FROM meta WHERE key='gp'").fetchone())
                self.init(client)
                self.assertEqual(client.post('/v1/algorithm/instance').status_code, 409)
                elected = self.advance(client, 1000)
                self.assertIsNotNone(elected['CA'])
                self.assertEqual(client.post('/v1/algorithm/global-setup').status_code, 409)
                self.assertEqual(client.post('/v1/algorithm/instance').status_code, 200)
                self.assertEqual(client.post('/v1/algorithm/auth-setup', json={'name': 'AA1'}).status_code, 409)
                leader = elected['CA']
                client.post(self.PATH, json={'action': 'set-online', 'authority': leader, 'online': False})
                self.assertEqual(client.post('/v1/algorithm/global-setup').status_code, 409)
                self.assertIsNotNone(self.advance(client, 2000)['CA'])
                gp = client.post('/v1/algorithm/global-setup')
                self.assertEqual(gp.status_code, 200, gp.text)
                self.assertEqual(client.post('/v1/algorithm/auth-setup', json={'name': 'OUTSIDE'}).status_code, 422)
                for name in ('AA1', 'AA2', 'AA3'):
                    if name == leader:
                        client.post(self.PATH, json={'action': 'set-online', 'authority': name, 'online': True})
                    response = client.post('/v1/algorithm/auth-setup', json={'name': name})
                    self.assertEqual(response.status_code, 201, response.text)
                status = client.post(self.PATH, json={'action': 'status'}).json()
                self.assertTrue(status['instance_initialized'])
                self.assertTrue(status['gp_initialized'])
                self.assertEqual(status['initialized_authorities'], ['AA1', 'AA2', 'AA3'])
                key = client.post('/v1/algorithm/keygen', json={'gid': 'READER',
                    'attributes': ['ROLE:STUDENT@AA1', 'DEGREE:PHD@AA2'], 'time': 100})
                self.assertEqual(key.status_code, 201, key.text)
                encrypted = client.post('/v1/algorithm/hybrid-encrypt', json={'DO_id': 'OWNER',
                    'policy_str': '(ROLE:STUDENT@AA1 and DEGREE:PHD@AA2)', 'plaintext': 'ordered flow'})
                self.assertEqual(encrypted.status_code, 201, encrypted.text)
                hybrid = encrypted.json()['hybrid_ct']
                exported = {name: hybrid[name] for name in
                    ('key_ct', 'key_ct_hash', 'data_ct_addr', 'data_ct_hash')}
                decoded = client.post('/v1/algorithm/hybrid-decrypt', json={
                    'user_key': key.json()['user_key'], 'hybrid_ct': exported})
                self.assertEqual(decoded.status_code, 200, decoded.text)
                self.assertEqual(decoded.json()['plaintext'], 'ordered flow')
            with TestClient(create_app(directory)) as client:
                self.assertEqual(client.post('/v1/algorithm/global-setup').json(), gp.json())
                self.assertEqual(client.post('/v1/algorithm/instance').status_code, 200)

    def test_initial_state_election_failover_and_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(directory)) as client:
                initial = self.init(client)
                self.assertIsNone(initial['CA'])
                self.assertEqual(initial['term'], 0)
                self.assertTrue(all(node['role'] == 'AA' for node in initial['nodes'].values()))
                elected = self.advance(client, 1000)
                leader = elected['CA']
                self.assertIsNotNone(leader)
                votes = [event for event in elected['events'] if event['type'] == 'elected']
                self.assertGreaterEqual(len(votes[0]['votes']), 2)
                offline = client.post(self.PATH, json={'action': 'set-online',
                                                      'authority': leader, 'online': False})
                self.assertEqual(offline.status_code, 200)
                self.assertIsNone(offline.json()['CA'])
                replacement = self.advance(client, 2000)
                self.assertNotEqual(replacement['CA'], leader)
                self.assertIsNotNone(replacement['CA'])
                self.assertGreater(replacement['term'], elected['term'])
                rejoined = client.post(self.PATH, json={'action': 'set-online',
                                                       'authority': leader, 'online': True}).json()
                self.assertEqual(rejoined['CA'], replacement['CA'])
                self.assertEqual(rejoined['nodes'][leader]['role'], 'AA')
                with client.app.state.service.db() as conn:
                    saved = json.loads(conn.execute(
                        "SELECT value FROM meta WHERE key='ca_simulation'").fetchone()[0])
            with TestClient(create_app(directory)) as client:
                status = client.post(self.PATH, json={'action': 'status'}).json()
                self.assertEqual(status['nodes'], saved['nodes'])
                self.assertGreaterEqual(status['time'], 2000)
                self.assertEqual(self.advance(client, 3000)['CA'], replacement['CA'])

    def test_real_time_election_and_failover_without_requests(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(directory)) as client:
                self.init(client)

                def await_persisted_ca(previous=None):
                    end = time.monotonic() + 2
                    while time.monotonic() < end:
                        with client.app.state.service.db() as conn:
                            saved = json.loads(conn.execute(
                                "SELECT value FROM meta WHERE key='ca_simulation'").fetchone()[0])
                        snapshot = CAGovernance.restore(saved).snapshot()
                        if snapshot['CA'] is not None and snapshot['CA'] != previous:
                            return snapshot
                        time.sleep(0.02)
                    self.fail('Background clock did not elect a CA within 2 seconds.')

                first = await_persisted_ca()
                self.assertGreaterEqual(first['time'], 100)
                offline = client.post(self.PATH, json={'action': 'set-online',
                    'authority': first['CA'], 'online': False}).json()
                self.assertIsNone(offline['CA'])
                replacement = await_persisted_ca(first['CA'])
                self.assertGreater(replacement['term'], first['term'])

    def test_clock_resumes_from_persisted_deadlines_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(directory)) as client:
                self.init(client)
            time.sleep(0.6)
            with TestClient(create_app(directory)) as client:
                resumed = client.post(self.PATH, json={'action': 'status'}).json()
                self.assertIsNone(resumed['CA'])
                self.assertLess(resumed['time'], 100)
                end = time.monotonic() + 2
                snapshot = None
                while time.monotonic() < end:
                    snapshot = client.post(self.PATH, json={'action': 'status'}).json()
                    if snapshot['CA'] is not None:
                        break
                    time.sleep(0.02)
                self.assertIsNotNone(snapshot['CA'])

    def test_validation_conflicts_and_failed_commit_are_atomic(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(directory), raise_server_exceptions=False) as client:
                self.assertEqual(client.post(self.PATH, json={'action': 'status'}).status_code, 409)
                self.assertEqual(client.post(self.PATH, json={'action': 'init',
                    'authorities': ['AA1', 'AA1']}).status_code, 422)
                self.init(client)
                before = client.post(self.PATH, json={'action': 'status'}).json()
                too_far = before['time'] + 120000
                bad = ({}, {'time': 100}, {'action': []}, {'action': 'status', 'time': 0},
                       {'action': 'advance', 'time': True}, {'action': 'advance', 'time': 1.0},
                       {'action': 'advance', 'time': too_far}, {'action': 'advance', 'time': -1},
                       {'action': 'set-online', 'authority': [], 'online': False},
                       {'action': 'set-online', 'authority': 'AA1', 'online': 0},
                       {'action': 'set-online', 'authority': 'missing', 'online': False})
                for body in bad:
                    with self.subTest(body=body):
                        self.assertEqual(client.post(self.PATH, json=body).status_code, 422)
                self.assertEqual(client.post(self.PATH, json={'action': 'init',
                    'authorities': ['OTHER1', 'OTHER2']}).status_code, 409)
                after = client.post(self.PATH, json={'action': 'status'}).json()
                self.assertGreaterEqual(after['time'], before['time'])
                self.assertLess(after['time'] - before['time'], 1000)
                with patch.object(client.app.state.service, '_meta_put', side_effect=RuntimeError('database failure')):
                    self.assertEqual(client.post(self.PATH, json={
                        'action': 'advance', 'time': 1000}).status_code, 500)
                after = client.post(self.PATH, json={'action': 'status'}).json()
                self.assertLess(after['time'], 1000)
                self.advance(client, 1000)
                self.assertEqual(client.post(self.PATH, json={'action': 'advance', 'time': 999}).status_code, 422)
                schema = client.app.openapi()['components']['schemas']['GencaRequest']
                self.assertEqual(len(schema['oneOf']), 4)
                self.assertTrue(all(option['additionalProperties'] is False for option in schema['oneOf']))

    def test_lost_majority_has_no_usable_ca_and_recovers(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(directory)) as client:
                self.init(client)
                self.advance(client, 1000)
                for name in ['AA1', 'AA2']:
                    client.post(self.PATH, json={'action': 'set-online', 'authority': name, 'online': False})
                minority = self.advance(client, 2000)
                self.assertFalse(minority['quorum_available'])
                self.assertIsNone(minority['CA'])
                client.post(self.PATH, json={'action': 'set-online', 'authority': 'AA1', 'online': True})
                self.assertIsNotNone(self.advance(client, 3000)['CA'])

    def test_existing_parameters_keys_and_ciphertext_survive_elections(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(directory)) as client:
                self.init(client)
                elected = self.advance(client, 1000)
                self.assertEqual(client.post('/v1/algorithm/instance').status_code, 200)
                gp = client.post('/v1/algorithm/global-setup').json()['gp']
                self.assertEqual(client.post('/v1/algorithm/auth-setup', json={'name': 'AA1'}).status_code, 201)
                key = client.post('/v1/algorithm/keygen', json={'gid': 'USER',
                    'attributes': ['ROLE:STUDENT@AA1'], 'time': 100}).json()['user_key']
                response = client.post('/v1/algorithm/hybrid-encrypt', json={'DO_id': 'OWNER',
                    'policy_str': 'ROLE:STUDENT@AA1', 'plaintext': 'election preserves old ciphertext'})
                self.assertEqual(response.status_code, 201, response.text)
                hybrid = response.json()['hybrid_ct']
                exported = {name: hybrid[name] for name in
                            ('key_ct', 'key_ct_hash', 'data_ct_addr', 'data_ct_hash')}
                client.post(self.PATH, json={'action': 'set-online', 'authority': elected['CA'], 'online': False})
                self.assertIsNotNone(self.advance(client, 2000)['CA'])
                self.assertEqual(client.post('/v1/algorithm/global-setup').json()['gp'], gp)
            with TestClient(create_app(directory)) as client:
                restored = client.post('/v1/algorithm/hybrid-decrypt',
                                       json={'user_key': key, 'hybrid_ct': exported})
                self.assertEqual(restored.status_code, 200, restored.text)
                self.assertEqual(restored.json()['plaintext'], 'election preserves old ciphertext')
                self.assertEqual(client.post('/v1/algorithm/global-setup').json()['gp'], gp)


if __name__ == '__main__':
    unittest.main()
