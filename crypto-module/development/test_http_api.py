"""HTTP security, disabled-route and persistence tests using temporary databases."""
import base64
from copy import deepcopy
from development.test_algorithm_api import decryption_body
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx

from DACF import create_app
import DACF as algorithm


class HttpApiTests(unittest.TestCase):
    PREFIX = '/v1/algorithm/'

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.client = TestClient(create_app(self.temp.name, max_bytes=2048, legacy_setup=True,
                                           cors_origins=['https://frontend.example']))
        self.client.__enter__()
        self.addCleanup(lambda: self.client.__exit__(None, None, None))
        response = self.client.post(self.PREFIX + 'instance')
        self.gp = self.client.post(self.PREFIX + 'global-setup').json()['gp']
        self.assertEqual(self.client.post(self.PREFIX + 'auth-setup',
            json={'name': 'UT'}).status_code, 201)
        self.issued = self.issue('USER', ['ROLE:STUDENT@UT', 'DEGREE:PHD@UT'])
        self.headers = {}

    def issue(self, gid, attributes):
        result = self.client.post(self.PREFIX + 'keygen',
            json={'gid': gid, 'attributes': attributes,
                  'time': 1700000000})
        self.assertEqual(result.status_code, 201, result.text)
        self.assertEqual(result.headers['cache-control'], 'no-store')
        return result.json()

    def encrypt(self, **body):
        body.setdefault('DO_id', 'USER')
        body.setdefault('policy_str', '(ROLE:STUDENT@UT and DEGREE:PHD@UT)')
        result = self.client.post(self.PREFIX + 'hybrid-encrypt', headers=self.headers, json=body)
        self.assertEqual(result.status_code, 201, result.text)
        return result.json()

    def decrypt(self, encrypted, issued=None):
        return self.client.post(self.PREFIX + 'hybrid-decrypt',
            json=decryption_body(issued or self.issued, encrypted), headers={})

    def test_parameterless_routes_accept_only_empty_body(self):
        expected = {'instance': {'curve': 'MNT224', 'verbose': False,
                                 'serialization': 'dacf-json-v1'},
                    'global-setup': {'gp': self.gp}}
        for action, body in expected.items():
            for headers in ({}, {'Content-Length': '0'},
                            {'Content-Type': 'application/json'},
                            {'Content-Type': 'text/plain', 'Authorization': 'Bearer ignored'}):
                with self.subTest(action=action, headers=headers):
                    result = self.client.post(self.PREFIX + action, headers=headers)
                    self.assertEqual(result.status_code, 200, result.text)
                    self.assertEqual(result.json(), body)
                    self.assertEqual(result.headers['cache-control'], 'no-store')
            result = self.client.post(self.PREFIX + action, content=b'')
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json(), body)

    def test_parameterless_routes_reject_all_nonempty_payloads_without_mutation(self):
        service = self.client.app.state.service
        with service.db() as conn:
            before = {table: conn.execute('SELECT * FROM ' + table).fetchall()
                      for table in ('meta', 'authorities')}
        for action in ('instance', 'global-setup'):
            for content in (b'{}', b' { } ', b'null', b'[]', b'0', b'false', b'""',
                            b' ', b'\r\n', b'not JSON', b'\x00\xff', b'{"gp":{}}',
                            b'{"context_id":null}'):
                for content_type in ('application/json', 'text/plain'):
                    with self.subTest(action=action, content=content, content_type=content_type):
                        response = self.client.post(self.PREFIX + action, content=content,
                                                    headers={'Content-Type': content_type})
                        self.assertEqual(response.status_code, 422, response.text)
                        self.assertEqual(response.json()['error']['code'], 'HTTP_422')
                        self.assertEqual(response.headers['cache-control'], 'no-store')
            result = self.client.post(self.PREFIX + action, json={})
            self.assertEqual(result.status_code, 422, result.text)
        with service.db() as conn:
            for table, rows in before.items():
                self.assertEqual(conn.execute('SELECT * FROM ' + table).fetchall(), rows)
            self.assertEqual({row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}, {'meta', 'authorities'})
        self.assertEqual(self.client.post(self.PREFIX + 'global-setup').json()['gp'], self.gp)

    def test_parameterless_routes_retain_size_method_and_path_errors(self):
        for action in ('instance', 'global-setup'):
            path = self.PREFIX + action
            for method in ('GET', 'PUT', 'PATCH', 'DELETE'):
                with self.subTest(action=action, method=method):
                    response = self.client.request(method, path)
                    self.assertEqual(response.status_code, 405, response.text)
                    self.assertEqual(response.json()['error']['code'], 'HTTP_405')
            response = self.client.post(path, content=b'x' * 70000)
            self.assertEqual(response.status_code, 413, response.text)
            self.assertEqual(response.json()['error']['code'], 'HTTP_413')
            response = self.client.post(path + '/unknown')
            self.assertEqual(response.status_code, 404, response.text)
            self.assertEqual(response.json()['error']['code'], 'HTTP_404')

    def test_other_six_routes_still_require_json_business_input(self):
        for action in ('auth-setup', 'keygen', 'key-update', 'key-revoke',
                       'hybrid-encrypt', 'hybrid-decrypt'):
            for content in (b'', b' ', b'null', b'[]', b'{}', b'not JSON'):
                with self.subTest(action=action, content=content):
                    response = self.client.post(self.PREFIX + action, content=content)
                    self.assertEqual(response.status_code, 422, response.text)
                    self.assertEqual(response.json()['error']['code'], 'HTTP_422')
        encrypted = self.encrypt(plaintext='service works after invalid empty input')
        self.assertEqual(self.decrypt(encrypted).json()['plaintext'],
                         'service works after invalid empty input')

    def test_parameterless_routes_openapi_does_not_generate_json_body(self):
        schema = self.client.app.openapi()
        for action in ('instance', 'global-setup'):
            operation = schema['paths'][self.PREFIX + action]['post']
            self.assertNotIn('requestBody', operation)
            self.assertIn('200', operation['responses'])
            self.assertIn('422', operation['responses'])
        for action in ('auth-setup', 'keygen', 'key-update', 'key-revoke',
                       'hybrid-encrypt', 'hybrid-decrypt'):
            self.assertTrue(schema['paths'][self.PREFIX + action]['post']['requestBody']['required'])
        for name in ('InstanceRequest', 'GlobalSetupRequest'):
            self.assertNotIn(name, schema['components']['schemas'])

    def test_all_routes_limit_chunked_input_and_recover_after_rejection(self):
        for action in ('instance', 'global-setup', 'auth-setup', 'keygen',
                       'key-update', 'key-revoke', 'hybrid-encrypt', 'hybrid-decrypt'):
            with self.subTest(action=action):
                response = self.client.post(self.PREFIX + action,
                    content=iter((b'x' * 35000, b'x' * 35000)))
                self.assertEqual(response.status_code, 413, response.text)
                self.assertEqual(response.json()['error']['code'], 'HTTP_413')
                self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertEqual(self.client.post(self.PREFIX + 'global-setup').json()['gp'], self.gp)
        encrypted = self.encrypt(plaintext='works after oversized chunked requests')
        self.assertEqual(self.decrypt(encrypted).json()['plaintext'],
                         'works after oversized chunked requests')

    def test_algorithm_routes_and_closed_routes_cannot_mutate_state(self):
        expected = {self.PREFIX + action for action in (
            'instance', 'global-setup', 'auth-setup', 'keygen', 'key-update',
            'key-revoke', 'hybrid-encrypt', 'hybrid-decrypt', 'genca')}
        self.assertEqual({route.path for route in self.client.app.routes}, expected)
        self.assertEqual(set(self.client.app.openapi()['paths']), expected)
        encrypted = self.encrypt(plaintext='state must survive disabled calls')
        closed = [
            ('GET', '/health'), ('GET', '/docs'), ('GET', '/docs/oauth2-redirect'),
            ('GET', '/redoc'), ('GET', '/openapi.json'),
            ('POST', '/v1/authorities'), ('POST', '/v1/user-keys'),
            ('DELETE', '/v1/user-keys/' + '0' * 32),
            ('POST', '/v1/encrypt'), ('POST', '/v1/encrypt/file'),
            ('POST', self.PREFIX + 'hybrid-encrypt/file'),
            ('POST', '/v1/ciphertexts/' + '1' * 32 + '/decrypt'),
            ('POST', '/v1/ciphertexts/' + '1' * 32 + '/download'),
        ]
        for method, path in closed:
            for headers in ({}, self.headers):
                with self.subTest(method=method, path=path, authenticated=bool(headers)):
                    response = self.client.request(method, path, headers=headers)
                    self.assertEqual(response.status_code, 404, response.text)
                    self.assertEqual(response.json()['error']['code'], 'HTTP_404')
        self.assertEqual(self.decrypt(encrypted).status_code, 200)
        service = self.client.app.state.service
        with service.db() as conn:
            self.assertEqual({row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('users','ciphertexts')")}, set())
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM authorities').fetchone()[0], 1)
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM sm4_ciphertexts').fetchone()[0], 1)

    def test_no_token_required_but_attribute_policy_is_enforced(self):
        self.assertEqual(self.client.post(self.PREFIX + 'hybrid-encrypt', json={}).status_code, 422)
        encrypted = self.encrypt(plaintext='private')
        for gid, attributes in (('WRONG', ['ROLE:TEACHER@UT', 'DEGREE:PHD@UT']),
                                ('MISSING', ['ROLE:STUDENT@UT'])):
            issued = self.issue(gid, attributes)
            response = self.decrypt(encrypted, issued)
            self.assertEqual(response.status_code, 403, response.text)
        for headers in ({}, {'Authorization': 'Bearer invalid'}, {'Authorization': 'Basic ignored'}):
            response = self.client.post(self.PREFIX + 'hybrid-decrypt', json=decryption_body(self.issued, encrypted), headers=headers)
            self.assertEqual(response.status_code, 200, response.text)

    def test_invalid_inputs_limits_and_cors(self):
        for body in ({'policy_str': 'ROLE:STUDENT@UT'},
                     {'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'x', 'data_base64': 'eA=='},
                     {'policy_str': 'ROLE:STUDENT@UT', 'data_base64': 'not base64'},
                     {'policy_str': 'ROLE:STUDENT@UNKNOWN', 'plaintext': 'x'},
                     {'policy_str': 'ROLE:STUDENT@UT OR 1=1', 'plaintext': 'x'},
                     {'policy_str': '(ROLE:STUDENT@UT', 'plaintext': 'x'},
                     {'policy_str': 'ROLE:STUDENT@UT or or ROLE:TEACHER@UT', 'plaintext': 'x'}):
            body.update(DO_id='USER')
            response = self.client.post(self.PREFIX + 'hybrid-encrypt', json=body, headers=self.headers)
            self.assertEqual(response.status_code, 422, response.text)
        body = {'DO_id': 'USER', 'policy_str': 'ROLE:STUDENT@UT',
                'plaintext': 'x' * 2049}
        self.assertEqual(self.client.post(self.PREFIX + 'hybrid-encrypt', json=body,
                                         headers=self.headers).status_code, 413)
        self.assertEqual(self.client.post(self.PREFIX + 'hybrid-encrypt', content=b'x' * 80000,
                                         headers=self.headers).status_code, 413)
        result = self.client.options(self.PREFIX + 'hybrid-encrypt', headers={
            'Origin': 'https://frontend.example', 'Access-Control-Request-Method': 'POST',
            'Access-Control-Request-Headers': 'content-type'})
        self.assertEqual(result.headers['access-control-allow-origin'], 'https://frontend.example')
        self.assertEqual(result.headers['access-control-allow-methods'], 'POST')
        encrypted = self.encrypt(plaintext='missing storage')
        encrypted['hybrid_ct']['data_ct_addr'] = 'db://sm4_ciphertexts/9223372036854775807'
        self.assertEqual(self.decrypt(encrypted).status_code, 404)

    def test_or_policies_both_branches_values_and_nested_cross_authority(self):
        response = self.client.post(self.PREFIX + 'auth-setup', json={'name': 'ORG'})
        self.assertEqual(response.status_code, 201)
        cases = [
            ('(ROLE:STUDENT@UT or DEGREE:PHD@UT)', ['ROLE:STUDENT@UT'], 200),
            ('(ROLE:STUDENT@UT or DEGREE:PHD@UT)', ['DEGREE:PHD@UT'], 200),
            ('(ROLE:STUDENT@UT or DEGREE:PHD@UT)', ['ROLE:TEACHER@UT', 'DEGREE:PHD@UT'], 200),
            ('(ROLE:STUDENT@UT or DEGREE:PHD@UT)', ['ROLE:TEACHER@UT', 'DEGREE:MSC@UT'], 403),
            ('(ROLE:STUDENT@UT or DEGREE:PHD@UT)', ['TEAM:DEV@ORG'], 403),
            ('(ROLE:STUDENT@UT or ROLE:TEACHER@UT)', ['ROLE:TEACHER@UT'], 200),
            ('(ROLE:STUDENT@UT or ROLE:TEACHER@UT)', ['ROLE:VISITOR@UT'], 403),
            ('((ROLE:STUDENT@UT or DEGREE:PHD@UT) and TEAM:DEV@ORG)',
             ['ROLE:TEACHER@UT', 'DEGREE:PHD@UT', 'TEAM:DEV@ORG'], 200),
            ('((ROLE:STUDENT@UT and DEGREE:PHD@UT) or TEAM:DEV@ORG)', ['TEAM:DEV@ORG'], 200),
            ('((ROLE:STUDENT@UT or DEGREE:PHD@UT) and TEAM:DEV@ORG)', ['DEGREE:PHD@UT'], 403),
            ('((ROLE:STUDENT@UT and DEGREE:MSC@UT) or (ROLE:STUDENT@UT and DEGREE:PHD@UT))',
             ['ROLE:STUDENT@UT', 'DEGREE:PHD@UT'], 200),
        ]
        for index, (policy, attrs, status) in enumerate(cases):
            with self.subTest(policy=policy, attributes=attrs):
                key = self.issue('OR%d' % index, attrs)
                encrypted = self.encrypt(plaintext='OR 中文', policy_str=policy)
                response = self.decrypt(encrypted, key)
                self.assertEqual(response.status_code, status, response.text)
                if status == 200:
                    self.assertEqual(response.json(), {'type': 'text', 'plaintext': 'OR 中文'})
                else:
                    self.assertNotIn('plaintext', response.json())

    def test_or_remains_usable_after_reissue_and_restart(self):
        encrypted = self.encrypt(plaintext='OR history', policy_str='(ROLE:STUDENT@UT or DEGREE:PHD@UT)')
        body = {'gid': 'USER', 'attributes': ['DEGREE:PHD@UT'], 'time': 1800000000}
        for action in ('key-update', 'key-revoke'):
            response = self.client.post(self.PREFIX + action, json=body)
            self.assertEqual(response.status_code, 200, response.text)
            self.issued = response.json()
            self.assertEqual(self.decrypt(encrypted).status_code, 200)
        self.client.__exit__(None, None, None)
        self.client = TestClient(create_app(self.temp.name, legacy_setup=True))
        self.client.__enter__()
        response = self.decrypt(encrypted)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['plaintext'], 'OR history')
        response = self.client.post(self.PREFIX + 'key-revoke', json=dict(body, attributes=['ROLE:VISITOR@UT']))
        self.assertEqual(response.status_code, 200, response.text)
        self.issued = response.json()
        self.assertEqual(self.decrypt(encrypted).status_code, 403)

    def test_or_file_fallback_restores_correct_content(self):
        encrypted = self.encrypt(policy_str='(ROLE:TEACHER@UT or DEGREE:PHD@UT)',
                                 filename='OR文件.bin', data_base64='AP+A')
        response = self.decrypt(encrypted)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {'type': 'file', 'filename': 'OR文件.bin', 'data_base64': 'AP+A'})

    def test_filename_requires_binary_content_and_validation(self):
        base = {'DO_id': 'USER', 'policy_str': 'ROLE:STUDENT@UT'}
        for content in (
            {'filename': 'file.txt', 'plaintext': 'not a file'},
            {'filename': 'file.txt'}, {'filename': '', 'data_base64': ''},
            {'filename': '../outside.txt', 'data_base64': 'eA=='},
            {'filename': '/tmp/out.bin', 'data_base64': 'eA=='},
            {'filename': 'a\\b.txt', 'data_base64': 'eA=='},
            {'filename': 'a:b.txt', 'data_base64': 'eA=='},
            {'filename': 'a\n.txt', 'data_base64': 'eA=='},
            {'filename': 123, 'data_base64': 'eA=='},
            {'plaintext': [0, 255]}, {'plaintext': {'value': 'x'}}):
            response = self.client.post(self.PREFIX + 'hybrid-encrypt',
                                         json=dict(base, **content), headers=self.headers)
            self.assertEqual(response.status_code, 422, response.text)
        binary = bytes(range(256))
        for filename, expected_type in ((None, 'bytes'), ('中文视频.mp4', 'file')):
            encrypted = self.encrypt(data_base64=base64.b64encode(binary).decode('ascii'), filename=filename)
            result = self.decrypt(encrypted).json()
            self.assertEqual(result['type'], expected_type)
            self.assertEqual(result.get('filename'), filename)
            self.assertEqual(base64.b64decode(result['data_base64']), binary)

    def test_duplicate_state_and_invalid_attributes(self):
        self.assertEqual(self.client.post(self.PREFIX + 'auth-setup', json={
            'name': 'UT'}).status_code, 409)
        for attrs in ([], ['ROLE:STUDENT@UT', 'ROLE:TEACHER@UT'], ['ROLE:STUDENT@UNKNOWN']):
            result = self.client.post(self.PREFIX + 'keygen',
                json={'gid': 'NEW', 'attributes': attrs})
            self.assertEqual(result.status_code, 422, result.text)
        self.assertEqual(self.client.post(self.PREFIX + 'keygen', json={
            'gid': 'USER', 'attributes': ['ROLE:STUDENT@UT'],
            'time': 1700000000}).status_code, 201)

    def test_restart_preserves_old_keys_and_ciphertexts(self):
        encrypted = self.encrypt(plaintext='restart persistence')
        self.client.__exit__(None, None, None)
        self.client = TestClient(create_app(self.temp.name, legacy_setup=True))
        self.client.__enter__()
        result = self.decrypt(encrypted)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()['plaintext'], 'restart persistence')
        self.assertEqual((Path(self.temp.name) / 'api.sqlite3').stat().st_mode & 0o777, 0o600)

    def test_submitted_ciphertext_integrity_without_server_records(self):
        encrypted = self.encrypt(plaintext='untampered')
        self.assertEqual(self.decrypt(encrypted).status_code, 200)
        encrypted['hybrid_ct']['key_ct_hash'] = '0' * 64
        result = self.decrypt(encrypted)
        self.assertEqual(result.status_code, 409, result.text)

    def test_second_worker_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'one API worker'):
            with TestClient(create_app(self.temp.name, legacy_setup=True)):
                pass

    def test_algorithm_errors_use_explicit_status_and_unknown_errors_are_not_422(self):
        service = self.client.app.state.service
        transport = TestClient(self.client.app, raise_server_exceptions=False)
        self.addCleanup(transport.close)
        body = {'DO_id': 'USER',
                'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'not stored'}
        for error, status, code in (
            (algorithm.DACFValidationError('invalid input'), 422, 'HTTP_422'),
            (algorithm.DACFAccessDenied('missing attributes'), 403, 'HTTP_403'),
            (algorithm.DACFIntegrityError('invalid hash'), 409, 'HTTP_409'),
            (RuntimeError('private-internal-detail'), 500, 'INTERNAL_ERROR')):
            with self.subTest(status=status), patch.object(service.scheme, 'Encrypt', side_effect=error):
                response = transport.post(self.PREFIX + 'hybrid-encrypt', json=body, headers=self.headers)
                self.assertEqual(response.status_code, status, response.text)
                self.assertEqual(response.json()['error']['code'], code)
                self.assertEqual(response.headers['cache-control'], 'no-store')
                self.assertNotIn('private-internal-detail', response.text)
        with service.db() as conn:
            self.assertEqual({row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='sm4_ciphertexts'")}, set())

    def test_failed_reissue_does_not_invalidate_existing_key(self):
        service = self.client.app.state.service
        encrypted = self.encrypt(plaintext='old key remains valid')
        transport = TestClient(self.client.app, raise_server_exceptions=False)
        self.addCleanup(transport.close)
        for action, method in (('key-update', 'KeyUpdate'), ('key-revoke', 'KeyRevo')):
            for error, status in ((algorithm.DACFValidationError('invalid key'), 422),
                                  (RuntimeError('private-internal-detail'), 500)):
                with self.subTest(action=action, status=status), patch.object(
                        service.scheme, method, side_effect=error):
                    result = transport.post(self.PREFIX + action, json={
                        'gid': 'USER', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1800000000})
                    self.assertEqual(result.status_code, status, result.text)
                    self.assertNotIn('private-internal-detail', result.text)
                self.assertEqual(self.decrypt(encrypted).status_code, 200)

    def test_revoke_returns_client_key_without_deleting_sm4_data(self):
        encrypted = self.encrypt(plaintext='retained')
        service = self.client.app.state.service
        body = {'gid': 'USER',
                'attributes': ['ROLE:STUDENT@UT', 'DEGREE:PHD@UT'], 'time': 1900000000}
        with patch.object(service.scheme, 'KeyRevo', wraps=service.scheme.KeyRevo) as reissue:
            result = self.client.post(self.PREFIX + 'key-revoke', json=body)
            self.assertEqual(result.status_code, 200, result.text)
            data = result.json()
            self.assertEqual(set(data), {'user_key', 'updated'})
            self.assertTrue(data['updated'])
            reissue.assert_called_once()
            args = reissue.call_args[0]
            self.assertIs(args[0], service.gp)
            self.assertEqual(args[1], body['gid'])
            self.assertEqual(set(args[2]), {'UT'})
            self.assertEqual(args[3:], (body['attributes'], body['time']))
        self.assertNotEqual(data['user_key'], self.issued['user_key'])
        self.issued = data
        with service.db() as conn:
            self.assertEqual({row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('users','ciphertexts')")}, set())
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM sm4_ciphertexts').fetchone()[0], 1)
        self.client.__exit__(None, None, None)
        self.client = TestClient(create_app(self.temp.name, legacy_setup=True))
        self.client.__enter__()
        restored = self.decrypt(encrypted)
        self.assertEqual(restored.status_code, 200, restored.text)
        self.assertEqual(restored.json()['plaintext'], 'retained')

    def test_submitted_key_integrity_without_server_records(self):
        encrypted = self.encrypt(plaintext='cannot use corrupted key')
        submitted = deepcopy(self.issued)
        submitted['user_key']['sks']['ROLE@UT']['time'] += 1
        response = self.decrypt(encrypted, submitted)
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(self.decrypt(encrypted).status_code, 200)

    def test_decrypt_needs_only_exported_key_chain_metadata_and_sm4_storage(self):
        encrypted = self.encrypt(plaintext='independent of local key and mixed records')
        self.assertEqual(self.decrypt(encrypted).status_code, 200)
        service = self.client.app.state.service
        with service.db() as conn:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        self.assertEqual(tables, {'meta', 'authorities', 'sm4_ciphertexts'})
        self.client.__exit__(None, None, None)
        self.client = TestClient(create_app(self.temp.name, legacy_setup=True))
        self.client.__enter__()
        self.assertEqual(self.decrypt(encrypted).json()['plaintext'],
                         'independent of local key and mixed records')

    def test_malformed_exported_objects_fail_before_native_import(self):
        encrypted = self.encrypt(plaintext='strict imports')
        valid = decryption_body(self.issued, encrypted)
        service = self.client.app.state.service
        mutations = [
            lambda b: b.update(DO_id='USER'),
            lambda b: b.update(user_key_id='0' * 32),
            lambda b: b.update(ciphertext_id='1' * 32),
            lambda b: b.update(user_key='not a key object'),
            lambda b: b['hybrid_ct'].update(DO_id='USER'),
            lambda b: b['hybrid_ct'].update(data_ct=encrypted['hybrid_ct']['data_ct']),
            lambda b: b['hybrid_ct'].pop('data_ct_hash'),
            lambda b: b['user_key'].update(attr_names=['ROLE@UT', 'ROLE@UT']),
            lambda b: b['user_key'].update(access_pass=123),
            lambda b: b['user_key'].update(access_pass='9' * 79),
            lambda b: b['user_key']['sks']['ROLE@UT'].update(gid='OTHER'),
            lambda b: b['user_key']['sks']['ROLE@UT'].update(auth='OTHER'),
            lambda b: b['user_key']['sks']['ROLE@UT'].update(attr_name='OTHER@UT'),
            lambda b: b['user_key']['sks']['ROLE@UT'].update(time=True),
            lambda b: b['user_key']['sks']['ROLE@UT'].update(time=float('inf')),
            lambda b: b['user_key']['sks']['ROLE@UT'].update(time='  '),
            lambda b: b['user_key']['sks']['ROLE@UT'].update(PartialAttributeKeyHash='xyz'),
            lambda b: b['user_key']['sks']['ROLE@UT']['K'].update(group='G1'),
            lambda b: b['user_key']['sks']['ROLE@UT']['K'].update(encoding='pickle'),
            lambda b: b['hybrid_ct']['key_ct'].update(C0={'__element__': 'payload'}),
            lambda b: b['hybrid_ct']['key_ct']['C0'].update(value='not-base64'),
            lambda b: b['hybrid_ct']['key_ct']['C0'].update(value=base64.b64encode(b'3:AAAA').decode()),
            lambda b: b['hybrid_ct']['key_ct']['C0'].update(value=base64.b64encode(
                b'1:' + base64.b64decode(b['hybrid_ct']['key_ct']['C0']['value'])[2:]).decode()),
            lambda b: b['hybrid_ct']['key_ct']['C1'].pop('ROLE@UT'),
            lambda b: b['hybrid_ct']['key_ct']['C2'].update(UNEXPECTED={}),
            lambda b: b['hybrid_ct']['key_ct'].update(policy_name='invalid policy'),
            lambda b: b['hybrid_ct'].update(key_ct_hash='A' * 64),
        ]
        for address in ('/etc/passwd', 'sqlite:////etc/passwd#sm4_ciphertexts/1',
                        'https://example.com/data', 'db://sm4_ciphertexts/0',
                        'db://sm4_ciphertexts/9223372036854775808', 'api://ciphertexts/../file'):
            mutations.append(lambda b, address=address: b['hybrid_ct'].update(data_ct_addr=address))
        for index, mutate in enumerate(mutations):
            body = deepcopy(valid)
            mutate(body)
            with self.subTest(case=index), patch.object(service.group, 'deserialize') as decode:
                response = self.client.post(self.PREFIX + 'hybrid-decrypt', json=body)
                self.assertEqual(response.status_code, 422, response.text)
                decode.assert_not_called()
                self.assertNotIn('plaintext', response.json())
        self.assertEqual(self.decrypt(encrypted).status_code, 200)

    def test_submitted_and_downloaded_integrity_checks(self):
        encrypted = self.encrypt(plaintext='all hashes are verified')
        for path in (('hybrid_ct', 'key_ct_hash'), ('hybrid_ct', 'data_ct_hash'),
                     ('user_key', 'access_pass'),
                     ('user_key', 'sks', 'ROLE@UT', 'PartialAttributeKeyHash')):
            body = deepcopy(decryption_body(self.issued, encrypted))
            target = body
            for field in path[:-1]:
                target = target[field]
            target[path[-1]] = '0' if path[-1] == 'access_pass' else '0' * 64
            with self.subTest(path=path):
                response = self.client.post(self.PREFIX + 'hybrid-decrypt', json=body)
                self.assertEqual(response.status_code, 409, response.text)
                self.assertNotIn('plaintext', response.json())
        service = self.client.app.state.service
        row_id = int(encrypted['hybrid_ct']['data_ct_addr'].rsplit('/', 1)[1])
        with service.db() as conn:
            row = conn.execute('SELECT ciphertext FROM sm4_ciphertexts WHERE id=?', (row_id,)).fetchone()
            value = bytearray(row[0]); value[-1] ^= 1
            conn.execute('UPDATE sm4_ciphertexts SET ciphertext=? WHERE id=?', (bytes(value), row_id))
        self.assertEqual(self.decrypt(encrypted).status_code, 409)

    def test_transport_valid_but_invalid_gt_is_rejected_without_stopping_service(self):
        encrypted = self.encrypt(plaintext='native validation')
        body = deepcopy(decryption_body(self.issued, encrypted))
        element = body['hybrid_ct']['key_ct']['C0']
        raw = base64.b64decode(element['value'])
        size = len(base64.b64decode(raw.split(b':', 1)[1]))
        # Exact native type and binary length, but zero is not a GT group member.
        element['value'] = base64.b64encode(b'3:' + base64.b64encode(bytes(size))).decode('ascii')
        group = self.client.app.state.service.group
        with patch.object(group, 'deserialize', wraps=group.deserialize) as decode:
            result = self.client.post(self.PREFIX + 'hybrid-decrypt', json=body)
            self.assertEqual(result.status_code, 422, result.text)
            self.assertTrue(decode.called)
        self.assertEqual(self.decrypt(encrypted).status_code, 200)

    def test_keys_issued_with_different_global_parameters_cannot_decrypt_original_ciphertext(self):
        encrypted = self.encrypt(plaintext='matching key and ciphertext parameters')
        service = self.client.app.state.service
        other_gp = service.scheme.GlobalSetup()
        other_key = service.scheme.KeyGen(other_gp, 'USER',
            {name: pair[1] for name, pair in service.authorities.items()},
            ['ROLE:STUDENT@UT', 'DEGREE:PHD@UT'], 1700000000)
        body = decryption_body(self.issued, encrypted)
        body['user_key'] = algorithm._api_value(other_key, service.group)
        response = self.client.post(self.PREFIX + 'hybrid-decrypt', json=body)
        self.assertEqual(response.status_code, 403, response.text)
        self.assertEqual(self.decrypt(encrypted).status_code, 200)

    def test_legacy_locator_is_rejected_without_local_ciphertext_mapping(self):
        encrypted = self.encrypt(plaintext='legacy address is no longer stored')
        legacy = deepcopy(encrypted)
        legacy['hybrid_ct']['data_ct_addr'] = 'api://ciphertexts/' + '0' * 32
        self.assertEqual(self.decrypt(legacy).status_code, 422)
        self.assertEqual(self.decrypt(encrypted).status_code, 200)

    def test_decrypt_storage_failure_returns_generic_500(self):
        encrypted = self.encrypt(plaintext='storage errors are not access denial')
        transport = TestClient(self.client.app, raise_server_exceptions=False)
        self.addCleanup(transport.close)
        with patch.object(algorithm, 'downloaddata', side_effect=RuntimeError('private storage detail')):
            response = transport.post(self.PREFIX + 'hybrid-decrypt', json=decryption_body(self.issued, encrypted))
        self.assertEqual(response.status_code, 500)
        self.assertNotIn('private storage detail', response.text)
        self.assertNotIn('plaintext', response.json())

    def test_new_request_openapi_describes_all_nested_inputs(self):
        schemas = self.client.app.openapi()['components']['schemas']
        expected = {
            'HybridDecryptRequest': {'user_key', 'hybrid_ct'},
            'UserKey': {'gid', 'attr_names', 'sks', 'access_pass'},
            'PartialAttributeKey': {'gid', 'auth', 'attr_name', 'K', 'KP', 'PartialAttributeKeyHash', 'time'},
            'HybridCiphertextInput': {'key_ct', 'key_ct_hash', 'data_ct_addr', 'data_ct_hash'},
            'KeyCiphertext': {'policy_name', 'C0', 'C1', 'C2', 'C3', 'C4'},
        }
        for name, fields in expected.items():
            self.assertEqual(set(schemas[name]['properties']), fields)
            self.assertEqual(set(schemas[name]['required']), fields)
            self.assertFalse(schemas[name]['additionalProperties'])
        encrypted = self.encrypt(plaintext='old keys remain exported')
        original = deepcopy(self.issued)
        response = self.client.post(self.PREFIX + 'key-revoke', json={
            'gid': 'USER', 'attributes': ['ROLE:TEACHER@UT'], 'time': 1900000000})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.decrypt(encrypted, response.json()).status_code, 403)
        self.assertEqual(self.decrypt(encrypted, original).status_code, 200)

    def test_invalid_limits_fail_at_configuration_time(self):
        for limit in (0, -1, True, 1.5, '1024'):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                create_app(self.temp.name, max_bytes=limit)

    def test_dacf_uvicorn_entry_point_over_real_http(self):
        with tempfile.TemporaryDirectory(prefix='dacf-http-') as directory, socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(8)
            port = listener.getsockname()[1]
            env = dict(os.environ, DACF_DATA_DIR=directory, DACF_MAX_BYTES='2048',
                       DACF_CORS_ORIGINS='https://frontend.example', PYTHONDONTWRITEBYTECODE='1')
            env.pop('DACF_ADMIN_TOKEN', None)
            process = None

            def stop():
                if process is not None:
                    process.terminate()
                    try:
                        process.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate(timeout=5)

            def start():
                return subprocess.Popen([
                    sys.executable, '-B', '-m', 'uvicorn', 'DACF:app',
                    '--fd', str(listener.fileno()), '--workers', '1', '--log-level', 'warning',
                    '--limit-concurrency', '16', '--timeout-keep-alive', '5',
                ], cwd=str(Path(__file__).resolve().parents[1]), env=env,
                    pass_fds=(listener.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            try:
                process = start()
                with httpx.Client(base_url='http://127.0.0.1:%d' % port, timeout=2.0,
                                  headers={'Connection': 'close'}, trust_env=False) as client:
                    def ready():
                        deadline = time.monotonic() + 15
                        while True:
                            self.assertIsNone(process.poll(), 'Uvicorn exited during startup.')
                            try:
                                response = client.post(self.PREFIX + 'genca', json={'action': 'status'})
                                self.assertIn(response.status_code, (200, 409), response.text)
                                return
                            except httpx.TransportError:
                                if time.monotonic() >= deadline:
                                    self.fail('Uvicorn did not become ready within 15 seconds.')
                                time.sleep(0.05)

                    def post(action, body, expected, headers=None):
                        payload = {} if body is None else {'json': body}
                        result = client.post(self.PREFIX + action, headers=headers, **payload)
                        self.assertEqual(result.status_code, expected, result.text)
                        self.assertEqual(result.headers['cache-control'], 'no-store')
                        return result.json()

                    ready()
                    post('genca', {'action': 'init', 'authorities': ['UT', 'AA2', 'AA3']}, 200)
                    elected = post('genca', {'action': 'advance', 'time': 1000}, 200)
                    self.assertIsNotNone(elected['CA'])
                    # Exercise real HTTP framing, including chunked requests.
                    for action in ('instance', 'global-setup'):
                        path = self.PREFIX + action
                        self.assertEqual(client.post(path).status_code, 200)
                        self.assertEqual(client.post(path, headers={'Content-Type': 'application/json'}).status_code, 200)
                        for content in (b'{}', b'null', b' ', b'not JSON'):
                            response = client.post(path, content=content)
                            self.assertEqual(response.status_code, 422, response.text)
                            self.assertEqual(response.json()['error']['code'], 'HTTP_422')
                        response = client.post(path, content=iter((b'', b'{', b'}')))
                        self.assertEqual(response.request.headers['transfer-encoding'], 'chunked')
                        self.assertEqual(response.status_code, 422, response.text)
                        response = client.post(path, content=iter(()))
                        self.assertEqual(response.status_code, 200, response.text)
                        response = client.post(path, content=b'x' * 70000)
                        self.assertEqual(response.status_code, 413, response.text)
                        self.assertEqual(response.json()['error']['code'], 'HTTP_413')
                        response = client.post(path, content=iter((b'x' * 35000, b'x' * 35000)))
                        self.assertEqual(response.status_code, 413, response.text)
                        self.assertEqual(response.json()['error']['code'], 'HTTP_413')
                        self.assertEqual(client.get(path).status_code, 405)
                        self.assertEqual(client.post(path + '/unknown').status_code, 404)
                        self.assertEqual(client.options(path, headers={
                            'Origin': 'https://frontend.example', 'Access-Control-Request-Method': 'POST'
                        }).status_code, 200)
                    # The elected CA initializes gp before any AA key material.
                    post('auth-setup', {'name': 'UT'}, 201)
                    gp = post('global-setup', None, 200)['gp']
                    key = post('keygen', {'gid': 'LIVE', 'attributes': ['ROLE:STUDENT@UT'],
                                         'time': 1700000000}, 201)
                    encrypted = post('hybrid-encrypt', {'DO_id': 'OWNER', 'policy_str': 'ROLE:STUDENT@UT',
                        'data_base64': 'AP+A', 'filename': '图片.png'}, 201)
                    body = decryption_body(key, encrypted)
                    expected = {'type': 'file', 'filename': '图片.png', 'data_base64': 'AP+A'}
                    self.assertEqual(post('hybrid-decrypt', body, 200), expected)
                    updated = post('key-update', {'gid': 'LIVE', 'attributes': ['ROLE:STUDENT@UT'],
                                                  'time': 1800000000}, 200)
                    self.assertEqual(post('hybrid-decrypt', decryption_body(updated, encrypted), 200), expected)
                    reissued = post('key-revoke', {'gid': 'LIVE', 'attributes': ['ROLE:STUDENT@UT'],
                                                   'time': 1900000000}, 200)
                    self.assertEqual(set(reissued), set(updated))
                    self.assertEqual(post('hybrid-decrypt', decryption_body(reissued, encrypted), 200), expected)
                    or_key = post('keygen', {'gid': 'ORLIVE',
                        'attributes': ['ROLE:TEACHER@UT', 'DEGREE:PHD@UT'], 'time': 1900000000}, 201)
                    or_ct = post('hybrid-encrypt', {'DO_id': 'OWNER',
                        'policy_str': '(ROLE:STUDENT@UT or DEGREE:PHD@UT)', 'plaintext': 'live OR'}, 201)
                    or_body = decryption_body(or_key, or_ct)
                    self.assertEqual(post('hybrid-decrypt', or_body, 200), {'type': 'text', 'plaintext': 'live OR'})
                    wrong = decryption_body(key, or_ct)
                    wrong['user_key'] = post('keygen', {'gid': 'WRONG',
                        'attributes': ['ROLE:VISITOR@UT'], 'time': 1900000000}, 201)['user_key']
                    post('hybrid-decrypt', wrong, 403)
                    corrupted = deepcopy(or_body)
                    corrupted['hybrid_ct']['key_ct_hash'] = '0' * 64
                    post('hybrid-decrypt', corrupted, 409)
                    corrupted = deepcopy(or_body)
                    corrupted['user_key']['sks']['ROLE@UT']['time'] += 1
                    post('hybrid-decrypt', corrupted, 409)
                    post('hybrid-decrypt', dict(or_body, DO_id='OWNER'), 422)
                    post('hybrid-decrypt', {'user_key_id': '0' * 32,
                         'ciphertext_id': '1' * 32}, 422)
                    missing = deepcopy(or_body)
                    missing['hybrid_ct']['data_ct_addr'] = 'db://sm4_ciphertexts/9223372036854775807'
                    post('hybrid-decrypt', missing, 404)
                    self.assertEqual(client.get('/docs').status_code, 404)
                    self.assertEqual(client.get('/health').status_code, 404)
                    # Verify only retained state exists, then restart a real process.
                    stop()
                    with algorithm.sqlite3.connect(str(Path(directory) / 'api.sqlite3')) as conn:
                        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
                        self.assertEqual(tables, {'meta', 'authorities', 'sm4_ciphertexts'})
                    process = start()
                    ready()
                    self.assertEqual(post('global-setup', None, 200)['gp'], gp)
                    self.assertEqual(post('hybrid-decrypt', body, 200), expected)
                    self.assertEqual(post('hybrid-decrypt', or_body, 200), {'type': 'text', 'plaintext': 'live OR'})
                    post('hybrid-decrypt', wrong, 403)
            finally:
                stop()



if __name__ == '__main__':
    unittest.main()
