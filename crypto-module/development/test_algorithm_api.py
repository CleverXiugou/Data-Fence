"""Chapter 6 HTTP contracts, backed by the real Charm algorithms."""
import base64
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from DACF import create_app


def decryption_body(issued, encrypted):
    # Client-side copies of the exported key and blockchain projection.
    return {'user_key': issued['user_key'], 'hybrid_ct': {
        name: encrypted['hybrid_ct'][name] for name in (
            'key_ct', 'key_ct_hash', 'data_ct_addr', 'data_ct_hash')}}


class AlgorithmApiTests(unittest.TestCase):
    PREFIX = '/v1/algorithm/'

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.client = TestClient(create_app(self.temp.name, max_bytes=2048, legacy_setup=True))
        self.client.__enter__()
        self.addCleanup(lambda: self.client.__exit__(None, None, None))
        self.instance = self.post('instance', None, 200)
        self.gp = self.post('global-setup', None, 200)['gp']

    def post(self, action, body, status=201, headers=None):
        payload = {} if body is None else {'json': body}
        response = self.client.post(self.PREFIX + action, headers=headers, **payload)
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        result = response.json()
        for retired in ('context_id', 'access_token', 'token_type', 'user_key_id', 'ciphertext_id'):
            self.assertNotIn(retired, result)
        return result

    def provision(self):
        authority = self.post('auth-setup', {'name': 'UT'})
        issued = self.post('keygen', {'gid': 'USER_001',
                                     'attributes': ['ROLE:STUDENT@UT', 'DEGREE:PHD@UT'],
                                     'time': 1700000000})
        headers = {}
        return authority, issued, headers

    def test_http_service_uses_dacf_main_module(self):
        import DACF as algorithm
        self.assertEqual(create_app.__module__, 'DACF')
        self.assertFalse(Path(algorithm.__file__).with_name('test_api.py').exists())
        self.assertIs(type(self.client.app.state.service.scheme), algorithm.DACF)
        self.assertEqual(len(self.client.app.routes), 9)

    def test_large_policy_openapi_and_http_round_trip(self):
        # Large ciphertexts exceed the deliberately small limit used by other tests.
        self.client.app.state.service.max_bytes = 1024 * 1024
        schemas = self.client.app.openapi()['components']['schemas']
        ciphertext = schemas['KeyCiphertext']['properties']
        self.assertNotIn('maxLength', ciphertext['policy_name'])
        self.assertEqual(ciphertext['policy_name']['minLength'], 1)
        for name in ('C1', 'C2', 'C3', 'C4'):
            self.assertNotIn('maxProperties', ciphertext[name])
            self.assertEqual(ciphertext[name]['minProperties'], 1)

        self.post('auth-setup', {'name': 'UT'})
        attrs = ['ATTRIBUTE%d:VALUE_FOR_LARGE_POLICY@UT' % i for i in range(500)]
        issued = self.post('keygen', {'gid': 'LARGE_READER', 'attributes': attrs,
                                     'time': 1700000000})
        self.assertEqual(len(issued['user_key']['sks']), 500)
        policy = ' and '.join(attrs)
        self.assertGreater(len(policy), 4096)
        encrypted = self.post('hybrid-encrypt', {'DO_id': 'OWNER',
            'policy_str': policy, 'plaintext': '500 attributes over HTTP'})
        for name in ('C1', 'C2', 'C3', 'C4'):
            self.assertEqual(len(encrypted['hybrid_ct']['key_ct'][name]), 500)
        restored = self.post('hybrid-decrypt', decryption_body(issued, encrypted), 200)
        self.assertEqual(restored, {'type': 'text', 'plaintext': '500 attributes over HTTP'})

    def decode_groups(self, value):
        if isinstance(value, dict):
            if set(value) == {'group', 'encoding', 'value'}:
                self.assertEqual(value['encoding'], 'charm-base64')
                return self.client.app.state.service.group.deserialize(base64.b64decode(value['value']))
            return {key: self.decode_groups(item) for key, item in value.items()}
        return value

    def test_six_steps_and_exported_contract(self):
        gp = self.post('global-setup', None, 200)['gp']
        self.assertEqual(set(gp), {'g1', 'g2', 'egg', 'H', 'F'})
        self.assertEqual([gp[name]['group'] for name in ('g1', 'g2', 'egg')], ['G1', 'G2', 'GT'])
        self.assertEqual(gp['H']['kind'], 'hash-to-group')
        authority, issued, headers = self.provision()
        self.assertEqual(set(authority['pk']), {'name', 'egga', 'gy'})
        self.assertEqual(set(authority['msk']), {'name', 'alpha', 'y'})
        self.assertEqual(authority['msk']['alpha']['group'], 'ZR')
        key = issued['user_key']
        self.assertEqual(set(key), {'gid', 'attr_names', 'sks', 'access_pass'})
        self.assertEqual(key['attr_names'], ['DEGREE@UT', 'ROLE@UT'])
        self.assertTrue(key['access_pass'].isdigit())
        self.assertEqual(key['sks']['ROLE@UT']['K']['group'], 'G2')
        self.assertEqual(key['sks']['ROLE@UT']['KP']['group'], 'G1')
        self.assertEqual(key['sks']['ROLE@UT']['time'], 1700000000)
        self.assertEqual(key['sks']['DEGREE@UT']['time'], 1700000000)
        service = self.client.app.state.service
        with service.lock:
            self.assertEqual(service.scheme.aggregatePartialAttributeKeyHashes([
                (name, part['PartialAttributeKeyHash']) for name, part in key['sks'].items()
            ]), key['access_pass'])
        for content, expected in (({'plaintext': '接口验证 🌏'}, {'type': 'text', 'plaintext': '接口验证 🌏'}),
                                  ({'plaintext': ''}, {'type': 'text', 'plaintext': ''}),
                                  ({'data_base64': 'AP+A'}, {'type': 'bytes', 'data_base64': 'AP+A'})):
            body = dict(DO_id=key['gid'],
                        policy_str='(ROLE:STUDENT@UT and DEGREE:PHD@UT)', **content)
            result = self.post('hybrid-encrypt', body, headers=headers)
            hybrid = result['hybrid_ct']
            self.assertEqual(set(hybrid), {'DO_id', 'data_ct', 'key_ct', 'key_ct_hash',
                                           'data_ct_addr', 'data_ct_hash'})
            self.assertEqual(set(hybrid['key_ct']), {'policy_name', 'C0', 'C1', 'C2', 'C3', 'C4'})
            self.assertRegex(hybrid['data_ct_addr'], r'^db://sm4_ciphertexts/[1-9][0-9]*$')
            iv = base64.b64decode(hybrid['data_ct']['iv'], validate=True)
            ct = base64.b64decode(hybrid['data_ct']['ciphertext'], validate=True)
            self.assertEqual(len(iv), 16)
            self.assertEqual(hashlib.sha256(iv + ct).hexdigest(), hybrid['data_ct_hash'])
            with service.lock:
                self.assertEqual(service.scheme.hashKeyCiphertext(self.decode_groups(hybrid['key_ct'])),
                                 hybrid['key_ct_hash'])
                decoded_key = self.decode_groups(key)
                decoded_key['attr_names'] = set(decoded_key['attr_names'])
                material = service.scheme.Decrypt(service.gp, decoded_key, self.decode_groups(hybrid['key_ct']))
                import DACF as algorithm
                restored = algorithm.sm4_decrypt(algorithm.derive_sm4_key(service.group, material),
                    {'data_id': hybrid['data_ct']['data_id'], 'iv': iv, 'ciphertext': ct})
                self.assertEqual(restored, content.get('plaintext') if 'plaintext' in content else b'\x00\xff\x80')
            restored = self.post('hybrid-decrypt', decryption_body(issued, result), 200, headers)
            self.assertEqual(restored, expected)

    def test_initialization_is_stable_across_calls_and_restart(self):
        gp = self.post('global-setup', None, 200)
        self.assertEqual(self.post('instance', None, 200), self.instance)
        self.assertEqual(self.post('global-setup', None, 200), gp)
        _, issued, headers = self.provision()
        result = self.post('hybrid-encrypt', {'DO_id': 'USER_001',
                           'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'persist'}, headers=headers)
        self.client.__exit__(None, None, None)
        self.client = TestClient(create_app(self.temp.name, legacy_setup=True))
        self.client.__enter__()
        self.assertEqual(self.post('instance', None, 200), self.instance)
        self.assertEqual(self.post('global-setup', None, 200), gp)
        self.assertEqual(self.post('hybrid-decrypt', decryption_body(issued, result), 200,
            headers)['plaintext'], 'persist')

    def test_no_user_or_hybrid_records_on_fresh_service(self):
        service = self.client.app.state.service
        with service.db() as conn:
            self.assertEqual({row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}, {'meta', 'authorities'})
        self.post('auth-setup', {'name': 'UT'})
        body = {'gid': 'READER', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1700000000}
        issued = self.post('keygen', body)
        repeated = self.post('keygen', body)
        self.assertEqual(set(issued), {'user_key'})
        self.assertNotEqual(issued['user_key'], repeated['user_key'])
        encrypted = self.post('hybrid-encrypt', {'DO_id': 'OWNER',
            'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'no private records'})
        self.assertEqual(set(encrypted), {'hybrid_ct'})
        for action in ('key-update', 'key-revoke'):
            # Signing requires authority keys, not a registered local user.
            result = self.post(action, dict(body, gid='UNREGISTERED'), 200)
            self.assertEqual(set(result), {'user_key', 'updated'})
            self.assertIs(result['updated'], True)
            self.assertEqual(self.post('hybrid-decrypt', decryption_body(result, encrypted), 200)
                ['plaintext'], 'no private records')
        with service.db() as conn:
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            self.assertEqual(tables, {'meta', 'authorities', 'sm4_ciphertexts'})
            self.assertEqual({row[0] for row in conn.execute('SELECT key FROM meta')}, {'gp'})
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM authorities').fetchone()[0], 1)
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM sm4_ciphertexts').fetchone()[0], 1)

    def test_startup_removes_legacy_tables_and_keeps_retained_state(self):
        _, issued, _ = self.provision()
        encrypted = self.post('hybrid-encrypt', {'DO_id': 'OWNER',
            'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'upgrade preserved'})
        service = self.client.app.state.service
        marker = 'retired-private-record-marker-' + 'x' * 1024
        with service.db() as conn:
            retained = {table: conn.execute('SELECT * FROM ' + table).fetchall()
                        for table in ('meta', 'authorities', 'sm4_ciphertexts')}
            conn.execute('CREATE TABLE users (id TEXT PRIMARY KEY, gid TEXT UNIQUE, value TEXT)')
            conn.execute('CREATE TABLE ciphertexts (id TEXT PRIMARY KEY, owner_id TEXT, value TEXT)')
            conn.execute('INSERT INTO users VALUES (?,?,?)', ('old-key', 'USER_001', marker))
            conn.execute('INSERT INTO ciphertexts VALUES (?,?,?)', ('old-ct', 'OWNER', marker))
        self.client.__exit__(None, None, None)
        self.client = TestClient(create_app(self.temp.name, legacy_setup=True))
        self.client.__enter__()
        service = self.client.app.state.service
        with service.db() as conn:
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            self.assertEqual(tables, set(retained))
            for table, rows in retained.items():
                self.assertEqual(conn.execute('SELECT * FROM ' + table).fetchall(), rows)
        self.assertNotIn(marker.encode('ascii'), service.database_path.read_bytes())
        self.assertEqual(self.post('global-setup', None, 200)['gp'], self.gp)
        self.assertEqual(self.post('hybrid-decrypt', decryption_body(issued, encrypted), 200)
            ['plaintext'], 'upgrade preserved')

    def test_owner_metadata_and_attribute_boundaries(self):
        _, issued, headers = self.provision()
        self.post('hybrid-encrypt', {'DO_id': 'IMPERSONATED',
                                    'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'x'}, 201, headers)
        result = self.post('hybrid-encrypt', {'DO_id': 'USER_001',
                           'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'private'}, headers=headers)
        self.post('hybrid-decrypt', {'user_key_id': '0' * 32,
                  'ciphertext_id': '0' * 32}, 422, headers)
        second = self.post('keygen', {'gid': 'OTHER',
                                     'attributes': ['ROLE:TEACHER@UT'], 'time': 1700000000})
        self.post('hybrid-decrypt', decryption_body(second, result), 403,
                  {})
        missing = decryption_body(issued, result)
        missing['hybrid_ct']['data_ct_addr'] = 'db://sm4_ciphertexts/9223372036854775807'
        self.post('hybrid-decrypt', missing, 404, headers)

    def test_context_is_absent_on_all_eight_routes(self):
        _, issued, headers = self.provision()
        encrypted = self.post('hybrid-encrypt', {'DO_id': 'USER_001',
            'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'without context'}, headers=headers)
        bodies = {
            'instance': {}, 'global-setup': {}, 'auth-setup': {'name': 'OU'},
            'keygen': {'gid': 'NEW', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1700000000},
            'key-update': {'gid': 'USER_001', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1800000000},
            'key-revoke': {'gid': 'USER_001', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1800000000},
            'hybrid-encrypt': {'DO_id': 'USER_001', 'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'x'},
            'hybrid-decrypt': decryption_body(issued, encrypted),
        }
        schema = self.client.app.openapi()
        for action, body in bodies.items():
            user_headers = headers if action.startswith('hybrid-') else None
            for context in ('retired', 'unknown', None):
                with self.subTest(action=action, context=context):
                    self.post(action, dict(body, context_id=context), 422, user_headers)
            operation = schema['paths'][self.PREFIX + action]['post']
            if action in ('instance', 'global-setup'):
                self.assertNotIn('requestBody', operation)
            else:
                reference = operation['requestBody']['content']['application/json']['schema']['$ref']
                request_schema = schema['components']['schemas'][reference.rsplit('/', 1)[-1]]
                self.assertNotIn('context_id', request_schema['properties'])
                self.assertFalse(request_schema['additionalProperties'])
            self.assertEqual(operation['security'], [])
        self.assertNotIn('context_id', encrypted)
        self.assertEqual(self.post('hybrid-decrypt', bodies['hybrid-decrypt'], 200, headers)['plaintext'],
                         'without context')

    def test_gp_is_internal_and_rejected_as_input_on_all_routes(self):
        _, issued, _ = self.provision()
        encrypted = self.post('hybrid-encrypt', {'DO_id': 'OWNER',
            'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'retained'})
        bodies = {
            'instance': {}, 'global-setup': {}, 'auth-setup': {'name': 'OTHER'},
            'keygen': {'gid': 'NEW', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1700000000},
            'key-update': {'gid': 'USER_001', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1800000000},
            'key-revoke': {'gid': 'USER_001', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1800000000},
            'hybrid-encrypt': {'DO_id': 'OWNER', 'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'x'},
            'hybrid-decrypt': decryption_body(issued, encrypted),
        }
        service = self.client.app.state.service
        schema = self.client.app.openapi()
        for action, body in bodies.items():
            for supplied in (self.gp, None, {}, 'foreign parameters'):
                with self.subTest(action=action, supplied_type=type(supplied).__name__), patch.object(service.group, 'deserialize') as decode:
                    self.post(action, dict(body, gp=supplied), 422)
                    decode.assert_not_called()
            operation = schema['paths'][self.PREFIX + action]['post']
            if action in ('instance', 'global-setup'):
                self.assertNotIn('requestBody', operation)
            else:
                reference = operation['requestBody']['content']['application/json']['schema']['$ref']
                request_schema = schema['components']['schemas'][reference.rsplit('/', 1)[-1]]
                self.assertNotIn('gp', request_schema['properties'])
                self.assertNotIn('gp', request_schema.get('required', []))
        with service.db() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM authorities').fetchone()[0], 1)
            self.assertEqual({row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('users','ciphertexts')")}, set())
        self.assertEqual(self.post('global-setup', None, 200)['gp'], self.gp)
        self.assertEqual(self.post('hybrid-decrypt', bodies['hybrid-decrypt'], 200)['plaintext'], 'retained')

    def test_server_supplies_the_same_gp_without_client_setup(self):
        service = self.client.app.state.service
        import DACF as algorithm
        # Startup already created gp. These calls need no client parameter fetch.
        for action, method, body in (
            ('auth-setup', 'AuthSetup', {'name': 'UT'}),
            ('keygen', 'KeyGen', {'gid': 'USER', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1700000000}),
            ('key-update', 'KeyUpdate', {'gid': 'USER', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1800000000}),
            ('key-revoke', 'KeyRevo', {'gid': 'USER', 'attributes': ['ROLE:STUDENT@UT'], 'time': 1900000000}),
        ):
            with patch.object(service.scheme, method, wraps=getattr(service.scheme, method)) as call:
                result = self.post(action, body, 201 if action in ('auth-setup', 'keygen') else 200)
                self.assertIs(call.call_args[0][0], service.gp)
        with patch.object(algorithm, 'HybridEncrypt', wraps=algorithm.HybridEncrypt) as call:
            ciphertext = self.post('hybrid-encrypt', {'DO_id': 'OWNER', 'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'internal gp'})
            self.assertIs(call.call_args[0][2], service.gp)
        with patch.object(algorithm, 'HybridDecrypt', wraps=algorithm.HybridDecrypt) as call:
            restored = self.post('hybrid-decrypt', decryption_body(result, ciphertext), 200)
            self.assertIs(call.call_args[0][2], service.gp)
            self.assertEqual(restored['plaintext'], 'internal gp')

    def test_legacy_metadata_does_not_regenerate_parameters_or_expose_tokens(self):
        _, issued, _ = self.provision()
        encrypted = self.post('hybrid-encrypt', {'DO_id': 'OWNER',
            'policy_str': 'ROLE:STUDENT@UT', 'plaintext': 'legacy state'})
        service = self.client.app.state.service
        with service.db() as conn:
            service._meta_put(conn, 'context_id', 'legacy-context')
            conn.execute('CREATE TABLE tokens (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL)')
            conn.execute('INSERT INTO tokens VALUES (?, ?)', ('retired', 'legacy-user-id'))
        self.client.__exit__(None, None, None)
        self.client = TestClient(create_app(self.temp.name, legacy_setup=True))
        self.client.__enter__()
        self.assertEqual(self.post('global-setup', None, 200)['gp'], self.gp)
        self.post('instance', None, 200)
        restored = self.post('hybrid-decrypt', decryption_body(issued, encrypted), 200)
        self.assertEqual(restored['plaintext'], 'legacy state')

    def test_all_routes_do_not_validate_authorization(self):
        # Omitted, obsolete and unrelated Authorization headers are all ignored.
        for index, headers in enumerate(({}, {'Authorization': 'Bearer obsolete'},
                                         {'Authorization': 'Basic ignored'})):
            with self.subTest(headers=headers):
                self.post('instance', None, 200, headers)
                self.post('global-setup', None, 200, headers)
                authority = 'ORG%d' % index
                self.post('auth-setup', {'name': authority}, headers=headers)
                body = {'gid': 'USER%d' % index, 'attributes': ['ROLE:READER@' + authority],
                        'time': 1700000000}
                key = self.post('keygen', body, headers=headers)
                encrypted = self.post('hybrid-encrypt', {'DO_id': body['gid'],
                    'policy_str': body['attributes'][0], 'plaintext': 'no token'}, headers=headers)
                self.post('hybrid-decrypt', decryption_body(key, encrypted), 200, headers)
                self.post('key-update', dict(body, time=1800000000), 200, headers)
                self.post('key-revoke', dict(body, time=1900000000), 200, headers)

    def test_file_roundtrip_through_hybrid_interfaces(self):
        _, issued, headers = self.provision()
        for filename in ('报告.pdf', '图片.png', '音频.mp3', '视频.mp4'):
            content = bytes(range(256))
            response = self.client.post(self.PREFIX + 'hybrid-encrypt', headers=headers,
                json={'DO_id': 'USER_001', 'policy_str': 'ROLE:STUDENT@UT',
                      'filename': filename, 'data_base64': base64.b64encode(content).decode('ascii')})
            self.assertEqual(response.status_code, 201, response.text)
            result = self.post('hybrid-decrypt', decryption_body(issued, response.json()), 200, headers)
            self.assertEqual(result['type'], 'file')
            self.assertEqual(result['filename'], filename)
            self.assertEqual(base64.b64decode(result['data_base64']), content)

    def test_validation_openapi_and_no_untrusted_object_import(self):
        _, _, headers = self.provision()
        self.post('instance', {'curve': 'SS512'}, 422)
        self.post('global-setup', {'gp': {}}, 422)
        self.post('auth-setup', {'name': 'UT'}, 409)
        self.post('keygen', {'gid': 'UNKNOWN',
                            'attributes': ['ROLE:STUDENT@MISSING'], 'time': 1700000000}, 422)
        for invalid_time in (None, '', '   ', True, float('inf')):
            body = {'gid': 'TIME_CHECK',
                    'attributes': ['ROLE:STUDENT@UT'], 'time': invalid_time}
            with self.subTest(invalid_time=repr(invalid_time)):
                self.post('keygen', body, 422)
        self.post('keygen', {'gid': 'TIME_CHECK',
                             'attributes': ['ROLE:STUDENT@UT']}, 422)
        body = {'DO_id': 'USER_001', 'policy_str': 'ROLE:STUDENT@UT'}
        for extra in ({}, {'plaintext': 'x', 'data_base64': 'eA=='}, {'plaintext': 42},
                      {'data_base64': 'bad'}, {'plaintext': 'x', 'db_path': '/tmp/evil'}):
            self.post('hybrid-encrypt', dict(body, **extra), 422, headers)
        self.post('hybrid-encrypt', dict(body, plaintext='x' * 2049), 413, headers)
        response = self.client.get('/not-found')
        self.assertEqual(response.json()['error']['code'], 'HTTP_404')
        schema = self.client.app.openapi()
        expected_paths = {self.PREFIX + action for action in (
            'instance', 'global-setup', 'auth-setup', 'keygen', 'key-update',
            'key-revoke', 'hybrid-encrypt', 'hybrid-decrypt', 'genca')}
        self.assertEqual(set(schema['paths']), expected_paths)
        self.assertEqual({route.path for route in self.client.app.routes}, expected_paths)
        self.assertEqual(schema['components']['schemas']['HybridEncryptRequest']['additionalProperties'], False)
        self.assertEqual(schema['paths'][self.PREFIX + 'keygen']['post']['responses']['422']
                         ['content']['application/json']['schema']['$ref'], '#/components/schemas/ErrorResponse')

    def test_key_update_uses_renamed_algorithm_and_replaces_attributes(self):
        _, issued, headers = self.provision()
        encrypted = []
        for policy in ('ROLE:STUDENT@UT', '(ROLE:STUDENT@UT and DEGREE:PHD@UT)'):
            encrypted.append(self.post('hybrid-encrypt', {
                'DO_id': 'USER_001',
                'policy_str': policy, 'plaintext': 'before update',
            }, headers=headers))
        service = self.client.app.state.service
        body = {'gid': 'USER_001',
                'attributes': ['ROLE:STUDENT@UT'], 'time': 1800000000}
        with patch.object(service.scheme, 'KeyUpdate', wraps=service.scheme.KeyUpdate) as update:
            result = self.post('key-update', body, 200)
        update.assert_called_once()
        args = update.call_args[0]
        self.assertIs(args[0], service.gp)
        self.assertEqual(args[1], body['gid'])
        self.assertEqual(set(args[2]), {'UT'})
        self.assertEqual(args[3:], (body['attributes'], body['time']))
        self.assertEqual(result['user_key']['attr_names'], ['ROLE@UT'])
        self.assertEqual(set(result['user_key']['sks']), {'ROLE@UT'})
        self.assertEqual(result['user_key']['sks']['ROLE@UT']['time'], body['time'])
        self.assertNotEqual(result['user_key']['access_pass'], issued['user_key']['access_pass'])
        decrypt_body = decryption_body(result, encrypted[0])
        new_headers = {}
        restored = self.post('hybrid-decrypt', decrypt_body, 200, new_headers)
        self.assertEqual(restored, {'type': 'text', 'plaintext': 'before update'})
        decrypt_body = decryption_body(result, encrypted[1])
        self.post('hybrid-decrypt', decrypt_body, 403, new_headers)

    def test_key_update_and_revoke_lifecycle(self):
        _, issued, _ = self.provision()
        encrypted = [self.post('hybrid-encrypt', {
            'DO_id': 'USER_001', 'policy_str': policy, 'plaintext': 'history',
        }) for policy in ('ROLE:STUDENT@UT', '(ROLE:STUDENT@UT and DEGREE:PHD@UT)')]
        body = {'gid': 'USER_001', 'attributes': ['ROLE:STUDENT@UT', 'DEGREE:PHD@UT'],
                'time': 1800000000}
        updated = self.post('key-update', body, 200)
        reissued = self.post('key-revoke', dict(body, attributes=['ROLE:STUDENT@UT'],
                                              time=1900000000), 200)
        self.assertEqual(set(updated), {'user_key', 'updated'})
        self.assertEqual(set(reissued), set(updated))
        self.assertTrue(reissued['updated'])
        self.assertEqual(reissued['user_key']['attr_names'], ['ROLE@UT'])
        self.assertEqual(set(reissued['user_key']['sks']), {'ROLE@UT'})
        self.assertEqual(reissued['user_key']['sks']['ROLE@UT']['time'], 1900000000)
        self.assertNotEqual(reissued['user_key']['access_pass'], updated['user_key']['access_pass'])
        decrypt = decryption_body(reissued, encrypted[0])
        self.assertEqual(self.post('hybrid-decrypt', decrypt, 200),
                         {'type': 'text', 'plaintext': 'history'})
        self.post('hybrid-decrypt', decryption_body(reissued, encrypted[1]), 403)
        # Repeated revocation reissues again, including when the timestamp is unchanged.
        repeated = self.post('key-revoke', dict(body, attributes=['ROLE:STUDENT@UT'],
                                              time=1900000000), 200)
        self.assertNotEqual(repeated['user_key'], reissued['user_key'])
        self.post('keygen', body, 201)
        self.post('key-revoke', dict(body, gid='MISSING'), 200)
        with self.client.app.state.service.db() as conn:
            self.assertEqual({row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('users','ciphertexts')")}, set())

    def test_reissue_request_contract_matches_openapi(self):
        self.provision()
        schemas = self.client.app.openapi()['components']['schemas']
        self.assertEqual(schemas['KeyUpdateRequest'], schemas['KeyRevokeRequest'])
        fields = {'gid', 'attributes', 'time'}
        self.assertEqual(set(schemas['KeyRevokeRequest']['required']), fields)
        self.assertEqual(set(schemas['KeyRevokeRequest']['properties']), fields)
        self.assertNotIn('oneOf', schemas['KeyRevokeRequest'])
        body = {'gid': 'USER_001', 'attributes': ['ROLE:STUDENT@UT'],
                'time': 1800000000}
        invalid = [{key: value for key, value in body.items() if key != missing}
                   for missing in fields]
        invalid += [{}, {'gid': 'USER_001'}, {'user_key_id': '0' * 32},
                    dict(body, user_key_id='0' * 32)]
        invalid += [dict(body, **{field: value}) for field, value in (
            ('gid', None), ('attributes', []), ('attributes', 'ROLE:STUDENT@UT'),
            ('attributes', ['ROLE:STUDENT@MISSING']),
            ('attributes', ['ROLE:STUDENT@UT', 'ROLE:TEACHER@UT']),
            ('time', None), ('time', True), ('time', ''), ('time', '   '))]
        for action in ('key-update', 'key-revoke'):
            for request in invalid:
                with self.subTest(action=action, fields=list(request)):
                    response = self.client.post(self.PREFIX + action, json=request)
                    self.assertEqual(response.status_code, 422, response.text)

    def test_cross_authority_and_other_authorized_reader(self):
        _, _, owner_headers = self.provision()
        self.post('auth-setup', {'name': 'ORG'})
        reader = self.post('keygen', {'gid': 'READER',
            'attributes': ['ROLE:STUDENT@UT', 'TEAM:DEV@ORG'], 'time': 1700000000})
        reader_headers = {}
        encrypted = self.post('hybrid-encrypt', {'DO_id': 'USER_001',
            'policy_str': '(ROLE:STUDENT@UT and TEAM:DEV@ORG)', 'plaintext': 'shared'}, headers=owner_headers)
        # Decryption is based on the reader's attributes, not equality to the ciphertext owner.
        result = self.post('hybrid-decrypt', decryption_body(reader, encrypted), 200, reader_headers)
        self.assertEqual(result, {'type': 'text', 'plaintext': 'shared'})

    def test_file_validation_and_empty_file(self):
        _, issued, headers = self.provision()
        fields = {'DO_id': 'USER_001', 'policy_str': 'ROLE:STUDENT@UT'}
        for filename, content, extra, status in (
            ('../escape.bin', b'x', {}, 422), ('large.bin', b'x' * 2049, {}, 413),
            ('file.bin', b'x', {'DO_id': ''}, 422),
            ('file.bin', b'x', {'context_id': '0' * 64}, 422),
            ('empty.bin', b'', {}, 201)):
            body = dict(fields, **extra)
            body.update(filename=filename, data_base64=base64.b64encode(content).decode('ascii'))
            response = self.client.post(self.PREFIX + 'hybrid-encrypt', headers=headers, json=body)
            self.assertEqual(response.status_code, status, response.text)
            if status == 201:
                restored = self.post('hybrid-decrypt', decryption_body(issued, response.json()),
                    200, headers)
                self.assertEqual(restored, {'type': 'file', 'filename': 'empty.bin', 'data_base64': ''})


if __name__ == '__main__':
    unittest.main()
