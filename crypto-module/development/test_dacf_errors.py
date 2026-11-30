"""Algorithm failures must raise; tests use the real Charm environment."""
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import DACF as algorithm


class AlgorithmErrorTests(unittest.TestCase):
    def setUp(self):
        self.group = algorithm.PairingGroup('MNT224')
        self.scheme = algorithm.DACF(self.group)
        self.gp = self.scheme.GlobalSetup()
        self.pk, self.msk = self.scheme.AuthSetup(self.gp, 'UT')
        self.attrs = ['ROLE:STUDENT@UT', 'DEGREE:PHD@UT']
        self.key = self.scheme.KeyGen(self.gp, 'USER', {'UT': self.msk}, self.attrs, 1700000000)

    def encrypt(self):
        message = self.scheme.randomMessage()
        ct, _ = self.scheme.Encrypt(self.gp, {'UT': self.pk}, message,
                                    '(ROLE:STUDENT@UT and DEGREE:PHD@UT)')
        return message, ct

    def test_invalid_attributes_raise_instead_of_printing_or_returning_none(self):
        for method in (self.scheme.getAuth, self.scheme.getAttrName, self.scheme.getAttrValue):
            for invalid in (None, 123, '', 'ROLE', 'ROLE:@UT', 'ROLE:STUDENT@'):
                with self.subTest(method=method.__name__, invalid=invalid):
                    with self.assertRaises(algorithm.DACFValidationError):
                        method(invalid)
        self.assertEqual(self.scheme.getAuth('ROLE:STUDENT@UT_0'), 'UT')

    def test_keygen_rejects_missing_authorities_and_empty_or_duplicate_attributes(self):
        invalid_inputs = [({}, self.attrs), ({'UT': self.msk}, []),
                          ({'UT': self.msk}, 'ROLE:STUDENT@UT'),
                          ({'UT': self.msk}, ['ROLE:STUDENT@UT', 'ROLE:TEACHER@UT']),
                          ({'UT': self.msk}, ['ROLE:STUDENT@UT'] * 2),
                          ({'UT': self.msk}, ['ROLE:STUDENT@UT', 'TEAM:DEV@ORG'])]
        for msks, attrs in invalid_inputs:
            with self.subTest(attrs=attrs), self.assertRaises(algorithm.DACFValidationError):
                self.scheme.KeyGen(self.gp, 'USER', msks, attrs, 1700000000)
        with self.assertRaises(algorithm.DACFValidationError):
            self.scheme.aggregatePartialAttributeKeyHashes([])

    def test_keygen_one_rejects_mismatched_or_malformed_master_key(self):
        for msk in ({}, dict(self.msk, name='ORG'), dict(self.msk, alpha='not a scalar')):
            with self.subTest(msk_fields=list(msk)), self.assertRaises(algorithm.DACFValidationError):
                self.scheme.KeyGenOne(self.gp, 'USER', msk, self.attrs[0], 1700000000)

    def test_timestamp_errors_raise_for_all_key_generation_entry_points(self):
        for method in (self.scheme.KeyGen, self.scheme.KeyUpdate, self.scheme.KeyRevo):
            for timestamp in (None, True, '', '  ', float('nan'), float('inf'), []):
                with self.subTest(method=method.__name__, timestamp=timestamp):
                    with self.assertRaises((TypeError, ValueError)):
                        method(self.gp, 'USER', {'UT': self.msk}, self.attrs, timestamp)

    def test_bad_policy_and_wrong_group_type_raise(self):
        for policy in ('', 'ROLE@UT', 'ROLE:STUDENT@UT trailing',
                       '(ROLE:STUDENT@UT', 'ROLE:STUDENT@UT and',
                       '(ROLE:STUDENT@UT or or ROLE:TEACHER@UT)',
                       'TEAM:DEV@MISSING'):
            with self.subTest(policy=policy), self.assertRaises(algorithm.DACFValidationError):
                self.scheme.Encrypt(self.gp, {'UT': self.pk}, self.scheme.randomMessage(), policy)
        with self.assertRaises(algorithm.DACFValidationError):
            self.scheme.Encrypt(self.gp, {'UT': self.pk}, self.group.random(algorithm.G1), self.attrs[0])
        with self.assertRaises(algorithm.DACFValidationError):
            self.scheme.AuthSetup({}, 'UT')

    def test_missing_attributes_raise_instead_of_returning_gt_identity(self):
        _, ct = self.encrypt()
        limited = self.scheme.KeyGen(self.gp, 'USER', {'UT': self.msk}, self.attrs[:1], 1700000000)
        with self.assertRaises(algorithm.DACFAccessDenied):
            self.scheme.Decrypt(self.gp, limited, ct)

    def test_tampered_key_and_ciphertext_raise(self):
        _, ct = self.encrypt()
        with self.assertRaises(algorithm.DACFIntegrityError):
            self.scheme.Decrypt(self.gp, dict(self.key, access_pass='0'), ct)
        damaged = dict(self.key, sks=dict(self.key['sks']))
        damaged['sks']['ROLE@UT'] = dict(damaged['sks']['ROLE@UT'], time=1700000001)
        with self.assertRaises(algorithm.DACFIntegrityError):
            self.scheme.Decrypt(self.gp, damaged, ct)
        for broken in (dict(ct, C0='invalid'), dict(ct, C1={}), {}):
            with self.subTest(fields=list(broken)), self.assertRaises(algorithm.DACFValidationError):
                self.scheme.Decrypt(self.gp, self.key, broken)

    def test_hybrid_rejects_bad_policy_before_reading_or_storing_plaintext(self):
        content = io.BytesIO(b'not consumed')
        with patch.object(algorithm, 'uploaddata') as upload:
            with self.assertRaises(algorithm.DACFValidationError):
                algorithm.HybridEncrypt(self.group, self.scheme, self.gp, {'UT': self.pk},
                                        'OWNER', content, 'bad policy')
            upload.assert_not_called()
        self.assertEqual(content.tell(), 0)

    def test_wrong_attribute_values_raise_in_hybrid_decryption(self):
        bad_key = self.scheme.KeyGen(self.gp, 'OTHER', {'UT': self.msk},
                                     ['ROLE:TEACHER@UT'], 1700000000)
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / 'data.sqlite3'
            ct = algorithm.HybridEncrypt(self.group, self.scheme, self.gp, {'UT': self.pk},
                'OWNER', 'private', 'ROLE:STUDENT@UT', db_path=db_path)
            with self.assertRaisesRegex(ValueError, 'authentication failed'):
                algorithm.HybridDecrypt(self.group, self.scheme, self.gp, bad_key, ct, db_path=db_path)

    def test_hybrid_rejects_ciphertext_from_wrong_database(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / 'first.sqlite3'
            second = Path(directory) / 'second.sqlite3'
            ct = algorithm.HybridEncrypt(self.group, self.scheme, self.gp, {'UT': self.pk},
                'OWNER', 'first', 'ROLE:STUDENT@UT', db_path=first)
            algorithm.HybridEncrypt(self.group, self.scheme, self.gp, {'UT': self.pk},
                'OWNER', 'second', 'ROLE:STUDENT@UT', db_path=second)
            with self.assertRaisesRegex(algorithm.DACFIntegrityError, 'Data ciphertext hash'):
                algorithm.HybridDecrypt(self.group, self.scheme, self.gp, self.key, ct, db_path=second)

    def test_invalid_sm4_inputs_raise_explicit_errors(self):
        for key in (None, 'x' * 16, b'x' * 15, b'x' * 17):
            with self.subTest(key_type=type(key).__name__):
                with self.assertRaises(algorithm.DACFValidationError):
                    algorithm.sm4_encrypt(key, 'text')
                with self.assertRaises(algorithm.DACFValidationError):
                    algorithm.sm4_decrypt(key, {})
        for ct in ({}, None, {'iv': 'x' * 16, 'ciphertext': b'x' * 16}):
            with self.assertRaises(algorithm.DACFValidationError):
                algorithm.sm4_decrypt(b'x' * 16, ct)

    def test_or_raw_branches_and_optional_key_verifier(self):
        policy = '(ROLE:STUDENT@UT or DEGREE:PHD@UT)'
        message = self.scheme.randomMessage()
        ct, _ = self.scheme.Encrypt(self.gp, {'UT': self.pk}, message, policy)
        for attrs in (['ROLE:STUDENT@UT'], ['DEGREE:PHD@UT'], self.attrs):
            with self.subTest(attributes=attrs):
                key = self.scheme.KeyGen(self.gp, 'READER', {'UT': self.msk}, attrs, 1700000000)
                self.assertEqual(self.scheme.Decrypt(self.gp, key, ct), message)
        # The name-only interface cannot distinguish values without a verifier.
        key = self.scheme.KeyGen(self.gp, 'READER', {'UT': self.msk},
                                 ['ROLE:TEACHER@UT', 'DEGREE:PHD@UT'], 1700000000)
        self.assertEqual(self.scheme.Decrypt(self.gp, key, ct,
                                            key_check=lambda candidate: candidate == message), message)
        def failed_verifier(candidate):
            raise RuntimeError('verifier failed')
        with self.assertRaisesRegex(RuntimeError, 'verifier failed'):
            self.scheme.Decrypt(self.gp, key, ct, key_check=failed_verifier)

    def test_or_hybrid_selects_correct_hidden_values_and_nested_combinations(self):
        cases = [
            ('(ROLE:STUDENT@UT or DEGREE:PHD@UT)', ['ROLE:TEACHER@UT', 'DEGREE:PHD@UT']),
            ('(ROLE:STUDENT@UT or ROLE:TEACHER@UT)', ['ROLE:TEACHER@UT']),
            ('((ROLE:STUDENT@UT or ROLE:TEACHER@UT) and DEGREE:PHD@UT)',
             ['ROLE:TEACHER@UT', 'DEGREE:PHD@UT']),
            ('((ROLE:STUDENT@UT or ROLE:TEACHER@UT) and (DEGREE:MSC@UT or DEGREE:PHD@UT))',
             ['ROLE:TEACHER@UT', 'DEGREE:PHD@UT']),
            ('((ROLE:STUDENT@UT and DEGREE:MSC@UT) or (ROLE:STUDENT@UT and DEGREE:PHD@UT))',
             self.attrs),
        ]
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / 'or.sqlite3'
            for policy, attrs in cases:
                with self.subTest(policy=policy):
                    key = self.scheme.KeyGen(self.gp, 'READER', {'UT': self.msk}, attrs, 1700000000)
                    ct = algorithm.HybridEncrypt(self.group, self.scheme, self.gp, {'UT': self.pk},
                        'OWNER', 'OR values', policy, db_path=db_path)
                    self.assertEqual(algorithm.HybridDecrypt(self.group, self.scheme, self.gp,
                        key, ct, db_path=db_path), 'OR values')

    def test_or_wrong_values_and_tampered_authenticator_never_restore_plaintext(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / 'or.sqlite3'
            ct = algorithm.HybridEncrypt(self.group, self.scheme, self.gp, {'UT': self.pk},
                'OWNER', 'private', '(ROLE:STUDENT@UT or DEGREE:PHD@UT)', db_path=db_path)
            wrong = self.scheme.KeyGen(self.gp, 'READER', {'UT': self.msk},
                                       ['ROLE:TEACHER@UT', 'DEGREE:MSC@UT'], 1700000000)
            with patch.object(algorithm, '_restore_plaintext') as restore:
                with self.assertRaises(algorithm.DACFAccessDenied):
                    algorithm.HybridDecrypt(self.group, self.scheme, self.gp, wrong, ct, db_path=db_path)
                restore.assert_not_called()
            damaged = dict(ct['data_ct'])
            damaged['data_id'] = 'tampered-or-ciphertext'
            payload = damaged['ciphertext']
            damaged['ciphertext'] = payload[:-1] + bytes([payload[-1] ^ 1])
            # Even when the outer unkeyed hash matches, the keyed tag must fail.
            ct['data_ct_addr'], ct['data_ct_hash'] = algorithm.uploaddata(damaged, db_path=db_path)
            with patch.object(algorithm, '_restore_plaintext') as restore:
                with self.assertRaises(algorithm.DACFAccessDenied):
                    algorithm.HybridDecrypt(self.group, self.scheme, self.gp, self.key, ct, db_path=db_path)
                restore.assert_not_called()

    def test_or_combinations_above_previous_limit_round_trip(self):
        pair = '(ROLE:STUDENT@UT or DEGREE:PHD@UT)'
        policy = ' and '.join([pair] * 13)
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / 'combinations.sqlite3'
            ct = algorithm.HybridEncrypt(self.group, self.scheme, self.gp, {'UT': self.pk},
                'OWNER', '8192 possible combinations', policy, db_path=db_path)
            self.assertEqual(algorithm.HybridDecrypt(self.group, self.scheme, self.gp,
                self.key, ct, db_path=db_path), '8192 possible combinations')

    def test_large_policies_round_trip(self):
        def balanced_policy(attrs, operator):
            if len(attrs) == 1:
                return attrs[0]
            middle = len(attrs) // 2
            return '(%s %s %s)' % (balanced_policy(attrs[:middle], operator), operator,
                                   balanced_policy(attrs[middle:], operator))

        for count in (100, 200, 500):
            attrs = ['ATTRIBUTE%d:VALUE_FOR_LARGE_POLICY_TEST@UT' % i for i in range(count)]
            key = self.scheme.KeyGen(self.gp, 'READER', {'UT': self.msk}, attrs, 1700000000)
            pairs = ['(%s or %s)' % tuple(attrs[i:i + 2]) for i in range(0, count, 2)]
            policies = [
                ('flat_and', ' and '.join(attrs)),
                ('flat_or', ' or '.join(attrs)),
                ('balanced_and', balanced_policy(attrs, 'and')),
                ('balanced_or', balanced_policy(attrs, 'or')),
                ('mixed', balanced_policy(pairs, 'and')),
            ]
            for name, policy in policies:
                with self.subTest(count=count, policy=name):
                    self.assertGreater(len(policy), 4096)
                    message = self.scheme.randomMessage()
                    ct, _ = self.scheme.Encrypt(self.gp, {'UT': self.pk}, message, policy)
                    self.assertEqual(len(ct['C1']), count)
                    self.assertEqual(self.scheme.Decrypt(self.gp, key, ct,
                        key_check=lambda candidate: candidate == message), message)

    def test_policy_validation_allows_deep_nesting_but_checks_syntax(self):
        nested = '(' * 100 + self.attrs[0] + ')' * 100
        self.assertEqual(self.scheme.validatePolicy(nested, {'UT': self.pk}), self.attrs[:1])
        for invalid in (None, '', '  ', nested[:-1], '(' + nested,
                        nested + ')', nested + ' and', nested + ' trailing'):
            with self.subTest(policy=invalid), self.assertRaises(algorithm.DACFValidationError):
                self.scheme.validatePolicy(invalid, {'UT': self.pk})

    def test_or_legacy_authenticated_ciphertexts_support_fallback(self):
        policy = '(ROLE:STUDENT@UT or DEGREE:PHD@UT)'
        material = self.scheme.randomMessage()
        key_ct, key_hash = self.scheme.Encrypt(self.gp, {'UT': self.pk}, material, policy)
        sm4_key = algorithm.derive_sm4_key(self.group, material)
        data = algorithm.sm4_encrypt(sm4_key, 'legacy OR')
        body = algorithm._LEGACY_SM4_FORMAT_PREFIX + b'\x01' + data['ciphertext'][len(algorithm._SM4_FORMAT_V1):-32]
        data['ciphertext'] = body + algorithm._sm4_envelope_tag(sm4_key, data['iv'], body, legacy=True)
        reader = self.scheme.KeyGen(self.gp, 'READER', {'UT': self.msk},
                                   ['ROLE:TEACHER@UT', 'DEGREE:PHD@UT'], 1700000000)
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / 'or.sqlite3'
            addr, digest = algorithm.uploaddata(data, db_path=db_path)
            hybrid = dict(key_ct=key_ct, key_ct_hash=key_hash, data_ct_addr=addr, data_ct_hash=digest)
            self.assertEqual(algorithm.HybridDecrypt(self.group, self.scheme, self.gp,
                reader, hybrid, db_path=db_path), 'legacy OR')

    def test_instances_keep_their_own_charm_context(self):
        message, ct = self.encrypt()
        other = algorithm.DACF(algorithm.PairingGroup('SS512'))
        other.GlobalSetup()
        self.assertEqual(self.scheme.Decrypt(self.gp, self.key, ct), message)


if __name__ == '__main__':
    unittest.main()
