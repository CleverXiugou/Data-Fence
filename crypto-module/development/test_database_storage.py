"""在 Charm 环境中运行：python -B -m unittest -v development.test_database_storage。"""

import contextlib
import io
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from sqlalchemy.dialects import mysql, postgresql, sqlite
from sqlalchemy.schema import CreateTable

import DACF as app


class DatabaseStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_path = Path(self.temp.name) / 'ciphertexts.db'
        self.payload = {
            'data_id': 'sample-001',
            'iv': bytes(range(16)),
            'ciphertext': b'\x00\xff\x80encrypted data' * 5000,
        }

    def test_round_trip_with_file_path_and_url(self):
        address, ct_hash = app.uploaddata(self.payload, self.db_path)
        self.assertEqual(address, 'db://sm4_ciphertexts/1')
        self.assertEqual(ct_hash, app.calc_sm4_ciphertext_hash(self.payload))
        self.assertEqual(app.downloaddata(address, self.db_path), self.payload)
        self.assertEqual(
            app.downloaddata(address, 'sqlite:///' + str(self.db_path)), self.payload
        )

    def test_environment_configuration(self):
        with patch.dict(os.environ, {'CIPHERTEXT_DATABASE_URL': 'sqlite:///' + str(self.db_path)}):
            address, _ = app.uploaddata(self.payload)
            self.assertEqual(app.downloaddata(address), self.payload)

    def test_default_sqlite_created_and_reused_without_configuration(self):
        original_cwd = Path.cwd()
        with patch.dict(os.environ):
            os.environ.pop('CIPHERTEXT_DATABASE_URL', None)
            try:
                os.chdir(self.temp.name)
                database = Path('sm4_ciphertexts.db')
                self.assertFalse(database.exists())
                first, _ = app.uploaddata(self.payload)
                self.assertTrue(database.is_file())
                self.assertEqual(app.downloaddata(first), self.payload)
                second = dict(self.payload, data_id='second', ciphertext=b'second')
                second_address, _ = app.uploaddata(second)
                self.assertNotEqual(first, second_address)
                self.assertEqual(app.downloaddata(first), self.payload)
                self.assertEqual(app.downloaddata(second_address), second)
                with sqlite3.connect(str(database)) as conn:
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM sm4_ciphertexts').fetchone()[0], 2)
                for unset in ('', '   '):
                    os.environ['CIPHERTEXT_DATABASE_URL'] = unset
                    self.assertEqual(app.uploaddata(self.payload)[0], first)
            finally:
                os.chdir(str(original_cwd))

    def test_explicit_path_takes_precedence_over_environment(self):
        other = Path(self.temp.name) / 'unused.sqlite3'
        with patch.dict(os.environ, {'CIPHERTEXT_DATABASE_URL': str(other)}):
            address, _ = app.uploaddata(self.payload, self.db_path)
            self.assertEqual(app.downloaddata(address, self.db_path), self.payload)
        self.assertFalse(other.exists())

    def test_duplicate_upload_and_conflicts(self):
        first = app.uploaddata(self.payload, self.db_path)
        self.assertEqual(app.uploaddata(self.payload, self.db_path), first)
        with self.assertRaisesRegex(ValueError, 'different ciphertext'):
            app.uploaddata(dict(self.payload, ciphertext=b'changed'), self.db_path)
        with self.assertRaisesRegex(ValueError, 'different data_id'):
            app.uploaddata(dict(self.payload, data_id='another-id'), self.db_path)
        self.assertEqual(app.downloaddata(first[0], self.db_path), self.payload)
        second = dict(self.payload, data_id='second-id', ciphertext=b'second ciphertext')
        address, _ = app.uploaddata(second, self.db_path)
        self.assertEqual(app.downloaddata(address, self.db_path), second)

    def test_existing_sqlite_table_and_legacy_address(self):
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute('''CREATE TABLE sm4_ciphertexts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, data_id TEXT NOT NULL,
                ct_hash TEXT UNIQUE NOT NULL, iv BLOB NOT NULL,
                ciphertext BLOB NOT NULL, created_at TEXT NOT NULL
            )''')
            conn.execute('''INSERT INTO sm4_ciphertexts
                (data_id, ct_hash, iv, ciphertext, created_at) VALUES (?, ?, ?, ?, ?)''',
                (self.payload['data_id'], app.calc_sm4_ciphertext_hash(self.payload),
                 self.payload['iv'], self.payload['ciphertext'], '2026-01-01T00:00:00'))
        app.init_ciphertext_db(self.db_path)
        legacy = 'sqlite://{}#sm4_ciphertexts/1'.format(self.db_path)
        self.assertEqual(app.downloaddata(legacy), self.payload)
        self.assertEqual(app.uploaddata(self.payload, self.db_path)[0], 'db://sm4_ciphertexts/1')

    def test_migrate_table_without_data_id(self):
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute('''CREATE TABLE sm4_ciphertexts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, ct_hash TEXT UNIQUE NOT NULL,
                iv BLOB NOT NULL, ciphertext BLOB NOT NULL, created_at TEXT NOT NULL
            )''')
            conn.execute('''INSERT INTO sm4_ciphertexts
                (ct_hash, iv, ciphertext, created_at) VALUES (?, ?, ?, ?)''',
                (app.calc_sm4_ciphertext_hash(self.payload), self.payload['iv'],
                 self.payload['ciphertext'], '2026-01-01T00:00:00'))
        app.init_ciphertext_db(self.db_path)
        recovered = app.downloaddata('db://sm4_ciphertexts/1', self.db_path)
        self.assertRegex(recovered['data_id'], r'^[0-9a-f]{32}$')
        self.assertEqual(recovered['ciphertext'], self.payload['ciphertext'])
        app.init_ciphertext_db(self.db_path)
        self.assertEqual(app.downloaddata('db://sm4_ciphertexts/1', self.db_path), recovered)

    def test_invalid_addresses_and_missing_row(self):
        app.init_ciphertext_db(self.db_path)
        for address in ('http://example.com', 'db://other/1', 'db://sm4_ciphertexts/-1',
                        'db://sm4_ciphertexts/1 OR 1=1', 'sqlite://bad-address'):
            with self.subTest(address=address), self.assertRaises(ValueError):
                app.downloaddata(address, self.db_path)
        with self.assertRaisesRegex(ValueError, 'not found'):
            app.downloaddata('db://sm4_ciphertexts/999', self.db_path)

    def test_invalid_ids_and_nonpersistent_database(self):
        for data_id in ('', '   ', None, 'x' * 256):
            with self.subTest(data_id=data_id), self.assertRaises(ValueError):
                app.uploaddata(dict(self.payload, data_id=data_id), self.db_path)
        with self.assertRaisesRegex(ValueError, 'persistent'):
            app.uploaddata(self.payload, 'sqlite:///:memory:')

    def test_common_sql_dialects_compile(self):
        # SQL 编译检查不等于连接真实 MySQL/PostgreSQL 的集成测试。
        for dialect, binary_type, primary_key in (
            (sqlite.dialect(), 'BLOB', 'AUTOINCREMENT'),
            (mysql.dialect(), 'LONGBLOB', 'AUTO_INCREMENT'),
            (postgresql.dialect(), 'BYTEA', 'SERIAL'),
        ):
            with self.subTest(dialect=dialect.name):
                ddl = str(CreateTable(app._ciphertexts).compile(dialect=dialect))
                self.assertIn(binary_type, ddl)
                self.assertIn(primary_key, ddl)
                statement = app._ciphertexts.insert().values(**self.payload)
                compiled = statement.compile(dialect=dialect)
                self.assertEqual(compiled.params['ciphertext'], self.payload['ciphertext'])

    def test_hybrid_round_trip_with_explicit_configuration(self):
        group = app.PairingGroup('MNT224')
        scheme = app.DACF(group)
        gp = scheme.GlobalSetup()
        pk, msk = scheme.AuthSetup(gp, 'UT')
        keygen_time = 1700000000
        key = scheme.KeyGen(gp, 'USER', {'UT': msk},
                            {'ROLE:STUDENT@UT', 'DEGREE:PHD@UT'}, keygen_time)
        self.assertEqual(set(key), {'gid', 'attr_names', 'sks', 'access_pass'})
        self.assertEqual(key['gid'], 'USER')
        self.assertEqual(key['attr_names'], {'ROLE@UT', 'DEGREE@UT'})
        self.assertEqual(set(key['sks']), key['attr_names'])
        self.assertIsInstance(key['access_pass'], str)
        self.assertRegex(key['access_pass'], r'^[0-9]+$')
        self.assertTrue(scheme.verifyAggregatedPartialAttributeKeyHash(key))
        for attr_name, partial_key in key['sks'].items():
            self.assertEqual(list(partial_key), [
                'gid', 'auth', 'attr_name', 'K', 'KP',
                'PartialAttributeKeyHash', 'time'
            ])
            self.assertEqual(partial_key['time'], keygen_time)
            self.assertIsInstance(partial_key['K'], type(group.random(app.G2)))
            self.assertIsInstance(partial_key['KP'], type(group.random(app.G1)))
            self.assertTrue(scheme.verifyPartialAttributeKeyHash(partial_key))

            changed_time = dict(partial_key, time=keygen_time + 1)
            self.assertFalse(scheme.verifyPartialAttributeKeyHash(changed_time))

        # Changing the timestamp changes the derived t, but the resulting key
        # remains algebraically valid for the same policy and user.
        key_with_new_time = scheme.KeyGen(
            gp, 'USER_NEW_TIME', {'UT': msk},
            {'ROLE:STUDENT@UT', 'DEGREE:PHD@UT'}, keygen_time + 1
        )
        self.assertNotEqual(
            key['sks']['ROLE@UT']['KP'], key_with_new_time['sks']['ROLE@UT']['KP']
        )
        tampered_key = dict(key)
        tampered_key['sks'] = dict(key['sks'])
        first_attr = next(iter(tampered_key['sks']))
        tampered_key['sks'][first_attr] = dict(tampered_key['sks'][first_attr])
        tampered_key['sks'][first_attr]['PartialAttributeKeyHash'] = '0' * 64
        self.assertFalse(scheme.verifyAggregatedPartialAttributeKeyHash(tampered_key))
        for attr_name, partial_key in key['sks'].items():
            self.assertTrue(scheme.verifyPartialAttributeKeyHash(partial_key))
        plaintext = '一个权威，两个属性名，统一数据库接口。'.encode('utf-8')
        ciphertext = app.HybridEncrypt(
            group, scheme, gp, {'UT': pk}, 'OWNER', plaintext,
            '(ROLE:STUDENT@UT and DEGREE:PHD@UT)', db_path=self.db_path
        )
        self.assertNotIn('KeyCiphertextHash', ciphertext['key_ct'])
        self.assertNotIn('key_ct_hash', ciphertext['key_ct'])
        self.assertRegex(ciphertext['key_ct_hash'], r'^[0-9a-f]{64}$')
        self.assertEqual(scheme.hashKeyCiphertext(ciphertext['key_ct']), ciphertext['key_ct_hash'])
        recovered = app.HybridDecrypt(
            group, scheme, gp, key, ciphertext, db_path=self.db_path
        )
        self.assertEqual(recovered, plaintext)

        # 外层哈希缺失/被修改，或实际密文被修改，都应在读取数据库前被拒绝。
        missing_hash = dict(ciphertext)
        del missing_hash['key_ct_hash']
        changed_hash = dict(ciphertext, key_ct_hash='0' * 64)
        changed_ct = dict(ciphertext, key_ct=dict(ciphertext['key_ct']))
        changed_ct['key_ct']['C0'] = ciphertext['key_ct']['C0'] * gp['egg']
        for invalid in (missing_hash, changed_hash, changed_ct):
            with self.subTest(fields=list(invalid)), patch.object(app, 'downloaddata') as download:
                with self.assertRaises(ValueError):
                    app.HybridDecrypt(group, scheme, gp, key, invalid, db_path=self.db_path)
                download.assert_not_called()

    def test_encrypt_returns_ciphertext_and_separate_hash(self):
        group = app.PairingGroup('MNT224')
        scheme = app.DACF(group)
        gp = scheme.GlobalSetup()
        pk, msk = scheme.AuthSetup(gp, 'UT')
        key = scheme.KeyGen(gp, 'USER', {'UT': msk}, {'ROLE:STUDENT@UT', 'DEGREE:PHD@UT'}, 1700000000)
        message = scheme.randomMessage()
        ct, ct_hash = scheme.Encrypt(
            gp, {'UT': pk}, message, '(ROLE:STUDENT@UT and DEGREE:PHD@UT)'
        )
        self.assertEqual(set(ct), {'policy_name', 'C0', 'C1', 'C2', 'C3', 'C4'})
        self.assertRegex(ct_hash, r'^[0-9a-f]{64}$')
        self.assertEqual(scheme.hashKeyCiphertext(ct), ct_hash)
        self.assertEqual(scheme.Decrypt(gp, key, ct), message)
        with self.assertRaisesRegex(ValueError, 'Authority public key not found'):
            scheme.Encrypt(gp, {}, message, 'ROLE:STUDENT@UT')

    def test_main_flow_uses_configured_database(self):
        output = io.StringIO()
        with patch.dict(os.environ, {'CIPHERTEXT_DATABASE_URL': str(self.db_path)}):
            with contextlib.redirect_stdout(output):
                app.main()
        result = output.getvalue()
        self.assertIn('Successful Hybrid Decryption :)', result)
        self.assertIn('Successful Repeat Attribute Hybrid Decryption :)', result)
        self.assertIn('拆分流程测试成功', result)
        self.assertIn('Key ciphertext hash verification failed.', result)
        self.assertEqual(result.count('Correctly Failed Hybrid Decryption :)'), 2)
        self.assertNotIn('Unexpected Successful', result)
        self.assertNotIn(':(', result)

    def test_dacf_is_canonical_and_legacy_imports_delegate(self):
        import development.test as legacy

        self.assertEqual(app.__name__, 'DACF')
        self.assertEqual(app.DACF.__name__, 'DACF')
        self.assertEqual(app.DACF.__module__, 'DACF')
        self.assertIs(legacy.DACF, app.DACF)
        self.assertIs(legacy.MAABE, app.DACF)
        self.assertIs(legacy.HybridEncrypt, app.HybridEncrypt)
        self.assertIs(legacy.HybridDecrypt, app.HybridDecrypt)
        self.assertIs(legacy.main, app.main)
        self.assertIs(legacy._ciphertexts, app._ciphertexts)

    def test_new_main_and_legacy_command_entry_points(self):
        root = Path(__file__).resolve().parents[1]
        for entry in (root / 'DACF.py', root / 'development' / 'test.py'):
            with self.subTest(entry=entry):
                env = dict(os.environ, CIPHERTEXT_DATABASE_URL=str(
                    Path(self.temp.name) / (entry.name + '.sqlite3')), PYTHONDONTWRITEBYTECODE='1')
                result = subprocess.run([sys.executable, '-B', str(entry)],
                                        cwd=self.temp.name, env=env, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('SM4 + DACF', result.stdout)
                self.assertIn('Successful Hybrid Decryption :)', result.stdout)
                self.assertIn('Successful Repeat Attribute Hybrid Decryption :)', result.stdout)
                self.assertIn('拆分流程测试成功', result.stdout)
                self.assertEqual(result.stdout.count('Correctly Failed Hybrid Decryption :)'), 2)
                self.assertNotIn('Unexpected Successful', result.stdout)


if __name__ == '__main__':
    unittest.main()
