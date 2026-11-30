"""明文类型转换及混合加密回归测试，使用临时文件和数据库。"""

import io
import json
import os
from pathlib import Path
import tempfile
import unittest

import DACF as app


class PlaintextInputTests(unittest.TestCase):
    def setUp(self):
        self.sm4_key = bytes(range(16))

    def assert_round_trip(self, plaintext, expected):
        ciphertext = app.sm4_encrypt(self.sm4_key, plaintext)
        with tempfile.TemporaryDirectory() as output_dir:
            recovered = app.sm4_decrypt(self.sm4_key, ciphertext, output_dir=output_dir)
            if isinstance(plaintext, os.PathLike) or isinstance(
                    getattr(plaintext, 'name', None), (str, bytes, os.PathLike)):
                self.assertIsInstance(recovered, Path)
                name = Path(plaintext if isinstance(plaintext, os.PathLike) else plaintext.name).name
                self.assertEqual(recovered.name, name)
                self.assertEqual(recovered.read_bytes(), expected)
            elif isinstance(plaintext, (io.BytesIO, io.StringIO)):
                self.assertIs(type(recovered), type(plaintext))
                self.assertEqual(recovered.tell(), 0)
                self.assertEqual(recovered.read(), expected)
                recovered.close()
            else:
                self.assertIs(type(recovered), type(plaintext))
                self.assertEqual(recovered, expected)
                if isinstance(plaintext, memoryview):
                    self.assertEqual(recovered.readonly, plaintext.readonly)

    def test_text_and_binary_inputs(self):
        binary = bytes(range(256)) + b'\x00\xff\x80'
        for value, expected in (
            ('中文文本 🎵', '中文文本 🎵'),
            (binary, binary), (bytearray(binary), binary),
            (memoryview(binary), binary),
            (memoryview(bytearray(binary)), binary), ('', ''), (b'', b''),
        ):
            with self.subTest(type=type(value).__name__, length=len(value)):
                self.assertIsInstance(app.plaintext_to_bytes(value), bytes)
                self.assert_round_trip(value, expected)

    def test_bytearray_not_modified(self):
        value = bytearray(range(32))
        expected = bytes(value)
        self.assert_round_trip(value, expected)
        self.assertEqual(value, bytearray(expected))

    def test_path_is_binary_but_string_is_text(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '中文文件.txt'
            # 保留非 UTF-8 编码与换行，不能先按文本解码文件。
            content = '原始内容'.encode('gbk') + b'\r\n\x00\xff'
            path.write_bytes(content)
            self.assert_round_trip(path, content)
            self.assert_round_trip(str(path), str(path))
            empty = Path(directory) / 'empty.bin'
            empty.write_bytes(b'')
            self.assert_round_trip(empty, b'')

    def test_file_objects_read_from_current_position_and_stay_open(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'data.bin'
            path.write_bytes(b'prefix\x00\xff\x80')
            with path.open('rb') as source:
                source.seek(6)
                self.assert_round_trip(source, b'\x00\xff\x80')
                self.assertFalse(source.closed)
                self.assertEqual(source.read(), b'')
        for source, expected in (
            (io.BytesIO(b'\xff\x80\x00'), b'\xff\x80\x00'),
            (io.StringIO('文本流'), '文本流'),
        ):
            with source:
                self.assert_round_trip(source, expected)
                self.assertFalse(source.closed)

    def test_unsupported_values_raise_type_error(self):
        for value in (None, 12, True, {'text': 'hello'}, [0, 255], object()):
            with self.subTest(type=type(value).__name__):
                with self.assertRaisesRegex(TypeError, 'Unsupported plaintext type'):
                    app.sm4_encrypt(self.sm4_key, value)
        class InvalidReader:
            def read(self):
                return 123
        with self.assertRaisesRegex(TypeError, 'read\\(\\) must return'):
            app.sm4_encrypt(self.sm4_key, InvalidReader())

    def test_invalid_file_paths_propagate_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileNotFoundError):
                app.sm4_encrypt(self.sm4_key, Path(directory) / 'missing.mp4')
            with self.assertRaises(IsADirectoryError):
                app.sm4_encrypt(self.sm4_key, Path(directory))

    def test_hybrid_round_trip_for_text_and_binary_files(self):
        group = app.PairingGroup('MNT224')
        scheme = app.DACF(group)
        gp = scheme.GlobalSetup()
        pk, msk = scheme.AuthSetup(gp, 'UT')
        user_key = scheme.KeyGen(
            gp, 'USER', {'UT': msk}, {'ROLE:STUDENT@UT', 'DEGREE:PHD@UT'}, 1700000000
        )
        policy = '(ROLE:STUDENT@UT and DEGREE:PHD@UT)'
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / 'ciphertexts.db'
            cases = [('文本明文', '文本明文'), (bytearray(b'\xff\x00'), bytearray(b'\xff\x00'))]
            # 用任意二进制载荷检查扩展名不影响加密；这里不测试媒体解码器。
            for name in ('document.pdf', '中文图片.png', 'audio.wav', 'video.mp4'):
                source = Path(directory) / name
                content = name.encode('utf-8') + bytes(range(256))
                source.write_bytes(content)
                cases.append((source, content))
            for plaintext, expected in cases:
                with self.subTest(input=str(plaintext)):
                    encrypted = app.HybridEncrypt(
                        group, scheme, gp, {'UT': pk}, 'OWNER', plaintext,
                        policy, db_path=database,
                    )
                    recovered = app.HybridDecrypt(
                        group, scheme, gp, user_key, encrypted, db_path=database,
                        output_dir=Path(directory) / 'restored',
                    )
                    if isinstance(plaintext, Path):
                        self.assertIsInstance(recovered, Path)
                        self.assertEqual(recovered.name, plaintext.name)
                        self.assertEqual(recovered.read_bytes(), expected)
                        self.assertEqual(plaintext.read_bytes(), expected)
                    else:
                        self.assertIs(type(recovered), type(plaintext))
                        self.assertEqual(recovered, expected)

    def test_file_collision_never_overwrites(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'video.mp4'
            source.write_bytes(b'original video')
            encrypted = app.sm4_encrypt(self.sm4_key, source)
            with self.assertRaises(FileExistsError):
                app.sm4_decrypt(self.sm4_key, encrypted, output_dir=root)
            self.assertEqual(source.read_bytes(), b'original video')
            output = root / 'output'
            restored = app.sm4_decrypt(self.sm4_key, encrypted, output_dir=output)
            with self.assertRaises(FileExistsError):
                app.sm4_decrypt(self.sm4_key, encrypted, output_dir=output)
            self.assertEqual(restored.read_bytes(), b'original video')
            link_dir = root / 'links'
            link_dir.mkdir()
            (link_dir / source.name).symlink_to(source)
            with self.assertRaises(FileExistsError):
                app.sm4_decrypt(self.sm4_key, encrypted, output_dir=link_dir)
            self.assertEqual(source.read_bytes(), b'original video')

    def test_default_output_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'file.bin'
            source.write_bytes(b'\x00\xff')
            encrypted = app.sm4_encrypt(self.sm4_key, source)
            previous_directory = Path.cwd()
            try:
                os.chdir(root)
                restored = app.sm4_decrypt(self.sm4_key, encrypted)
                self.assertEqual(restored, root / 'decrypted_files' / 'file.bin')
                self.assertEqual(restored.read_bytes(), b'\x00\xff')
            finally:
                os.chdir(previous_directory)

    def test_authentication_fails_before_any_file_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'private.txt'
            source.write_bytes(b'confidential')
            encrypted = app.sm4_encrypt(self.sm4_key, source)
            output = root / 'output'
            with self.assertRaisesRegex(ValueError, 'authentication failed'):
                app.sm4_decrypt(b'X' * 16, encrypted, output_dir=output)
            for field, index in (('iv', 0), ('ciphertext', 20), ('ciphertext', -1)):
                changed = dict(encrypted)
                data = bytearray(changed[field])
                data[index] ^= 1
                changed[field] = bytes(data)
                with self.subTest(field=field, index=index):
                    with self.assertRaisesRegex(ValueError, 'authentication failed'):
                        app.sm4_decrypt(self.sm4_key, changed, output_dir=output)
                    self.assertFalse(output.exists())

    def _encrypt_metadata(self, metadata, content=b'data'):
        header = json.dumps(metadata).encode('utf-8')
        payload = len(header).to_bytes(4, 'big') + header + content
        crypt = app.CryptSM4()
        crypt.set_key(self.sm4_key, app.SM4_ENCRYPT)
        iv = b'0' * 16
        ciphertext = app._SM4_FORMAT_V1 + crypt.crypt_cbc(iv, payload)
        ciphertext += app._sm4_envelope_tag(self.sm4_key, iv, ciphertext)
        return {'iv': iv, 'ciphertext': ciphertext}

    def test_unsafe_filenames_and_invalid_metadata_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            for name in ('../outside.txt', '/tmp/outside', 'a/b', 'a\\b',
                         'C:outside', '.', '..', '', 'bad\x00name'):
                metadata = {'version': 1, 'type': 'file', 'filename': name, 'content_length': 4}
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'filename'):
                    app.sm4_decrypt(self.sm4_key, self._encrypt_metadata(metadata), output_dir=output)
                self.assertFalse(output.exists())
            for metadata in (
                {'version': 2, 'type': 'bytes', 'content_length': 4},
                {'version': 1, 'type': 'bytes', 'content_length': 3},
                {'version': 1, 'type': 'object', 'content_length': 4},
            ):
                with self.subTest(metadata=metadata), self.assertRaises(ValueError):
                    app.sm4_decrypt(self.sm4_key, self._encrypt_metadata(metadata), output_dir=output)

    def test_legacy_ciphertext_returns_bytes(self):
        original = b'legacy\x00\xff\x80'
        crypt = app.CryptSM4()
        crypt.set_key(self.sm4_key, app.SM4_ENCRYPT)
        legacy = {'iv': b'0' * 16, 'ciphertext': crypt.crypt_cbc(b'0' * 16, original)}
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / 'ciphertexts.db'
            legacy['data_id'] = 'legacy'
            address, _ = app.uploaddata(legacy, db_path=database)
            recovered = app.sm4_decrypt(self.sm4_key, app.downloaddata(address, db_path=database))
            self.assertIsInstance(recovered, bytes)
            self.assertEqual(recovered, original)
        # 二进制内容即使以格式标记开头，仍按 bytes 还原。
        self.assert_round_trip(app._SM4_FORMAT_V1 + original, app._SM4_FORMAT_V1 + original)

    def test_damaged_or_unknown_format_is_rejected(self):
        encrypted = app.sm4_encrypt(self.sm4_key, b'content')
        for index in (0, len(app._SM4_FORMAT_V1) - 1):
            changed = dict(encrypted)
            data = bytearray(changed['ciphertext'])
            data[index] ^= 1
            changed['ciphertext'] = bytes(data)
            with self.subTest(index=index), self.assertRaises(ValueError):
                app.sm4_decrypt(self.sm4_key, changed)
        for length in (0, 10, len(encrypted['ciphertext']) - 1):
            changed = dict(encrypted, ciphertext=encrypted['ciphertext'][:length])
            with self.subTest(length=length), self.assertRaises(ValueError):
                app.sm4_decrypt(self.sm4_key, changed)

    def test_named_text_stream_and_memoryview_constraints(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / '中文.txt'
            content = '保留原编码\n'.encode('gbk')
            source.write_bytes(content)
            with source.open('r', encoding='gbk') as stream:
                self.assert_round_trip(stream, content)
        with self.assertRaisesRegex(TypeError, 'unsigned-byte memoryview'):
            app.sm4_encrypt(self.sm4_key, memoryview(b'abcd').cast('I'))


if __name__ == '__main__':
    unittest.main()
