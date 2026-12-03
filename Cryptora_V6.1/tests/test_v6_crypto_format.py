from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vault_crypto import (
    FILE_MAGIC, FILE_MAGIC_V2, FILE_MAGIC_V3, FILE_AAD, NONCE_LEN,
    derive_subkey, file_aad_for_object_id, derive_file_key,
    encrypt_bytes_to_file, decrypt_file_to_bytes, verify_encrypted_file,
    CryptoraError,
)


class Version3ObjectKeyTests(unittest.TestCase):
    def test_new_object_files_use_v3_and_have_different_subkeys_by_object_id(self):
        key = os.urandom(32)
        first = "1" * 32
        second = "2" * 32
        file_key_a = derive_file_key(key, FILE_MAGIC_V3, first)
        file_key_b = derive_file_key(key, FILE_MAGIC_V3, second)
        self.assertNotEqual(file_key_a, file_key_b)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "object.cryo"
            info = encrypt_bytes_to_file(b"new v3 object", path, key, object_id=first)
            self.assertEqual(path.read_bytes()[:8], FILE_MAGIC_V3)
            self.assertEqual(decrypt_file_to_bytes(path, key, object_id=first), b"new v3 object")
            self.assertEqual(verify_encrypted_file(path, key, info["sha256"], object_id=first)["size"], 13)
            with self.assertRaises(CryptoraError):
                decrypt_file_to_bytes(path, key, object_id=second)

    def test_legacy_v1_objects_remain_readable(self):
        key = os.urandom(32)
        nonce = os.urandom(NONCE_LEN)
        plaintext = b"legacy v1 file"
        ciphertext = AESGCM(derive_subkey(key, b"file-encryption")).encrypt(nonce, plaintext, FILE_AAD)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "old-v1.cryo"
            path.write_bytes(FILE_MAGIC + nonce + ciphertext)
            self.assertEqual(decrypt_file_to_bytes(path, key), plaintext)

    def test_legacy_v2_objects_remain_readable(self):
        key = os.urandom(32)
        object_id = "a" * 32
        nonce = os.urandom(NONCE_LEN)
        plaintext = b"legacy v2 object"
        aad = file_aad_for_object_id(object_id)
        ciphertext = AESGCM(derive_subkey(key, b"file-encryption")).encrypt(nonce, plaintext, aad)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "old-v2.cryo"
            path.write_bytes(FILE_MAGIC_V2 + nonce + ciphertext)
            self.assertEqual(decrypt_file_to_bytes(path, key, object_id=object_id), plaintext)


if __name__ == "__main__":
    unittest.main()
