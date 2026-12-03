from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cryptora
from vault_crypto import encrypt_bytes_to_file, CryptoraError


class IndexAnchorLifecycleTests(unittest.TestCase):
    def test_missing_anchor_after_initialization_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            vault = Path(temp) / "V6.0" / "vault"
            vault.mkdir(parents=True)
            key = os.urandom(32)
            # Create an authentic state + lifecycle marker.
            blob = b"encrypted-index-fixture"
            cryptora._write_index_state(vault, key, 7, blob)
            anchor = cryptora._index_state_path(vault)
            marker = cryptora._index_state_initialized_path(vault)
            self.assertTrue(anchor.is_file())
            self.assertTrue(marker.is_file())
            anchor.unlink()
            with self.assertRaises(CryptoraError) as caught:
                cryptora._verify_index_state(vault, key, 7, blob)
            self.assertIn("Integritätsanker fehlt", str(caught.exception))
            self.assertFalse(anchor.exists(), "must not silently recreate missing state")

    def test_valid_existing_anchor_without_lifecycle_marker_is_adopted(self):
        with tempfile.TemporaryDirectory() as temp:
            vault = Path(temp) / "V6.0" / "vault"
            vault.mkdir(parents=True)
            key = os.urandom(32)
            blob = b"encrypted-index-fixture"
            cryptora._write_index_state(vault, key, 4, blob)
            cryptora._index_state_initialized_path(vault).unlink()
            cryptora._verify_index_state(vault, key, 4, blob)
            self.assertTrue(cryptora._index_state_initialized_path(vault).is_file())


class RestoreStagingTests(unittest.TestCase):
    def test_verified_plaintext_is_published_and_journal_is_cleaned(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp}):
                key = os.urandom(32)
                object_id = "c" * 32
                source = Path(temp) / "encrypted.cryo"
                plaintext = b"restored payload" * 4096
                encrypt_bytes_to_file(plaintext, source, key, object_id=object_id)
                target_dir = Path(temp) / "export"
                target_dir.mkdir()
                target = target_dir / "restored.bin"
                cryptora.decrypt_file_to_path(source, target, key, object_id=object_id)
                self.assertEqual(target.read_bytes(), plaintext)
                registry = cryptora._pending_plaintext_registry_path()
                self.assertFalse(registry.exists())
                staging = Path(temp) / "Cryptora" / "V6.0" / "restore-staging"
                self.assertFalse(list(staging.glob("*.cryptora-tmp-*")))

    def test_bad_gcm_tag_never_publishes_final_destination(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp}):
                key = os.urandom(32)
                object_id = "d" * 32
                source = Path(temp) / "encrypted.cryo"
                encrypt_bytes_to_file(b"secret", source, key, object_id=object_id)
                data = bytearray(source.read_bytes())
                data[-1] ^= 0x01
                source.write_bytes(data)
                destination = Path(temp) / "export" / "result.txt"
                with self.assertRaises(Exception):
                    cryptora.decrypt_file_to_path(source, destination, key, object_id=object_id)
                self.assertFalse(destination.exists())
                self.assertFalse(list(destination.parent.glob("*.cryptora-tmp-*")))


if __name__ == "__main__":
    unittest.main()
