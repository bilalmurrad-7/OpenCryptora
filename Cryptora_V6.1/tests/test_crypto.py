import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptora import (
    CryptoraError, INDEX_AAD, WRAP_PASSWORD_AAD, create_wrapper, open_wrapper,
    new_recovery_key, parse_recovery_key, encrypt_file, verify_encrypted_file,
    decrypt_file_to_path, decrypt_file_to_bytes, encrypt_bytes_to_file, save_manifest, load_manifest, import_path, restore_item, object_path, replace_encrypted_entry_in_vault,
)


class CryptoraCryptoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.key = os.urandom(32)

    def tearDown(self):
        self.temp.cleanup()

    def test_password_wrapper_roundtrip_and_wrong_password(self):
        wrapper = create_wrapper(b"a strong test password", self.key, WRAP_PASSWORD_AAD)
        self.assertEqual(open_wrapper(b"a strong test password", wrapper, WRAP_PASSWORD_AAD), self.key)
        with self.assertRaises(CryptoraError):
            open_wrapper(b"wrong password", wrapper, WRAP_PASSWORD_AAD)

    def test_recovery_key_roundtrip(self):
        raw, printable = new_recovery_key()
        self.assertEqual(parse_recovery_key(printable), raw)
        self.assertEqual(parse_recovery_key(printable.replace("-", " ")), raw)

    def test_file_roundtrip_empty_small_and_large(self):
        for name, content in [
            ("empty.bin", b""),
            ("small.bin", b"Cryptora test data"),
            ("large.bin", os.urandom(3 * 1024 * 1024 + 17)),
        ]:
            source = self.root / name
            encrypted = self.root / (name + ".cryo")
            restored = self.root / (name + ".restored")
            source.write_bytes(content)
            info = encrypt_file(source, encrypted, self.key)
            checked = verify_encrypted_file(encrypted, self.key, info["sha256"])
            self.assertEqual(checked["size"], len(content))
            decrypt_file_to_path(encrypted, restored, self.key)
            self.assertEqual(restored.read_bytes(), content)

    def test_in_memory_edit_encryption_roundtrip(self):
        encrypted = self.root / "edited.cryo"
        payload = "Privater Text – geändert in Cryptora".encode("utf-8")
        info = encrypt_bytes_to_file(payload, encrypted, self.key)
        checked = verify_encrypted_file(encrypted, self.key, info["sha256"])
        self.assertEqual(checked["size"], len(payload))
        self.assertEqual(decrypt_file_to_bytes(encrypted, self.key), payload)

    def test_edit_entry_commits_new_ciphertext_then_removes_old(self):
        vault = self.root / "vault"
        (vault / "objects").mkdir(parents=True)
        original = self.root / "memo.txt"
        original.write_text("old text", encoding="utf-8")
        manifest = {"version": 1, "items": []}
        import_path(original, vault, self.key, manifest, move_originals=False)
        loaded, _ = load_manifest(vault, self.key)
        entry = loaded["items"][0]["files"][0]
        old_id = entry["object_id"]
        replace_encrypted_entry_in_vault(vault, self.key, loaded, entry, b"new text")
        reopened, _ = load_manifest(vault, self.key)
        updated = reopened["items"][0]["files"][0]
        self.assertNotEqual(updated["object_id"], old_id)
        self.assertFalse((vault / "objects" / f"{old_id}.cryo").exists())
        self.assertEqual(decrypt_file_to_bytes(object_path(vault / "objects", updated["object_id"]), self.key, object_id=updated["object_id"]), b"new text")

    def test_edit_entry_keeps_old_ciphertext_if_index_commit_fails(self):
        from unittest.mock import patch
        vault = self.root / "vault"
        (vault / "objects").mkdir(parents=True)
        original = self.root / "memo.txt"
        original.write_text("old text", encoding="utf-8")
        manifest = {"version": 1, "items": []}
        import_path(original, vault, self.key, manifest, move_originals=False)
        loaded, _ = load_manifest(vault, self.key)
        entry = loaded["items"][0]["files"][0]
        old_id = entry["object_id"]
        with patch("cryptora.save_manifest", side_effect=OSError("simulated commit failure")):
            with self.assertRaises(OSError):
                replace_encrypted_entry_in_vault(vault, self.key, loaded, entry, b"new text")
        self.assertEqual(entry["object_id"], old_id)
        self.assertTrue((vault / "objects" / f"{old_id}.cryo").exists())
        self.assertEqual(len(list((vault / "objects").glob("*.cryo"))), 1)

    def test_in_memory_decrypt_enforces_size_limit(self):
        encrypted = self.root / "bounded.cryo"
        encrypt_bytes_to_file(b"123456789", encrypted, self.key)
        with self.assertRaises(CryptoraError):
            decrypt_file_to_bytes(encrypted, self.key, max_bytes=8)

    def test_ciphertext_tamper_is_detected(self):
        source = self.root / "source.bin"
        encrypted = self.root / "source.cryo"
        source.write_bytes(b"authenticity matters" * 100)
        info = encrypt_file(source, encrypted, self.key)
        blob = bytearray(encrypted.read_bytes())
        blob[-1] ^= 0x01
        encrypted.write_bytes(blob)
        with self.assertRaises(Exception):
            verify_encrypted_file(encrypted, self.key, info["sha256"])


    def test_import_file_copy_then_restore(self):
        vault = self.root / "vault"
        (vault / "objects").mkdir(parents=True)
        original = self.root / "notes.txt"
        original.write_text("private notes", encoding="utf-8")
        manifest = {"version": 1, "items": []}
        result = import_path(original, vault, self.key, manifest, move_originals=False)
        self.assertIn("beibehalten", result)
        self.assertTrue(original.exists())
        loaded, _ = load_manifest(vault, self.key)
        self.assertEqual(len(loaded["items"]), 1)
        restored_dir = self.root / "restored"
        restored_dir.mkdir()
        restore_item(loaded["items"][0], vault, self.key, restored_dir)
        self.assertEqual((restored_dir / "notes.txt").read_text(encoding="utf-8"), "private notes")

    def test_import_folder_move_keeps_complete_encrypted_copy(self):
        vault = self.root / "vault"
        (vault / "objects").mkdir(parents=True)
        original_dir = self.root / "Project"
        (original_dir / "sub").mkdir(parents=True)
        (original_dir / "a.txt").write_text("alpha", encoding="utf-8")
        (original_dir / "sub" / "b.txt").write_text("beta", encoding="utf-8")
        manifest = {"version": 1, "items": []}
        result = import_path(original_dir, vault, self.key, manifest, move_originals=True)
        self.assertIn("2 Originaldatei(en) entfernt", result)
        self.assertFalse(original_dir.exists())
        loaded, _ = load_manifest(vault, self.key)
        restored_dir = self.root / "restore_here"
        restored_dir.mkdir()
        restore_item(loaded["items"][0], vault, self.key, restored_dir)
        self.assertEqual((restored_dir / "Project" / "a.txt").read_text(encoding="utf-8"), "alpha")
        self.assertEqual((restored_dir / "Project" / "sub" / "b.txt").read_text(encoding="utf-8"), "beta")



    def test_import_verification_failure_never_deletes_original(self):
        vault = self.root / "vault"
        (vault / "objects").mkdir(parents=True)
        original = self.root / "important.txt"
        original.write_text("keep this", encoding="utf-8")
        manifest = {"version": 1, "items": []}
        with patch("cryptora.verify_encrypted_file", side_effect=RuntimeError("verification failure")):
            with self.assertRaises(RuntimeError):
                import_path(original, vault, self.key, manifest, move_originals=True)
        self.assertTrue(original.exists())
        self.assertEqual(manifest["items"], [])
        self.assertEqual(list((vault / "objects").glob("*.cryo")), [])

    def test_object_id_rejects_path_traversal(self):
        with self.assertRaises(CryptoraError):
            object_path(self.root, "../../outside")

    def test_index_backup_tracks_latest_committed_version(self):
        vault = self.root / "vault"
        vault.mkdir()
        first = {"version": 1, "items": [{"id": "one", "name": "first"}]}
        second = {"version": 1, "items": first["items"] + [{"id": "two", "name": "second"}]}
        save_manifest(vault, self.key, first)
        save_manifest(vault, self.key, second)
        (vault / "index.enc").write_bytes(b"corrupt")
        loaded, used_backup = load_manifest(vault, self.key)
        self.assertTrue(used_backup)
        self.assertEqual(loaded, second)

    def test_encrypted_manifest_roundtrip(self):
        vault = self.root / "vault"
        vault.mkdir()
        manifest = {"version": 1, "items": [{"id": "test", "name": "secret-name.txt"}]}
        save_manifest(vault, self.key, manifest)
        loaded, used_backup = load_manifest(vault, self.key)
        self.assertEqual(loaded, manifest)
        self.assertFalse(used_backup)
        self.assertNotIn(b"secret-name.txt", (vault / "index.enc").read_bytes())


if __name__ == "__main__":
    unittest.main()
