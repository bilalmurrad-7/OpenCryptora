from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from backup_crypto import BackupError, create_encrypted_backup, restore_encrypted_backup


class EncryptedBackupTests(unittest.TestCase):
    def make_profile(self, root: Path) -> Path:
        profile = root / "V6.0"
        vault = profile / "vault" / "objects"
        vault.mkdir(parents=True)
        (profile / "vault" / "config.json").write_text(json.dumps({
            "version": 1,
            "password_wrapper": {"salt": "s", "nonce": "n", "wrapped": "w"},
            "recovery_wrapper": {"salt": "s", "nonce": "n", "wrapped": "w"},
        }), encoding="utf-8")
        (profile / "vault" / "index.enc").write_bytes(b"encrypted-index-data")
        (vault / ("a" * 32 + ".cryo")).write_bytes(b"encrypted-object-data")
        (profile / "index_state.json").write_text('{"generation":1}', encoding="utf-8")
        return profile

    def test_backup_is_encrypted_and_restores_exact_profile_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = self.make_profile(root)
            backup = root / "Cryptora.cryobak"
            result = create_encrypted_backup(source, backup, "A-different-long-backup-passphrase-2026!")
            self.assertTrue(backup.is_file())
            self.assertEqual(backup.read_bytes()[:8], b"CRYBACK6")
            self.assertNotIn(b"encrypted-index-data", backup.read_bytes())
            self.assertEqual(result["files"], 4)
            target = root / "restored" / "V6.0"
            restore_encrypted_backup(backup, "A-different-long-backup-passphrase-2026!", target)
            self.assertEqual((target / "vault" / "index.enc").read_bytes(), b"encrypted-index-data")
            self.assertEqual((target / "vault" / "objects" / ("a" * 32 + ".cryo")).read_bytes(), b"encrypted-object-data")
            self.assertEqual((target / "index_state.json").read_text("utf-8"), '{"generation":1}')
            restored_config = json.loads((target / "vault" / "config.json").read_text("utf-8"))
            self.assertTrue(restored_config.get("migration_rekey_required"))

    def test_wrong_password_does_not_create_target_profile(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = self.make_profile(root)
            backup = root / "Cryptora.cryobak"
            create_encrypted_backup(source, backup, "A-different-long-backup-passphrase-2026!")
            target = root / "restored" / "V6.0"
            with self.assertRaises(BackupError):
                restore_encrypted_backup(backup, "wrong-long-backup-passphrase", target)
            self.assertFalse((target / "vault").exists())

    def test_tampered_backup_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = self.make_profile(root)
            backup = root / "Cryptora.cryobak"
            create_encrypted_backup(source, backup, "A-different-long-backup-passphrase-2026!")
            content = bytearray(backup.read_bytes())
            content[len(content)//2] ^= 0x40
            backup.write_bytes(content)
            with self.assertRaises(BackupError):
                restore_encrypted_backup(backup, "A-different-long-backup-passphrase-2026!", root / "restored" / "V6.0")

    def test_backup_does_not_overwrite_existing_vault(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = self.make_profile(root)
            backup = root / "Cryptora.cryobak"
            create_encrypted_backup(source, backup, "A-different-long-backup-passphrase-2026!")
            target = root / "restored" / "V6.0"
            (target / "vault").mkdir(parents=True)
            marker = target / "vault" / "keep.txt"
            marker.write_text("keep", encoding="utf-8")
            with self.assertRaises(BackupError):
                restore_encrypted_backup(backup, "A-different-long-backup-passphrase-2026!", target)
            self.assertEqual(marker.read_text("utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
