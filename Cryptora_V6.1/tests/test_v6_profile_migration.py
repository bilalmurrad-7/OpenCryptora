from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from profile_migration import (
    ProfileMigrationError,
    discover_legacy_profiles,
    migrate_profile_copy,
    profile_has_vault,
)


class ProfileMigrationTests(unittest.TestCase):
    def make_profile(self, root: Path, name: str = "V0.5.0") -> Path:
        profile = root / name
        vault = profile / "vault"
        (vault / "objects").mkdir(parents=True)
        (vault / "config.json").write_text(json.dumps({
            "version": 1,
            "password_wrapper": {"salt": "x", "nonce": "x", "wrapped": "x", "kdf": {}},
            "recovery_wrapper": {"salt": "x", "nonce": "x", "wrapped": "x", "kdf": {}},
            "preferences": {"language": "de"},
        }), encoding="utf-8")
        (vault / "index.enc").write_bytes(b"old-encrypted-index")
        (vault / "objects" / ("a" * 32 + ".cryo")).write_bytes(b"encrypted-object-data")
        (profile / "index_state.json").write_text('{"generation":1}', encoding="utf-8")
        (profile / "index_state_initialized.json").write_text('{"initialized":true}', encoding="utf-8")
        (profile / "login_state.json").write_text('{"failed":0}', encoding="utf-8")
        return profile

    def test_detects_legacy_profiles_but_not_target_or_unrelated_folders(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "Cryptora"
            root.mkdir()
            legacy = self.make_profile(root)
            target = root / "V6.0"
            (root / "logs").mkdir()
            self.assertTrue(profile_has_vault(legacy))
            self.assertEqual(discover_legacy_profiles(root, target), [legacy])

    def test_copy_migration_is_verified_and_keeps_source_unchanged(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "Cryptora"
            root.mkdir()
            source = self.make_profile(root)
            target = root / "V6.0"
            target.mkdir()
            (target / "ui_language.json").write_text('{"language":"en"}', encoding="utf-8")
            before = {p.relative_to(source).as_posix(): p.read_bytes() for p in source.rglob("*") if p.is_file()}
            marker = migrate_profile_copy(source, target)
            self.assertEqual(marker["mode"], "copied-legacy-profile")
            self.assertTrue((target / "vault" / "config.json").is_file())
            migrated_config = json.loads((target / "vault" / "config.json").read_text("utf-8"))
            self.assertIs(migrated_config.get("migration_rekey_required"), True)
            self.assertTrue((target / "index_state.json").is_file())
            self.assertEqual((target / "ui_language.json").read_text("utf-8"), '{"language":"en"}')
            after = {p.relative_to(source).as_posix(): p.read_bytes() for p in source.rglob("*") if p.is_file()}
            self.assertEqual(before, after)

    def test_migration_refuses_nonempty_target_without_overwriting(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "Cryptora"
            root.mkdir()
            source = self.make_profile(root)
            target = root / "V6.0"
            (target / "vault").mkdir(parents=True)
            sentinel = target / "vault" / "keep.txt"
            sentinel.write_text("keep", encoding="utf-8")
            with self.assertRaises(ProfileMigrationError):
                migrate_profile_copy(source, target)
            self.assertEqual(sentinel.read_text("utf-8"), "keep")
            self.assertTrue((source / "vault" / "config.json").is_file())

    def test_migration_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "Cryptora"
            root.mkdir()
            source = self.make_profile(root)
            outside = Path(temp) / "outside.txt"
            outside.write_text("outside", encoding="utf-8")
            link = source / "vault" / "objects" / "linked.txt"
            try:
                link.symlink_to(outside)
            except OSError:
                self.skipTest("Symlink creation unavailable in this environment")
            with self.assertRaises(ProfileMigrationError):
                migrate_profile_copy(source, root / "V6.0")
            self.assertTrue(outside.is_file())


if __name__ == "__main__":
    unittest.main()
