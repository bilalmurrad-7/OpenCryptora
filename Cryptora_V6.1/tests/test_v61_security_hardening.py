from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import cryptora
from backup_crypto import BackupError, create_encrypted_backup
from package_release import checked_relative
from path_safety import is_link_or_reparse


class ReparsePointHardeningTests(unittest.TestCase):
    def test_windows_reparse_attribute_is_detected_without_path_is_junction(self):
        fake_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x0400)
        with patch.object(Path, "lstat", return_value=fake_info):
            self.assertTrue(is_link_or_reparse(Path("C:/sample/junction")))

    def test_import_rejects_directory_symlink_before_deleting_external_originals(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "selected"
            outside = root / "outside"
            source.mkdir()
            outside.mkdir()
            original = outside / "keep.txt"
            original.write_text("still here", encoding="utf-8")
            try:
                (source / "linked-folder").symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest("Directory symlinks are unavailable on this host")
            vault = root / "vault"
            vault.mkdir()
            with self.assertRaises(cryptora.CryptoraError):
                cryptora.import_path(source, vault, b"K" * 32, {"version": 1, "items": []}, move_originals=True)
            self.assertEqual(original.read_text("utf-8"), "still here")

    def test_import_rejects_file_symlink_inside_selected_folder(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "selected"
            source.mkdir()
            outside = root / "outside.txt"
            outside.write_text("external", encoding="utf-8")
            try:
                (source / "linked.txt").symlink_to(outside)
            except OSError:
                self.skipTest("File symlinks are unavailable on this host")
            with self.assertRaises(cryptora.CryptoraError):
                cryptora.collect_folder(source)

    @unittest.skipUnless(os.name == "nt", "NTFS junction regression runs on Windows")
    def test_python311_style_ntfs_junction_is_rejected_before_external_original_removal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "selected"
            outside = root / "outside"
            vault = root / "vault"
            source.mkdir(); outside.mkdir(); vault.mkdir()
            original = outside / "must-survive.txt"
            original.write_text("external original", encoding="utf-8")
            junction = source / "external-junction"
            created = subprocess.run(
                ["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
                capture_output=True, text=True, check=False,
            )
            if created.returncode != 0:
                self.skipTest(f"Could not create NTFS junction: {created.stderr or created.stdout}")
            try:
                with self.assertRaises(cryptora.CryptoraError):
                    cryptora.import_path(source, vault, b"K" * 32, {"version": 1, "items": []}, move_originals=True)
                self.assertEqual(original.read_text("utf-8"), "external original")
            finally:
                try:
                    junction.rmdir()
                except OSError:
                    pass

    @unittest.skipUnless(os.name == "nt", "NTFS junction regression runs on Windows")
    def test_backup_rejects_ntfs_junction_vault_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            profile = self._make_profile(root)
            vault = profile / "vault"
            real_vault = profile / "vault-real"
            vault.rename(real_vault)
            linked = subprocess.run(
                ["cmd.exe", "/d", "/c", "mklink", "/J", str(vault), str(real_vault)],
                capture_output=True, text=True, check=False,
            )
            if linked.returncode != 0:
                self.skipTest(f"Could not create NTFS junction: {linked.stderr or linked.stdout}")
            try:
                with self.assertRaises(BackupError):
                    create_encrypted_backup(profile, root / "backup.cryobak", "a separate long backup passphrase 2026")
            finally:
                try:
                    vault.rmdir()
                except OSError:
                    pass


class BackupSidecarHardeningTests(unittest.TestCase):
    def _make_profile(self, root: Path) -> Path:
        profile = root / "V6.0"
        objects = profile / "vault" / "objects"
        objects.mkdir(parents=True)
        (profile / "vault" / "config.json").write_text(json.dumps({
            "version": 1,
            "password_wrapper": {"salt": "s", "nonce": "n", "wrapped": "w"},
            "recovery_wrapper": {"salt": "s", "nonce": "n", "wrapped": "w"},
        }), encoding="utf-8")
        (profile / "vault" / "index.enc").write_bytes(b"ciphertext-index")
        (objects / ("a" * 32 + ".cryo")).write_bytes(b"ciphertext-object")
        return profile

    def test_external_sidecar_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            profile = self._make_profile(root)
            external = root / "outside-private-file.txt"
            external.write_text("must not enter profile backup", encoding="utf-8")
            sidecar = profile / "ui_language.json"
            try:
                sidecar.symlink_to(external)
            except OSError:
                self.skipTest("Symlinks are unavailable on this host")
            target = root / "backup.cryobak"
            with self.assertRaises(BackupError):
                create_encrypted_backup(profile, target, "a separate long backup passphrase 2026")
            self.assertFalse(target.exists())
            self.assertEqual(external.read_text("utf-8"), "must not enter profile backup")

    def test_vault_reparse_root_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            profile = self._make_profile(root)
            vault = profile / "vault"
            detached = profile / "vault-real"
            vault.rename(detached)
            try:
                vault.symlink_to(detached, target_is_directory=True)
            except OSError:
                self.skipTest("Directory symlinks are unavailable on this host")
            with self.assertRaises(BackupError):
                create_encrypted_backup(profile, root / "backup.cryobak", "a separate long backup passphrase 2026")


class WindowsPathAndReleaseHardeningTests(unittest.TestCase):
    def test_release_path_rejects_posix_and_windows_traversal_forms(self):
        for value in (
            "../outside.txt", "..\\outside.txt", "folder\\..\\outside.txt",
            "C:\\outside.txt", "C:outside.txt", "\\\\server\\share\\file",
            "/absolute/path", "folder/../outside.txt", "folder:name.txt",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                checked_relative(value)

    def test_release_path_accepts_portable_relative_path(self):
        self.assertEqual(checked_relative("docs/SECURITY.md"), Path("docs") / "SECURITY.md")

    def test_release_path_rejects_generated_tree_components(self):
        for value in (".venv/secret", "docs/__pycache__/x.pyc", "build/output.exe", "tests/dist/item"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                checked_relative(value)


class AuditFixPresenceTests(unittest.TestCase):
    def test_public_password_blocklist_contains_only_generic_weak_entries(self):
        # Freeze the reviewed generic list so no one-off, person-specific entry can
        # silently reappear in the public source tree.
        expected = frozenset({
            "123456", "123456789", "1234567890", "12345678", "111111", "000000",
            "password", "password1", "password123", "passwort", "passwort1", "passwort123",
            "qwerty", "qwerty123", "qwertz", "asdfgh", "asdfghjkl", "letmein", "welcome",
            "admin", "administrator", "iloveyou", "abc123", "abcdef", "abcdefgh", "football",
            "monkey", "dragon", "master", "sunshine", "princess", "secret", "login",
            "cryptora", "cryptora123", "hallo123", "hallo1234", "geheim123", "passwort!",
            "password!", "123qwe", "qwe123", "1q2w3e4r",
        })
        self.assertEqual(cryptora.COMMON_PASSWORDS, expected)

    def test_patched_dependency_versions_are_pinned(self):
        root = Path(__file__).resolve().parents[1]
        runtime = (root / "requirements.lock").read_text("utf-8")
        build = (root / "build-requirements.lock").read_text("utf-8")
        self.assertIn("cryptography==46.0.5", runtime)
        self.assertIn("pypdfium2==5.15.2", runtime)
        self.assertIn("lxml==6.2.1", runtime)
        self.assertIn("PyInstaller==6.22.3", build)

    def test_parser_is_onedir_and_job_membership_is_verified_before_input(self):
        root = Path(__file__).resolve().parents[1]
        build = (root / "Build_EXE.bat").read_text("utf-8")
        app = (root / "cryptora.py").read_text("utf-8")
        job = (root / "windows_job.py").read_text("utf-8")
        self.assertIn("--console --onedir", build)
        self.assertNotIn("--console --onefile", build)
        self.assertIn('"CryptoraParser" / "CryptoraParser.exe"', app)
        self.assertIn("IsProcessInJob", job)
        self.assertIn("CreateToolhelp32Snapshot", job)
        self.assertIn("ResumeThread", job)
        self.assertIn("CREATE_SUSPENDED", app)
        self.assertIn("resume_parser_process(process)", app)
        self.assertIn("communicate(input=payload", app)
        self.assertLess(app.index("assign_parser_to_limited_job(process"), app.index("resume_parser_process(process)"))
        self.assertLess(app.index("resume_parser_process(process)"), app.index("communicate(input=payload"))

    def test_uninstaller_removes_exact_allowlisted_source_files_and_only_empty_dirs(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "cryptora.py").read_text("utf-8")
        self.assertIn('release_manifest.get("directory_files", [])', source)
        self.assertIn("Get-ChildItem -LiteralPath $candidate -Force | Select-Object -First 1", source)
        self.assertNotIn("known_dirs) + generated_dirs", source)

    def test_manifest_has_exact_directory_file_allowlist(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "release_files.json").read_text("utf-8"))
        listed = set(manifest["directory_files"])
        for directory in manifest["directories"]:
            for path in (root / directory).rglob("*"):
                if path.is_file() and "__pycache__" not in path.parts:
                    self.assertIn(path.relative_to(root).as_posix(), listed)
        self.assertIn("path_safety.py", manifest["files"])


if __name__ == "__main__":
    unittest.main()
