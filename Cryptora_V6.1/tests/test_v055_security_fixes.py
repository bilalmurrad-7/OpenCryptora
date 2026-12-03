import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptora import (
    APP_VERSION, MIN_PASSWORD_LENGTH, COMMON_PASSWORDS, CryptoraError,
    app_data_dir, cleanup_pending_plaintext, create_wrapper, open_wrapper,
    open_password_wrapper_compat, normalized_password_bytes, normalize_password_text,
    password_strength, validate_new_password, encrypt_bytes_to_file,
    decrypt_file_to_bytes, verify_encrypted_file, FILE_MAGIC, FILE_MAGIC_V2, FILE_MAGIC_V3,
    save_manifest, load_manifest, replace_encrypted_entry_in_vault,
    _register_pending_plaintext, _unregister_pending_plaintext, object_path,
    _assert_regular_source, restore_item, run_parser_worker,
    create_encrypted_revision_backup, write_error_log, load_config,
)
from cryptora import WRAP_PASSWORD_AAD


class PasswordPolicy055Tests(unittest.TestCase):
    def test_release_and_minimum(self):
        self.assertEqual(APP_VERSION, "6.1")
        self.assertEqual(MIN_PASSWORD_LENGTH, 10)

    def test_common_and_predictable_passwords_are_rejected(self):
        for value in ("1234567890", "Passwort123!", "Qwerty12345", "Cryptora123!", "Aaaaaaaa123!", "P@ssw0rd123!"):
            with self.subTest(value=value):
                with self.assertRaises(CryptoraError):
                    validate_new_password(value, value)

    def test_new_passphrase_policy_does_not_truncate_longer_passwords(self):
        value = "RiversBeyondSilentMountains-2044!"
        validate_new_password(value, value)
        self.assertEqual(normalized_password_bytes(value), value.encode("utf-8"))

    def test_strong_unique_password_is_accepted_and_longer_is_allowed(self):
        value = "A7!mQ2#rL9vB4@xZ"
        validate_new_password(value, value)
        longer = "MistyHarbor-CopperFalcon-2041!"
        validate_new_password(longer, longer)
        self.assertEqual(password_strength(longer)[0], 4)

    def test_strength_score_detects_short_common_and_sequential_patterns(self):
        self.assertEqual(password_strength("1234567890")[0], 0)
        self.assertEqual(password_strength("qwertyuiop")[0], 0)
        self.assertGreaterEqual(password_strength("A7!mQ2#rL9vB4@xZ")[0], 2)

    def test_unicode_nfc_password_compatibility_and_migration_flag(self):
        composed = "Café-Strong-Passphrase-2031!"
        decomposed = "Cafe\u0301-Strong-Passphrase-2031!"
        key = b"K" * 32
        legacy_wrapper = create_wrapper(decomposed.encode("utf-8"), key, WRAP_PASSWORD_AAD)
        recovered, migrate = open_password_wrapper_compat(decomposed, legacy_wrapper)
        self.assertEqual(recovered, key)
        self.assertTrue(migrate)
        nfc_wrapper = create_wrapper(normalized_password_bytes(composed), key, WRAP_PASSWORD_AAD)
        recovered2, migrate2 = open_password_wrapper_compat(decomposed, nfc_wrapper)
        self.assertEqual(recovered2, key)
        self.assertFalse(migrate2)
        self.assertEqual(normalize_password_text(decomposed), composed)


class ObjectBindingAndIndexRollbackTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.vault = self.root / "vault"
        self.vault.mkdir()
        (self.vault / "objects").mkdir()
        self.key = b"M" * 32

    def tearDown(self):
        self.temp.cleanup()

    def test_new_objects_are_bound_to_their_manifest_object_id(self):
        object_id = "a" * 32
        file_path = object_path(self.vault / "objects", object_id)
        info = encrypt_bytes_to_file(b"bound data", file_path, self.key, object_id=object_id)
        self.assertEqual(file_path.read_bytes()[:8], FILE_MAGIC_V3)
        self.assertEqual(decrypt_file_to_bytes(file_path, self.key, object_id=object_id), b"bound data")
        self.assertEqual(verify_encrypted_file(file_path, self.key, info["sha256"], object_id=object_id)["size"], 10)
        with self.assertRaises(Exception):
            decrypt_file_to_bytes(file_path, self.key, object_id="b" * 32)

    def test_legacy_v1_objects_remain_readable(self):
        file_path = self.vault / "objects" / "legacy.cryo"
        encrypt_bytes_to_file(b"legacy", file_path, self.key)
        self.assertEqual(file_path.read_bytes()[:8], FILE_MAGIC)
        self.assertEqual(decrypt_file_to_bytes(file_path, self.key), b"legacy")

    def test_index_generation_anchor_detects_vault_only_rollback(self):
        manifest = {"version": 1, "items": [{"id": "one", "name": "first"}]}
        save_manifest(self.vault, self.key, manifest)
        old_blob = (self.vault / "index.enc").read_bytes()
        self.assertEqual(manifest["generation"], 1)
        manifest["items"].append({"id": "two", "name": "second"})
        save_manifest(self.vault, self.key, manifest)
        self.assertEqual(manifest["generation"], 2)
        (self.vault / "index.enc").write_bytes(old_blob)
        with self.assertRaises(CryptoraError):
            load_manifest(self.vault, self.key)

    def test_index_state_hmac_tampering_is_rejected(self):
        manifest = {"version": 1, "items": []}
        save_manifest(self.vault, self.key, manifest)
        state_path = self.vault.parent / "index_state.json"
        state = json.loads(state_path.read_text("utf-8"))
        state["generation"] += 10
        state_path.write_text(json.dumps(state), encoding="utf-8")
        with self.assertRaises(CryptoraError):
            load_manifest(self.vault, self.key)

    def test_stale_manifest_snapshot_cannot_overwrite_a_newer_generation(self):
        manifest = {"version": 1, "items": [{"id": "first"}]}
        save_manifest(self.vault, self.key, manifest)
        stale = copy.deepcopy(manifest)
        manifest["items"].append({"id": "second"})
        save_manifest(self.vault, self.key, manifest)
        with self.assertRaises(CryptoraError):
            save_manifest(self.vault, self.key, stale)
        loaded, _ = load_manifest(self.vault, self.key)
        self.assertEqual([x["id"] for x in loaded["items"]], ["first", "second"])

    def test_load_and_save_update_generation_and_state_anchor(self):
        manifest = {"version": 1, "items": []}
        save_manifest(self.vault, self.key, manifest)
        loaded, recovered = load_manifest(self.vault, self.key)
        self.assertFalse(recovered)
        self.assertEqual(loaded["generation"], 1)
        loaded["items"].append({"id": "new"})
        save_manifest(self.vault, self.key, loaded)
        loaded2, _ = load_manifest(self.vault, self.key)
        self.assertEqual(loaded2["generation"], 2)
        self.assertTrue((self.root / "index_state.json").exists())

    def test_stale_editor_reference_resolves_current_manifest_entry_by_object_id(self):
        old_id = "1" * 32
        old_path = object_path(self.vault / "objects", old_id)
        info = encrypt_bytes_to_file(b"before", old_path, self.key, object_id=old_id)
        live_entry = {"object_id": old_id, "relative_path": "note.txt", "size": info["size"], "sha256": info["sha256"]}
        stale_reference = copy.deepcopy(live_entry)
        manifest = {"version": 1, "items": [{"id": "item", "name": "note.txt", "kind": "file", "files": [live_entry]}]}
        save_manifest(self.vault, self.key, manifest)
        replace_encrypted_entry_in_vault(self.vault, self.key, manifest, stale_reference, b"after")
        new_id = live_entry["object_id"]
        self.assertNotEqual(new_id, old_id)
        self.assertEqual(stale_reference["object_id"], new_id)
        self.assertEqual(decrypt_file_to_bytes(object_path(self.vault / "objects", new_id), self.key, object_id=new_id), b"after")
        self.assertFalse(old_path.exists())

    def test_encrypted_revision_backup_keeps_old_content_as_new_bound_object(self):
        object_id = "3" * 32
        object_file = object_path(self.vault / "objects", object_id)
        info = encrypt_bytes_to_file(b"original DOCX bytes", object_file, self.key, object_id=object_id)
        entry = {"object_id": object_id, "relative_path": "report.docx", "size": info["size"], "sha256": info["sha256"]}
        item = {"id": "doc", "name": "report.docx", "kind": "file", "files": [entry], "directories": []}
        manifest = {"version": 1, "items": [item]}
        save_manifest(self.vault, self.key, manifest)
        backup_name = create_encrypted_revision_backup(self.vault, self.key, manifest, item, entry, b"original DOCX bytes")
        backup_item = next(value for value in manifest["items"] if value["name"] == backup_name)
        backup_entry = backup_item["files"][0]
        self.assertEqual(decrypt_file_to_bytes(object_path(self.vault / "objects", backup_entry["object_id"]), self.key,
                                               object_id=backup_entry["object_id"]), b"original DOCX bytes")

    def test_stale_reference_for_deleted_file_fails_without_new_object(self):
        stale = {"object_id": "2" * 32, "relative_path": "old.txt"}
        manifest = {"version": 1, "items": []}
        with self.assertRaises(CryptoraError):
            replace_encrypted_entry_in_vault(self.vault, self.key, manifest, stale, b"ignored")
        self.assertEqual(list((self.vault / "objects").iterdir()), [])


class SourceAndTemporaryPlaintextTests(unittest.TestCase):
    def test_import_of_vault_parent_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            vault = root / "Cryptora" / "V6.0" / "vault"
            vault.mkdir(parents=True)
            with self.assertRaises(CryptoraError):
                _assert_regular_source(root / "Cryptora", vault)
            with self.assertRaises(CryptoraError):
                _assert_regular_source(root, vault)

    def test_new_vault_config_defaults_to_copy_not_remove_originals(self):
        # A missing config is intentionally represented as None; the first-vault
        # creation flow supplies the safe default and persists it with config.json.
        source = (Path(__file__).resolve().parents[1] / "cryptora.py").read_text(encoding="utf-8")
        self.assertIn('"preferences": {"move_originals": False, "auto_lock_minutes": 5', source)
        with tempfile.TemporaryDirectory() as temp:
            vault = Path(temp) / "vault"
            self.assertIsNone(load_config(vault))

    def test_error_log_is_local_and_returns_reference_id(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            try:
                raise RuntimeError("sample internal diagnostic")
            except RuntimeError as exc:
                reference = write_error_log(root, "unit test", exc)
            self.assertEqual(len(reference), 10)
            log = root / "logs" / "cryptora-errors.log"
            self.assertTrue(log.exists())
            self.assertIn(reference, log.read_text(encoding="utf-8"))
            self.assertIn("sample internal diagnostic", log.read_text(encoding="utf-8"))

    def test_pending_plaintext_registry_cleans_only_registered_uuid_temps(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"LOCALAPPDATA": temp}):
            app_root = app_data_dir()
            app_root.mkdir(parents=True, exist_ok=True)
            target_dir = Path(temp) / "export"
            target_dir.mkdir()
            temp_plain = target_dir / ("file.txt.cryptora-tmp-" + "a" * 32)
            unrelated = target_dir / "keep-me.txt"
            temp_plain.write_text("unfinished plaintext", encoding="utf-8")
            unrelated.write_text("not registered", encoding="utf-8")
            _register_pending_plaintext(temp_plain)
            removed = cleanup_pending_plaintext()
            self.assertIn(str(temp_plain), removed)
            self.assertFalse(temp_plain.exists())
            self.assertTrue(unrelated.exists())
            self.assertFalse((app_root / "pending_plaintext.json").exists())

    def test_restore_folder_rolls_back_partial_decryption(self):
        from cryptora import encrypt_bytes_to_file
        from cryptora import decrypt_file_to_path as real_decrypt
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            vault = root / "vault"
            objects = vault / "objects"
            objects.mkdir(parents=True)
            destination = root / "restore"
            destination.mkdir()
            key = b"R" * 32
            entries = []
            for i, name in enumerate(("a.txt", "nested/b.txt")):
                oid = f"{i + 1:032x}"
                obj = objects / f"{oid}.cryo"
                info = encrypt_bytes_to_file(name.encode(), obj, key, object_id=oid)
                entries.append({"object_id": oid, "relative_path": name, "size": info["size"], "sha256": info["sha256"]})
            item = {"id": "folder", "name": "Backup", "kind": "folder", "files": entries, "directories": ["nested"]}
            calls = {"count": 0}
            def fail_second(source, target, master_key, object_id=None):
                calls["count"] += 1
                if calls["count"] == 2:
                    raise OSError("simulated disk failure")
                return real_decrypt(source, target, master_key, object_id=object_id)
            with patch("cryptora.decrypt_file_to_path", side_effect=fail_second):
                with self.assertRaises(OSError):
                    restore_item(item, vault, key, destination)
            self.assertFalse((destination / "Backup").exists())


class IsolatedParserTests(unittest.TestCase):
    def test_image_preview_uses_worker_and_returns_safe_png(self):
        from PIL import Image
        import base64, io
        stream = io.BytesIO(); Image.new("RGB", (40, 30), (10, 20, 30)).save(stream, format="PNG")
        data = stream.getvalue()
        info = run_parser_worker("image_info", data)
        self.assertEqual((info["width"], info["height"]), (40, 30))
        result = run_parser_worker("image_frame", data, {"index": 0, "max_width": 50, "max_height": 50})
        self.assertTrue(base64.b64decode(result["png"]).startswith(b"\x89PNG"))

    def test_docx_parse_and_edit_run_in_child_worker(self):
        from docx import Document
        import io, base64
        stream = io.BytesIO(); doc = Document(); doc.add_paragraph("isolated docx test"); doc.save(stream)
        data = stream.getvalue()
        self.assertIn("isolated docx test", run_parser_worker("docx_preview", data)["text"])
        changed = run_parser_worker("docx_append", data, {"text": "new paragraph"})
        self.assertTrue(base64.b64decode(changed["output"]).startswith(b"PK"))

    def test_xlsx_preview_edit_and_pptx_extract_run_in_child_worker(self):
        import io, base64
        import openpyxl
        from pptx import Presentation
        stream = io.BytesIO(); wb = openpyxl.Workbook(); wb.active["A1"] = "test"; wb.save(stream)
        xdata = stream.getvalue()
        self.assertEqual(run_parser_worker("xlsx_preview", xdata)["sheetnames"], ["Sheet"])
        updated = run_parser_worker("xlsx_apply", xdata, {"edits": [{"sheet": "Sheet", "cell": "B2", "value": 5}]})
        self.assertTrue(base64.b64decode(updated["output"]).startswith(b"PK"))
        stream = io.BytesIO(); pptx = Presentation(); pptx.slides.add_slide(pptx.slide_layouts[6]); pptx.save(stream)
        self.assertEqual(len(run_parser_worker("pptx_extract", stream.getvalue())["slides"]), 1)


if __name__ == "__main__":
    unittest.main()


class CoreSeparationAndReleaseSafetyTests(unittest.TestCase):
    def test_vault_crypto_import_does_not_import_tkinter(self):
        import subprocess, sys
        code = "import sys, vault_crypto; assert 'tkinter' not in sys.modules"
        result = subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).resolve().parents[1],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_package_setup_uses_install_marker_and_preserves_unknown_files(self):
        project = Path(__file__).resolve().parents[1]
        source = (project / "cryptora.py").read_text(encoding="utf-8")
        setup = (project / "Setup_Cryptora.bat").read_text(encoding="utf-8")
        self.assertIn("verify_installation_marker(app_folder)", source)
        self.assertIn('manifest_file = app_folder / "release_files.json"', source)
        self.assertIn('release_manifest.get("files", [])', source)
        self.assertNotIn("Remove-Item -LiteralPath {ps_quote(app_folder)} -Recurse -Force", source)
        self.assertIn(".cryptora_install.json", setup)

    def test_version_file_is_the_application_version_source(self):
        import cryptora
        project = Path(__file__).resolve().parents[1]
        self.assertEqual((project / "VERSION").read_text(encoding="ascii").strip(), cryptora.APP_VERSION)

    def test_clean_release_packager_uses_allowlist_and_excludes_virtualenv_and_builds(self):
        project = Path(__file__).resolve().parents[1]
        package_script = (project / "package_release.py").read_text(encoding="utf-8")
        self.assertIn('MANIFEST = ROOT / "release_files.json"', package_script)
        self.assertIn("GENERATED_DIRS", package_script)
        self.assertIn(".venv", package_script)
        self.assertIn("build", package_script)
        self.assertIn("dist", package_script)

    def test_release_scripts_disable_upx_and_use_pinned_versions(self):
        project = Path(__file__).resolve().parents[1]
        build = (project / "Build_EXE.bat").read_text(encoding="utf-8")
        setup = (project / "Setup_Cryptora.bat").read_text(encoding="utf-8")
        self.assertIn("--noupx", build)
        self.assertIn("build-requirements.lock", build)
        self.assertIn("requirements.lock", setup)
        self.assertIn("pip==25.3", setup)

    def test_source_has_no_locals_based_import_commit_detection(self):
        source = (Path(__file__).resolve().parents[1] / "cryptora.py").read_text(encoding="utf-8")
        self.assertNotIn('locals().get("item_id")', source)

    def test_parser_worker_is_bundled_and_does_not_import_vault_core(self):
        project = Path(__file__).resolve().parents[1]
        worker = (project / "cryptora_parser_worker.py").read_text(encoding="utf-8")
        build = (project / "Build_EXE.bat").read_text(encoding="utf-8")
        self.assertNotIn("vault_crypto", worker)
        self.assertIn("--console --onedir", build)
        self.assertNotIn("--console --onefile", build)
        self.assertIn("--name CryptoraParser", build)
        self.assertIn("cryptora_parser_worker.py", build)

