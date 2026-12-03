import os
import tempfile
import unittest
from pathlib import Path

from cryptora import app_data_dir, merge_root_item_into_folder, validate_vault_path_addition, extract_pptx_slides, vault_material_exists, validate_office_archive, CryptoraError, CODE_EXTENSIONS, APP_VERSION, CryptoraApp


class CryptoraV05FeatureTests(unittest.TestCase):
    def test_v054_keeps_v050_vault_profile_and_supported_code_types(self):
        self.assertEqual(APP_VERSION, "6.1")
        for extension in (".py", ".html", ".json", ".js", ".css", ".ts", ".sql", ".ps1", ".cpp", ".rs"):
            self.assertIn(extension, CODE_EXTENSIONS)

    def test_pygments_has_python_html_and_json_lexers(self):
        from pygments.lexers import get_lexer_for_filename
        samples = {
            "main.py": "def hello(name):\n    return name\n",
            "index.html": "<h1 class=\"headline\">Hello</h1>",
            "data.json": '{"name": "Cryptora"}',
        }
        for filename, code in samples.items():
            lexer = get_lexer_for_filename(filename, stripnl=False, ensurenl=False)
            self.assertTrue(list(lexer.get_tokens_unprocessed(code)))

    def test_tree_drop_uses_y_root_when_dnd_event_has_no_y(self):
        class FakeTree:
            def winfo_rooty(self): return 100
            def winfo_height(self): return 300
            def identify_row(self, local_y): return f"row-{local_y}"
            def winfo_pointerxy(self): return (25, 150)
        class FakeApp:
            main_tree = FakeTree()
        event = type("DnDEvent", (), {"y_root": 155})()  # deliberately no .y attribute
        self.assertEqual(CryptoraApp._tree_drop_row(FakeApp(), event), "row-55")

    def test_on_tree_drop_routes_using_screen_coordinates_without_event_y(self):
        class FakeTree:
            def winfo_rooty(self): return 100
            def winfo_height(self): return 300
            def identify_row(self, local_y): return "folder-row" if local_y >= 0 else ""
            def winfo_pointerxy(self): return (25, 150)
        class FakeTk:
            def splitlist(self, value): return ("C:/temp/source.txt",)
        class FakeApp:
            tk = FakeTk()
            main_tree = FakeTree()
            tree_nodes = {"folder-row": {"item": {"id": "target-folder", "kind": "folder"}, "node_type": "folder", "relative_path": "Documents"}}
            def _tree_drop_row(self, event):
                return CryptoraApp._tree_drop_row(self, event)
            def import_paths(self, paths, target_override=None, *, use_selection=True):
                self.captured = (paths, target_override, use_selection)
        fake = FakeApp()
        event = type("DnDEvent", (), {"data": "{C:/temp/source.txt}", "y_root": 155})()
        self.assertEqual(CryptoraApp.on_tree_drop(fake, event), "copy")
        self.assertEqual(fake.captured[1], ("target-folder", "Documents"))
        self.assertFalse(fake.captured[2])

    def test_tree_drop_falls_back_to_live_pointer_if_y_root_missing(self):
        class FakeTree:
            def winfo_rooty(self): return 100
            def winfo_height(self): return 300
            def identify_row(self, local_y): return f"row-{local_y}"
            def winfo_pointerxy(self): return (25, 170)
        class FakeApp:
            main_tree = FakeTree()
        event = type("DnDEvent", (), {})()
        self.assertEqual(CryptoraApp._tree_drop_row(FakeApp(), event), "row-70")

    def test_tree_drop_outside_widget_does_not_guess_a_folder(self):
        class FakeTree:
            def winfo_rooty(self): return 100
            def winfo_height(self): return 300
            def identify_row(self, local_y): return f"row-{local_y}"
            def winfo_pointerxy(self): return (25, 500)
        class FakeApp:
            main_tree = FakeTree()
        event = type("DnDEvent", (), {})()
        self.assertEqual(CryptoraApp._tree_drop_row(FakeApp(), event), "")

    def test_invalid_office_archive_is_rejected(self):
        with self.assertRaises(CryptoraError):
            validate_office_archive(b"not a valid Office ZIP")

    def test_missing_config_with_encrypted_index_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            vault = Path(temp) / "vault"
            vault.mkdir()
            (vault / "index.enc").write_bytes(b"not-a-real-index")
            self.assertTrue(vault_material_exists(vault))

    def test_empty_new_vault_is_not_mistaken_for_existing_data(self):
        with tempfile.TemporaryDirectory() as temp:
            vault = Path(temp) / "vault"
            vault.mkdir()
            (vault / "objects").mkdir()
            self.assertFalse(vault_material_exists(vault))

    def test_v050_profile_is_separate_from_legacy_profile(self):
        with tempfile.TemporaryDirectory() as temp:
            with unittest.mock.patch.dict(os.environ, {"LOCALAPPDATA": temp}):
                profile = app_data_dir()
            self.assertEqual(profile, Path(temp) / "Cryptora" / "V6.0")
            self.assertNotEqual(profile, Path(temp) / "Cryptora" / "V0.3")
            self.assertNotEqual(profile, Path(temp) / "Cryptora")

    def test_legacy_vault_files_are_not_visible_to_v050_profile(self):
        with tempfile.TemporaryDirectory() as temp:
            legacy_vault = Path(temp) / "Cryptora" / "V0.3" / "vault"
            legacy_vault.mkdir(parents=True)
            (legacy_vault / "config.json").write_text("{}", encoding="utf-8")
            with unittest.mock.patch.dict(os.environ, {"LOCALAPPDATA": temp}):
                current_vault = app_data_dir() / "vault"
            self.assertFalse(vault_material_exists(current_vault))
            self.assertTrue((legacy_vault / "config.json").exists())

    def test_imported_file_can_be_nested_into_virtual_folder(self):
        manifest = {"version": 1, "items": [
            {"id": "folder-id", "name": "Privat", "kind": "folder", "files": [], "directories": ["Dokumente"]},
            {"id": "file-id", "name": "Notiz.txt", "kind": "file", "files": [
                {"object_id": "a" * 32, "relative_path": "Notiz.txt", "size": 10, "sha256": "0" * 64}
            ], "directories": []},
        ]}
        merge_root_item_into_folder(manifest, "file-id", "folder-id", "Dokumente")
        self.assertEqual(len(manifest["items"]), 1)
        folder = manifest["items"][0]
        self.assertEqual(folder["files"][0]["relative_path"], "Dokumente/Notiz.txt")

    def test_imported_directory_preserves_nested_structure(self):
        manifest = {"version": 1, "items": [
            {"id": "folder-id", "name": "Privat", "kind": "folder", "files": [], "directories": []},
            {"id": "source-id", "name": "Projekt", "kind": "folder", "directories": ["Quellen", "Quellen/Alt"],
             "files": [{"object_id": "b" * 32, "relative_path": "Quellen/Alt/Brief.txt", "size": 2, "sha256": "1" * 64}]},
        ]}
        merge_root_item_into_folder(manifest, "source-id", "folder-id")
        folder = manifest["items"][0]
        self.assertIn("Projekt/Quellen/Alt", folder["directories"])
        self.assertEqual(folder["files"][0]["relative_path"], "Projekt/Quellen/Alt/Brief.txt")

    def test_namespace_rejects_file_as_parent(self):
        with self.assertRaises(CryptoraError):
            validate_vault_path_addition({"Dokumente"}, set(), ["Dokumente/brief.txt"], [])

    def test_namespace_rejects_file_replacing_existing_directory_tree(self):
        with self.assertRaises(CryptoraError):
            validate_vault_path_addition({"Projekt/Notiz.txt"}, {"Projekt"}, ["Projekt"], [])

    def test_namespace_rejects_case_insensitive_collision(self):
        with self.assertRaises(CryptoraError):
            validate_vault_path_addition({"Dokumente/Brief.txt"}, {"Dokumente"}, ["dokumente/brief.TXT"], [])

    def test_new_recovery_and_password_wrappers_use_fresh_random_material(self):
        import secrets
        from cryptora import create_wrapper, new_recovery_key, WRAP_PASSWORD_AAD

        recovery_a, _ = new_recovery_key()
        recovery_b, _ = new_recovery_key()
        self.assertNotEqual(recovery_a, recovery_b)
        master = secrets.token_bytes(32)
        wrapper_a = create_wrapper(b"a strong sample password", master, WRAP_PASSWORD_AAD)
        wrapper_b = create_wrapper(b"a strong sample password", master, WRAP_PASSWORD_AAD)
        self.assertNotEqual(wrapper_a["salt"], wrapper_b["salt"])
        self.assertNotEqual(wrapper_a["nonce"], wrapper_b["nonce"])

    def test_pptx_preview_extracts_embedded_images(self):
        import io
        from PIL import Image
        from pptx import Presentation
        from pptx.util import Inches

        picture = io.BytesIO()
        Image.new("RGB", (24, 16), color="blue").save(picture, format="PNG")
        picture.seek(0)
        presentation = Presentation()
        slide = presentation.slides.add_slide(presentation.slide_layouts[6])
        slide.shapes.add_picture(picture, Inches(1), Inches(1))
        box = io.BytesIO()
        presentation.save(box)
        slides = extract_pptx_slides(box.getvalue())
        self.assertEqual(len(slides), 1)
        self.assertEqual(len(slides[0]["images"]), 1)

    def test_folder_merge_rejects_name_collision_without_mutating(self):
        manifest = {"version": 1, "items": [
            {"id": "folder-id", "name": "Privat", "kind": "folder", "files": [
                {"object_id": "c" * 32, "relative_path": "Notiz.txt", "size": 1, "sha256": "2" * 64}
            ], "directories": []},
            {"id": "file-id", "name": "Notiz.txt", "kind": "file", "files": [
                {"object_id": "d" * 32, "relative_path": "Notiz.txt", "size": 2, "sha256": "3" * 64}
            ], "directories": []},
        ]}
        before = repr(manifest)
        with self.assertRaises(CryptoraError):
            merge_root_item_into_folder(manifest, "file-id", "folder-id")
        self.assertEqual(repr(manifest), before)


if __name__ == "__main__":
    unittest.main()


class CryptoraIconResourceTests(unittest.TestCase):
    def test_app_icon_resource_is_present_and_has_ico_header(self):
        from cryptora import application_icon_path, APP_VERSION, APP_USER_MODEL_ID
        icon = application_icon_path()
        self.assertTrue(icon.is_file())
        self.assertEqual(icon.suffix.lower(), ".ico")
        self.assertEqual(icon.read_bytes()[:4], b"\x00\x00\x01\x00")
        self.assertEqual(APP_VERSION, "6.1")
        self.assertIn("Cryptora", APP_USER_MODEL_ID)

    def test_windows_app_id_is_set_before_tk_window_creation(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        import cryptora
        calls = []
        def fake_setter(value):
            calls.append(value)
            return 0
        fake_setter.argtypes = None
        fake_setter.restype = None
        fake_shell = SimpleNamespace(SetCurrentProcessExplicitAppUserModelID=fake_setter)
        with patch.object(cryptora.os, "name", "nt"), patch.object(cryptora.ctypes, "windll", SimpleNamespace(shell32=fake_shell), create=True):
            self.assertTrue(cryptora.set_windows_app_user_model_id())
        self.assertEqual(calls, [cryptora.APP_USER_MODEL_ID])


class CryptoraPasswordPolicyTests(unittest.TestCase):
    def test_ten_character_password_is_accepted_and_nine_is_rejected(self):
        from cryptora import MIN_PASSWORD_LENGTH, validate_new_password, CryptoraError
        self.assertEqual(MIN_PASSWORD_LENGTH, 10)
        with self.assertRaises(CryptoraError):
            validate_new_password("123456789", "123456789")
        validate_new_password("A7!mQ2#rL9", "A7!mQ2#rL9")

    def test_passwords_longer_than_ten_are_not_truncated(self):
        from cryptora import validate_new_password
        long_password = "WanderAtDawn-BlueRiver-2036!"
        validate_new_password(long_password, long_password)

    def test_common_or_predictable_password_is_rejected(self):
        from cryptora import validate_new_password, CryptoraError
        for weak in ("1234567890", "Passwort123!", "Qwerty12345"):
            with self.subTest(password=weak):
                with self.assertRaises(CryptoraError):
                    validate_new_password(weak, weak)

    def test_password_confirmation_must_match(self):
        from cryptora import validate_new_password, CryptoraError
        with self.assertRaises(CryptoraError):
            validate_new_password("1234567890", "123456789X")

    def test_logo_ico_has_multiple_resolutions(self):
        from PIL import Image
        from cryptora import application_icon_path
        with Image.open(application_icon_path()) as icon:
            self.assertGreaterEqual(len(icon.ico.sizes()), 5)
            self.assertIn((256, 256), icon.ico.sizes())


class CryptoraPasswordStrengthTests(unittest.TestCase):
    def test_short_password_is_marked_too_short(self):
        from cryptora import password_strength
        score, label, hint = password_strength("short")
        self.assertEqual(score, 0)
        self.assertEqual(label, "Zu kurz")
        self.assertIn("10", hint)

    def test_longer_complex_unique_passphrase_scores_above_repeated_pattern(self):
        from cryptora import password_strength
        strong = password_strength("Berg!Wolke_92-Licht#Feld")
        weak = password_strength("aaaaaaaaaa")
        self.assertGreater(strong[0], weak[0])
        self.assertIn(strong[1], {"Stark", "Sehr stark"})

    def test_strength_score_stays_in_range(self):
        from cryptora import password_strength
        for sample in ("", "abcdefghij", "1234567890", "Aa1!" * 10):
            score, _label, _hint = password_strength(sample)
            self.assertGreaterEqual(score, 0)
            self.assertLessEqual(score, 4)


class CryptoraV054ArchiveUiTests(unittest.TestCase):
    def test_archive_first_ui_uses_separate_sidebar_and_file_list(self):
        source = (Path(__file__).resolve().parents[1] / "cryptora.py").read_text(encoding="utf-8")
        self.assertIn("self.main_tree = ttk.Treeview(side_tree_frame", source)
        self.assertIn("self.file_tree = ttk.Treeview(file_frame", source)
        self.assertIn("tk.PanedWindow(self, orient=\"horizontal\"", source)
        self.assertIn("self.show_selected_details", source)
        self.assertIn("logo_photo = self._logo_photo(34)", source)
        self.assertIn("AES-256-GCM · OFFLINE", source)

    def test_password_strength_meter_is_used_in_all_new_password_flows(self):
        source = (Path(__file__).resolve().parents[1] / "cryptora.py").read_text(encoding="utf-8")
        self.assertGreaterEqual(source.count("self.add_password_strength_meter("), 3)
        self.assertIn("MIN_PASSWORD_LENGTH = 10", source)
        self.assertIn("def password_strength(", source)
