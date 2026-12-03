import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from i18n import LANGUAGES, language_file_path, load_language, save_language, set_language, tr
from cryptora import app_data_dir, APP_VERSION, load_config, save_config


class CryptoraLocalizationTests(unittest.TestCase):
    def tearDown(self):
        set_language("de")

    def test_supported_languages(self):
        self.assertEqual(len(LANGUAGES), 18)
        self.assertEqual(LANGUAGES["de"], "Deutsch")
        self.assertEqual(LANGUAGES["en"], "English")
        self.assertEqual(LANGUAGES["fr"], "French")
        self.assertEqual(LANGUAGES["es"], "Español")
        self.assertEqual(LANGUAGES["uk"], "Українська")
        self.assertEqual(LANGUAGES["zh"], "中文（简体）")

    def test_core_labels_are_translated(self):
        set_language("en")
        self.assertEqual(tr("Meine Dateien"), "My files")
        set_language("fr")
        self.assertEqual(tr("Meine Dateien"), "Mes fichiers")
        expected = {
            "es": "Mis archivos", "it": "I miei file", "nl": "Mijn bestanden",
            "pt": "Meus arquivos", "pl": "Moje pliki", "tr": "Dosyalarım",
            "uk": "Мої файли", "ru": "Мои файлы", "ar": "ملفاتي",
            "zh": "我的文件", "ja": "マイファイル", "ko": "내 파일",
            "hi": "मेरी फ़ाइलें", "sv": "Mina filer", "ro": "Fișierele mele",
        }
        for code, label in expected.items():
            set_language(code)
            self.assertEqual(tr("Meine Dateien"), label, code)

    def test_unknown_language_falls_back_to_german(self):
        self.assertEqual(set_language("xx"), "de")
        self.assertEqual(tr("Meine Dateien"), "Meine Dateien")

    def test_language_preference_roundtrip(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp}):
                save_language("fr")
                self.assertEqual(load_language(), "fr")
                self.assertEqual(json.loads(language_file_path().read_text("utf-8"))["language"], "fr")

    def test_v61_update_keeps_the_existing_v60_profile(self):
        self.assertEqual(APP_VERSION, "6.1")
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp}):
                self.assertEqual(app_data_dir(), Path(temp) / "Cryptora" / "V6.0")

    def test_ui_language_file_stays_in_the_v60_profile(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp}):
                self.assertEqual(language_file_path(), Path(temp) / "Cryptora" / "V6.0" / "ui_language.json")
                self.assertEqual(language_file_path().parent, app_data_dir())
                self.assertNotEqual(app_data_dir(), Path(temp) / "Cryptora" / "V0.3")

    def test_settings_update_preserves_password_and_recovery_wrappers(self):
        with tempfile.TemporaryDirectory() as temp:
            vault = Path(temp) / "vault"
            vault.mkdir()
            original_password_wrapper = {"salt": "password-salt", "nonce": "password-nonce", "wrapped": "password-wrap"}
            original_recovery_wrapper = {"salt": "recovery-salt", "nonce": "recovery-nonce", "wrapped": "recovery-wrap"}
            save_config(vault, {
                "version": 1,
                "password_wrapper": original_password_wrapper,
                "recovery_wrapper": original_recovery_wrapper,
                "preferences": {"auto_lock_minutes": 5, "move_originals": True, "incognito_mode": False},
            })
            loaded = load_config(vault)
            self.assertEqual(loaded["password_wrapper"], original_password_wrapper)
            self.assertEqual(loaded["recovery_wrapper"], original_recovery_wrapper)
            loaded["preferences"]["language"] = "fr"
            save_config(vault, loaded)
            updated = load_config(vault)
            self.assertEqual(updated["password_wrapper"], original_password_wrapper)
            self.assertEqual(updated["recovery_wrapper"], original_recovery_wrapper)

    def test_setup_does_not_contain_vault_deletion_commands(self):
        setup = (Path(__file__).resolve().parents[1] / "Setup_Cryptora.bat").read_text(encoding="utf-8").lower()
        self.assertNotIn("rmdir", setup)
        self.assertNotIn("remove-item", setup)
        self.assertNotIn("del /", setup)

    def test_setup_uses_only_the_new_profile_and_does_not_probe_legacy_vault(self):
        setup = (Path(__file__).resolve().parents[1] / "Setup_Cryptora.bat").read_text(encoding="utf-8")
        self.assertIn(r"%LOCALAPPDATA%\Cryptora\V6.0", setup)
        self.assertNotIn(r"%LOCALAPPDATA%\Cryptora\V0.3\vault", setup)

    def test_reset_and_uninstall_are_explicit_full_app_data_actions(self):
        source = (Path(__file__).resolve().parents[1] / "cryptora.py").read_text(encoding="utf-8")
        self.assertIn("shutil.rmtree(self.data_root, ignore_errors=False)", source)
        self.assertIn("data_dir = self.data_root.parent if self.data_root.parent.name.casefold() == APP_NAME.casefold() else self.data_root", source)


if __name__ == "__main__":
    unittest.main()


class CryptoraPasswordPolicyLocalizationTests(unittest.TestCase):
    def test_ten_character_policy_translates(self):
        set_language("en")
        self.assertEqual(tr("Neues Passwort · mindestens 10 Zeichen"), "New password · at least 10 characters")
        self.assertEqual(tr("Bitte ein Passwort mit mindestens 10 Zeichen verwenden."), "Please use a password with at least 10 characters.")
        dynamic_text = "Mindestens 10 Zeichen. Längere, einzigartige Passphrasen sind sicherer."
        self.assertEqual(tr(dynamic_text), dynamic_text)  # Partial replacement must not rewrite arbitrary user/runtime text.
        set_language("fr")
        self.assertEqual(tr("Neues Passwort · mindestens 10 Zeichen"), "Nouveau mot de passe · 10 caractères minimum")


class CryptoraNoGlobalTkMonkeypatchTests(unittest.TestCase):
    def test_translation_facades_do_not_mutate_tkinter_module_classes(self):
        import tkinter
        import tkinter.ttk as ttk
        from tkinter import messagebox, filedialog, simpledialog
        from i18n import install_tk_translation_hooks
        original_label = tkinter.Label
        original_button = tkinter.Button
        localized_tk, localized_ttk, _mb, _fd, _sd = install_tk_translation_hooks(
            tkinter, ttk, messagebox, filedialog, simpledialog
        )
        self.assertIs(tkinter.Label, original_label)
        self.assertIs(tkinter.Button, original_button)
        self.assertIsNot(localized_tk.Label, original_label)
        self.assertIsNot(localized_ttk.Treeview, ttk.Treeview)

    def test_partial_translation_does_not_change_filename_or_path(self):
        set_language("en")
        self.assertEqual(tr(r"PowerShell\Bilder\Passwort.txt"), r"PowerShell\Bilder\Passwort.txt")


class CryptoraExpandedLanguageFallbackTests(unittest.TestCase):
    def tearDown(self):
        set_language("de")

    def test_missing_pack_strings_fall_back_to_english_not_partial_german(self):
        set_language("es")
        self.assertEqual(tr("Wichtig: Ohne Passwort oder Generalschlüssel gibt es keine technische Hintertür."),
                         "Important: There is no technical back door without the password or recovery key.")

    def test_all_languages_have_native_names_and_search_labels(self):
        for code, native_name in LANGUAGES.items():
            self.assertTrue(native_name.strip(), code)
            set_language(code)
            if code != "de":
                self.assertNotEqual(tr("Meine Dateien"), "Meine Dateien", code)
