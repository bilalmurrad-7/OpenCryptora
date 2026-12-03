import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptora import (
    APP_VERSION,
    app_data_dir,
    normalize_vault_search_query,
    vault_node_display_path,
    vault_path_matches_query,
    start_menu_shortcut_path,
)


class CryptoraSearchAndWindowsTests(unittest.TestCase):
    def test_release_version(self):
        self.assertEqual(APP_VERSION, "6.1")

    def test_search_normalizes_slashes_and_optional_vault_prefix(self):
        self.assertEqual(normalize_vault_search_query(r"Cryptora:\Projects\Web\index.html"),
                         "projects/web/index.html")
        self.assertEqual(normalize_vault_search_query(" /Projects/Web/ "), "projects/web")
        self.assertEqual(normalize_vault_search_query("Vault:/Data/file.json"), "data/file.json")

    def test_search_matches_filename_relative_path_and_full_path(self):
        self.assertTrue(vault_path_matches_query("index.html", "Webprojekt", "Website/index.html"))
        self.assertTrue(vault_path_matches_query(r"webprojekt\website\index", "Webprojekt", "Website/index.html"))
        self.assertTrue(vault_path_matches_query("Website", "Webprojekt", "Website/index.html"))
        self.assertFalse(vault_path_matches_query("notfound", "Webprojekt", "Website/index.html"))

    def test_path_display_includes_import_root_and_nested_relative_path(self):
        item = {"name": "Webprojekt", "kind": "folder"}
        self.assertEqual(vault_node_display_path({"item": item, "node_type": "folder", "relative_path": "Website/Assets"}),
                         r"Webprojekt\Website\Assets")
        self.assertEqual(vault_node_display_path({"item": item, "node_type": "file", "relative_path": "Website/index.html"}),
                         r"Webprojekt\Website\index.html")
        single = {"name": "Notiz.txt", "kind": "file"}
        self.assertEqual(vault_node_display_path({"item": single, "node_type": "file", "relative_path": "Notiz.txt"}),
                         "Notiz.txt")

    def test_start_menu_shortcut_resolves_to_current_user_programs(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch("cryptora.os.name", "posix"), patch.dict(os.environ, {"APPDATA": temp}):
                self.assertEqual(
                    start_menu_shortcut_path(),
                    Path(temp) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Cryptora.lnk",
                )

    def test_exe_build_and_start_menu_shortcut_are_wired_into_setup(self):
        project = Path(__file__).resolve().parents[1]
        setup = (project / "Setup_Cryptora.bat").read_text(encoding="utf-8")
        build = (project / "Build_EXE.bat").read_text(encoding="utf-8")
        shortcut = (project / "Create_Desktop_Shortcut.ps1").read_text(encoding="utf-8")
        start = (project / "Start_Cryptora.bat").read_text(encoding="utf-8")
        self.assertIn("Build_EXE.bat", setup)
        self.assertIn("dist\\Cryptora\\Cryptora.exe", shortcut)
        self.assertIn("GetFolderPath('Programs')", shortcut)
        self.assertIn("New-CryptoraShortcut $startMenuShortcut", shortcut)
        self.assertIn("--icon \"cryptora.ico\"", build)
        self.assertIn("dist\\Cryptora\\Cryptora.exe", start)
        uninstall_source = (project / "cryptora.py").read_text(encoding="utf-8")
        self.assertIn("start_menu_shortcut = start_menu_shortcut_path()", uninstall_source)
        self.assertIn("ps_quote(start_menu_shortcut)", uninstall_source)

    def test_profile_is_preserved_across_054_update(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {"LOCALAPPDATA": temp}):
                self.assertEqual(app_data_dir(), Path(temp) / "Cryptora" / "V6.0")


if __name__ == "__main__":
    unittest.main()
