from __future__ import annotations

import json
import unittest
from pathlib import Path


class ReleaseManifestTests(unittest.TestCase):
    def test_every_root_release_file_is_in_the_shared_manifest(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "release_files.json").read_text("utf-8"))
        self.assertEqual(manifest["product"], "Cryptora")
        self.assertEqual(manifest["version"], "6.1")
        names = {str(item) for item in manifest["files"]}
        for path in root.iterdir():
            if path.is_file() and path.name not in {".cryptora_install.json"}:
                self.assertIn(path.name, names, f"release file not listed: {path.name}")

    def test_uninstaller_consumes_shared_manifest_not_a_separate_allowlist(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "cryptora.py").read_text("utf-8")
        self.assertIn('manifest_file = app_folder / "release_files.json"', source)
        self.assertIn('release_manifest.get("files", [])', source)
        self.assertIn('release_manifest.get("directories", [])', source)
        self.assertIn('release_manifest.get("generated_directories", [])', source)
        self.assertNotIn('known_files = [', source)

    def test_clean_packager_uses_manifest_and_excludes_build_environments(self):
        root = Path(__file__).resolve().parents[1]
        packager = (root / "package_release.py").read_text("utf-8")
        self.assertIn('MANIFEST = ROOT / "release_files.json"', packager)
        self.assertIn("GENERATED_DIRS", packager)
        self.assertIn(".venv", packager)
        self.assertIn("dist", packager)
        self.assertIn("build", packager)


if __name__ == "__main__":
    unittest.main()
