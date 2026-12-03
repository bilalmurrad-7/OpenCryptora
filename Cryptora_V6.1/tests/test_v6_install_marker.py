from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import cryptora


class InstallationMarkerIntegrityTests(unittest.TestCase):
    def make_marker(self, root: Path):
        manifest = root / "release_files.json"
        manifest.write_text('{"product":"Cryptora","version":"6.1","files":[],"directories":[]}', encoding="utf-8")
        marker = {
            "product": cryptora.APP_NAME,
            "token": cryptora.INSTALL_MARKER_TOKEN,
            "version": cryptora.APP_VERSION,
            "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        }
        cryptora.installation_marker_path(root).write_text(json.dumps(marker), encoding="utf-8")
        return manifest

    def test_valid_marker_and_manifest_are_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.make_marker(root)
            self.assertTrue(cryptora.verify_installation_marker(root))

    def test_manifest_tampering_invalidates_the_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = self.make_marker(root)
            manifest.write_text(manifest.read_text("utf-8") + " ", encoding="utf-8")
            self.assertFalse(cryptora.verify_installation_marker(root))

    def test_missing_manifest_invalidates_the_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = self.make_marker(root)
            manifest.unlink()
            self.assertFalse(cryptora.verify_installation_marker(root))


if __name__ == "__main__":
    unittest.main()
