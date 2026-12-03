from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class InstallerBatchRegressionTests(unittest.TestCase):
    def test_all_batch_files_are_ascii_and_crlf(self):
        for path in ROOT.glob("*.bat"):
            raw = path.read_bytes()
            self.assertTrue(raw, path.name)
            self.assertTrue(all(byte < 128 for byte in raw), f"Non-ASCII byte in {path.name}")
            self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"), f"Bare LF in {path.name}")
            self.assertNotIn(b"\r\r\n", raw, f"Double CR in {path.name}")

    def test_setup_goto_targets_exist(self):
        text = (ROOT / "Setup_Cryptora.bat").read_text(encoding="ascii")
        labels = {m.group(1).casefold() for m in re.finditer(r"(?im)^:([a-z0-9_]+)\s*$", text)}
        targets = [m.group(1).casefold() for m in re.finditer(r"(?im)\bgoto\s+:?([a-z0-9_]+)", text)]
        self.assertTrue(targets)
        self.assertFalse(set(targets) - labels, f"Missing labels: {set(targets) - labels}")

    def test_setup_has_ordered_language_mapping_and_no_else_chain(self):
        text = (ROOT / "Setup_Cryptora.bat").read_text(encoding="ascii")
        self.assertIn("choice /c 123456789ABCDEFGHI", text)
        for label in ("lang_de", "lang_en", "lang_fr", "lang_es", "lang_it", "lang_nl", "lang_pt", "lang_pl", "lang_tr", "lang_uk", "lang_ru", "lang_ar", "lang_zh", "lang_ja", "lang_ko", "lang_hi", "lang_sv", "lang_ro"):
            self.assertIn(f":{label}", text)
        self.assertNotRegex(text, r"(?im)^\s*else\b")
        self.assertNotRegex(text, r"(?im)^\s*\)\s*else\b")

    def test_setup_notice_and_terminal_pause_are_present(self):
        text = (ROOT / "Setup_Cryptora.bat").read_text(encoding="ascii")
        self.assertIn("DO NOT close this terminal window", text)
        self.assertIn("Setup abgeschlossen", text)
        self.assertIn("pause", text.casefold())
        build = (ROOT / "Build_EXE.bat").read_text(encoding="ascii")
        self.assertIn("--console --onedir", build)
        self.assertNotIn("--console --onefile", build)
        self.assertIn("--name CryptoraParser", build)
        self.assertIn("dist\\Cryptora\\CryptoraParser\\CryptoraParser.exe", build)

    def test_numbered_wrappers_return_real_exit_code(self):
        setup = (ROOT / "01_SETUP_CRYPTORA.bat").read_text(encoding="ascii")
        start = (ROOT / "02_START_CRYPTORA.bat").read_text(encoding="ascii")
        self.assertIn("call \"%CRYPTORA_DIR%Setup_Cryptora.bat\"", setup)
        self.assertIn("SETUP_RESULT=%errorlevel%", setup)
        self.assertIn("exit /b %SETUP_RESULT%", setup)
        self.assertIn("call \"%CRYPTORA_DIR%Start_Cryptora.bat\"", start)
        self.assertIn("START_RESULT=%errorlevel%", start)
        self.assertIn("exit /b %START_RESULT%", start)

    def test_release_version_and_existing_data_profile(self):
        self.assertEqual((ROOT / "VERSION").read_text(encoding="ascii").strip(), "6.1")
        setup = (ROOT / "Setup_Cryptora.bat").read_text(encoding="ascii")
        self.assertIn(r"\Cryptora\V6.0\ui_language.json", setup)
        self.assertIn(r"\Cryptora\V6.0\vault", setup)


if __name__ == "__main__":
    unittest.main()
