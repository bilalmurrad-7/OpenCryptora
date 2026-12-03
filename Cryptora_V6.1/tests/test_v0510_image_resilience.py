from __future__ import annotations

import base64
import io
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from PIL import Image, ImageDraw

from cryptora import CryptoraError, run_parser_worker
from cryptora_parser_worker import WorkerError, dispatch


class ImageResilience0510Tests(unittest.TestCase):
    @staticmethod
    def make_gif() -> bytes:
        frames = []
        for index, color in enumerate(("red", "green", "blue", "yellow", "purple")):
            frame = Image.new("RGB", (160, 120), color)
            ImageDraw.Draw(frame).text((12, 12), f"Frame {index + 1}", fill="white")
            frames.append(frame)
        output = io.BytesIO()
        frames[0].save(
            output,
            format="GIF",
            save_all=True,
            append_images=frames[1:],
            duration=[70, 80, 90, 100, 110],
            loop=0,
            disposal=2,
            optimize=False,
        )
        return output.getvalue()

    def test_normal_gif_returns_complete_cached_animation(self):
        result = dispatch({
            "kind": "image_bundle",
            "data": base64.b64encode(self.make_gif()).decode("ascii"),
            "args": {"max_total_pixels": 24_000_000},
        })
        self.assertTrue(result["animated"])
        self.assertFalse(result["partial"])
        self.assertEqual(len(result["frames"]), 5)
        self.assertEqual(result["durations"], [70, 80, 90, 100, 110])

    def test_truncated_later_gif_frame_keeps_valid_leading_frames(self):
        gif = self.make_gif()
        result = dispatch({
            "kind": "image_bundle",
            "data": base64.b64encode(gif[:-30]).decode("ascii"),
            "args": {"max_total_pixels": 24_000_000},
        })
        self.assertGreaterEqual(len(result["frames"]), 1)
        self.assertLess(len(result["frames"]), 5)
        self.assertTrue(result["partial"])
        self.assertEqual(len(result["frames"]), len(result["durations"]))

    def test_invalid_image_uses_a_stable_safe_error_code(self):
        with self.assertRaises(WorkerError) as caught:
            dispatch({"kind": "image_bundle", "data": base64.b64encode(b"not an image").decode("ascii"), "args": {}})
        self.assertEqual(str(caught.exception), "image-open-failed")

    def test_parent_shows_a_friendly_message_for_invalid_image(self):
        with self.assertRaises(CryptoraError) as caught:
            run_parser_worker("image_bundle", b"not an image", {})
        self.assertIn("erkennt das Bildformat nicht", str(caught.exception))

    def test_frozen_parent_invokes_sibling_console_parser_exe(self):
        import cryptora
        with __import__("tempfile").TemporaryDirectory() as temp:
            app_exe = Path(temp) / "Cryptora.exe"
            parser_dir = Path(temp) / "CryptoraParser"
            parser_dir.mkdir()
            parser_exe = parser_dir / "CryptoraParser.exe"
            app_exe.touch(); parser_exe.touch()
            class FakeProcess:
                returncode = 0
                def communicate(self, input=None, timeout=None):
                    self.input = input
                    return (b'{"ok":true,"result":{"frames":[]}}', None)
            with patch.object(cryptora.sys, "frozen", True, create=True), \
                 patch.object(cryptora.sys, "executable", str(app_exe)), \
                 patch.object(cryptora.subprocess, "Popen", return_value=FakeProcess()) as popen:
                self.assertEqual(cryptora.run_parser_worker("image_bundle", b"x", {}), {"frames": []})
            self.assertEqual(popen.call_args.args[0], [str(parser_exe)])

    def test_build_produces_dedicated_console_parser_executable(self):
        project = Path(__file__).resolve().parents[1]
        build = (project / "Build_EXE.bat").read_text(encoding="ascii")
        source = (project / "cryptora.py").read_text(encoding="utf-8")
        self.assertIn("--console --onedir", build)
        self.assertNotIn("--console --onefile", build)
        self.assertIn("--name CryptoraParser", build)
        self.assertIn(r"dist\Cryptora\CryptoraParser\CryptoraParser.exe", build)
        self.assertIn("CryptoraParser.exe", source)


if __name__ == "__main__":
    unittest.main()
