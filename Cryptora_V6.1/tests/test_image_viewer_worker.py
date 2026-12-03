import base64
import io
import unittest
from PIL import Image

from cryptora_parser_worker import dispatch


class ImageWorkerTests(unittest.TestCase):
    @staticmethod
    def make_gif() -> bytes:
        frames = [Image.new("RGB", (40, 30), colour) for colour in ("red", "green", "blue", "yellow")]
        buffer = io.BytesIO()
        frames[0].save(buffer, format="GIF", save_all=True, append_images=frames[1:],
                       duration=[40, 60, 80, 100], loop=0, disposal=2)
        return buffer.getvalue()

    @staticmethod
    def make_png() -> bytes:
        buffer = io.BytesIO()
        Image.new("RGB", (80, 50), "purple").save(buffer, format="PNG")
        return buffer.getvalue()

    def test_image_frames_preserves_source_resolution_and_frame_durations(self):
        data = self.make_gif()
        result = dispatch({"kind": "image_frames", "data": base64.b64encode(data).decode("ascii"),
                           "args": {"max_width": 200, "max_height": 150}})
        self.assertEqual(len(result["frames"]), 4)
        self.assertEqual(result["durations"], [40, 60, 80, 100])
        self.assertLessEqual(result["width"] * result["height"] * len(result["frames"]), 24_000_000)
        for encoded in result["frames"]:
            with Image.open(io.BytesIO(base64.b64decode(encoded))) as png:
                self.assertEqual(png.size, (40, 30))

    def test_image_bundle_returns_metadata_and_all_frames_in_one_parser_pass(self):
        data = self.make_gif()
        result = dispatch({"kind": "image_bundle", "data": base64.b64encode(data).decode("ascii"),
                           "args": {"max_width": 4000, "max_height": 4000, "max_total_pixels": 24_000_000}})
        self.assertEqual(result["original_width"], 40)
        self.assertEqual(result["original_height"], 30)
        self.assertEqual(result["format"], "GIF")
        self.assertTrue(result["animated"])
        self.assertEqual(result["durations"], [40, 60, 80, 100])
        self.assertEqual(len(result["frames"]), 4)

    def test_image_bundle_supports_still_images_with_single_frame(self):
        result = dispatch({"kind": "image_bundle", "data": base64.b64encode(self.make_png()).decode("ascii"),
                           "args": {"max_width": 4000, "max_height": 4000}})
        self.assertEqual(len(result["frames"]), 1)
        self.assertFalse(result["animated"])
        self.assertEqual((result["original_width"], result["original_height"]), (80, 50))

    def test_image_frame_allows_zooming_beyond_original_size(self):
        result = dispatch({"kind": "image_frame", "data": base64.b64encode(self.make_png()).decode("ascii"),
                           "args": {"index": 0, "max_width": 160, "max_height": 100}})
        decoded = Image.open(io.BytesIO(base64.b64decode(result["png"])))
        self.assertEqual(decoded.size, (160, 100))

    def test_animation_frame_cache_is_bounded(self):
        data = self.make_gif()
        result = dispatch({"kind": "image_frames", "data": base64.b64encode(data).decode("ascii"),
                           "args": {"max_width": 4000, "max_height": 4000, "max_total_pixels": 1_000_000}})
        self.assertLessEqual(result["width"] * result["height"] * len(result["frames"]), 1_000_000 + 4)


if __name__ == "__main__":
    unittest.main()
