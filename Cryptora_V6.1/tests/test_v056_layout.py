from pathlib import Path
import unittest


class CryptoraV056LayoutTests(unittest.TestCase):
    def test_search_and_sort_are_created_in_bottom_status_strip(self):
        source = (Path(__file__).resolve().parents[1] / "cryptora.py").read_text(encoding="utf-8")
        render = source[source.index("    def render_main(self) -> None:"):source.index("    def show_selected_details(self) -> None:")]
        self.assertNotIn("filterbar", render)
        self.assertIn("self.status_frame = status", render)
        self.assertIn("search_frame = tk.Frame(status", render)
        self.assertIn("sort_combo = ttk.Combobox(status", render)
        self.assertLess(render.index("workspace.pack"), render.index("search_frame = tk.Frame(status"))
        self.assertLess(render.index("search_frame = tk.Frame(status"), render.index('tk.Label(status, text="● ENTSPERRT"'))

    def test_search_clear_and_sort_callbacks_are_preserved(self):
        source = (Path(__file__).resolve().parents[1] / "cryptora.py").read_text(encoding="utf-8")
        self.assertIn("command=self.clear_search", source)
        self.assertIn("self.search_var.trace_add(\"write\", self._on_search_changed)", source)
        self.assertIn("sort_combo.bind(\"<<ComboboxSelected>>\", lambda _e: self.populate_tree())", source)

    def test_app_version_is_6_1_and_profile_is_unchanged(self):
        project = Path(__file__).resolve().parents[1]
        self.assertEqual((project / "VERSION").read_text(encoding="ascii").strip(), "6.1")
        source = (project / "cryptora.py").read_text(encoding="utf-8")
        self.assertIn('return Path(base) / APP_NAME / "V6.0"', source)


if __name__ == "__main__":
    unittest.main()
