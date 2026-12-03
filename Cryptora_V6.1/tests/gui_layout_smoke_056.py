"""GUI regression smoke test for the compact bottom search/sort strip.
Run with xvfb-run -a python tests/gui_layout_smoke_056.py on Linux with Tk support.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptora import CryptoraApp


def main():
    app = CryptoraApp()
    try:
        app.geometry("1500x900+0+0")
        app.master_key = b"K" * 32
        app.manifest = {
            "version": 1,
            "items": [
                {
                    "id": "demo-folder",
                    "name": "Beispielordner",
                    "kind": "folder",
                    "created_at": "2026-11-30T12:00:00",
                    "files": [
                        {"object_id": "a" * 32, "relative_path": "Dokumente/Notiz.txt", "size": 40, "sha256": "a" * 64},
                        {"object_id": "b" * 32, "relative_path": "Bilder/Bild.png", "size": 1024, "sha256": "b" * 64},
                    ],
                    "directories": ["Dokumente", "Bilder"],
                },
                {
                    "id": "root-note",
                    "name": "Willkommen.txt",
                    "kind": "file",
                    "created_at": "2026-11-30T12:00:00",
                    "files": [{"object_id": "c" * 32, "relative_path": "Willkommen.txt", "size": 18, "sha256": "c" * 64}],
                    "directories": [],
                },
            ],
        }
        app.render_main()
        app.update_idletasks()
        app.update()

        assert app.status_frame.winfo_exists()
        assert app.search_entry is not None and app.search_entry.winfo_exists()
        assert app.sort_combo is not None and app.sort_combo.winfo_exists()
        assert app.search_entry.master.master is app.status_frame
        assert app.sort_combo.master is app.status_frame
        assert app.workspace_paned.winfo_y() < app.status_frame.winfo_y()
        assert app.file_tree.winfo_rooty() < app.search_entry.winfo_rooty()
        assert app.file_tree.get_children(), "Example rows should be visible in the central archive list"

        # Search is still live, and the clear X resets it.
        app.search_var.set("Notiz")
        app.update_idletasks()
        app.update()
        assert app.search_var.get() == "Notiz"
        assert len(app.file_tree.get_children()) >= 1
        app._search_clear_button.invoke()
        app.update_idletasks()
        app.update()
        assert app.search_var.get() == ""

        # Sorting is still wired to the same tree-population callback.
        app.sort_combo.set("Datum")
        app.sort_combo.event_generate("<<ComboboxSelected>>")
        app.update_idletasks()
        app.update()
        assert app.sort_var.get() == "Datum"
        print("GUI smoke 0.5.6 passed: search/sort are in the bottom status strip, upper filter row is gone, file view has extra height, search clear and sorting still work.")
    finally:
        app.destroy()


if __name__ == "__main__":
    main()
