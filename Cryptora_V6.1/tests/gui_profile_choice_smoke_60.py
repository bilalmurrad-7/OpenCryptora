from __future__ import annotations

import json
import os
import tempfile
import sys
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import cryptora


def find_button(root, exact_text):
    found = []
    def walk(widget):
        try:
            if widget.winfo_class() == "Button" and widget.cget("text") == exact_text:
                found.append(widget)
        except Exception:
            pass
        for child in widget.winfo_children():
            walk(child)
    walk(root)
    return found[0] if found else None


def make_legacy_profile(root: Path):
    profile = root / "V0.5.0"
    vault = profile / "vault" / "objects"
    vault.mkdir(parents=True)
    config = {
        "version": 1,
        "password_wrapper": {"salt": "legacy-salt", "nonce": "legacy-nonce", "wrapped": "legacy-wrapper"},
        "recovery_wrapper": {"salt": "legacy-salt", "nonce": "legacy-nonce", "wrapped": "legacy-recovery"},
        "preferences": {"language": "de"},
    }
    (profile / "vault" / "config.json").write_text(json.dumps(config), encoding="utf-8")
    (profile / "vault" / "index.enc").write_bytes(b"old encrypted index placeholder")
    (profile / "vault" / "objects" / ("a" * 32 + ".cryo")).write_bytes(b"old encrypted object placeholder")
    (profile / "index_state.json").write_text('{"generation":1}', encoding="utf-8")
    (profile / "index_state_initialized.json").write_text('{"initialized":true}', encoding="utf-8")
    return profile


def main():
    # Fresh installation: the user can choose a clean new setup without importing older data.
    with tempfile.TemporaryDirectory(prefix="cryptora-v6-fresh-") as temp:
        os.environ["LOCALAPPDATA"] = temp
        app = cryptora.CryptoraApp()
        app.update_idletasks(); app.update()
        assert app._screen_kind == "profile_choice", app._screen_kind
        fresh = find_button(app, "Komplett neu einrichten")
        assert fresh is not None, "clean setup option missing"
        fresh.invoke(); app.update_idletasks(); app.update()
        assert not (app.data_root / "vault" / "config.json").exists()
        assert app._screen_kind == "create_vault"
        assert not (app.data_root / "profile_choice.json").exists(), "interrupted fresh setup should show choice again"
        app.destroy()

    # Older profile: explicit migration copies but never deletes or edits the source.
    with tempfile.TemporaryDirectory(prefix="cryptora-v6-migrate-") as temp:
        os.environ["LOCALAPPDATA"] = temp
        root = Path(temp) / "Cryptora"
        root.mkdir()
        legacy = make_legacy_profile(root)
        before = {p.relative_to(legacy).as_posix(): p.read_bytes() for p in legacy.rglob("*") if p.is_file()}
        app = cryptora.CryptoraApp()
        app.update_idletasks(); app.update()
        assert app._screen_kind == "profile_choice"
        assert any(p.name == "V0.5.0" for p in cryptora.discover_legacy_profiles(root, app.data_root))
        migrate = find_button(app, "Ausgewähltes Profil übernehmen")
        assert migrate is not None and migrate.cget("state") != "disabled"
        with patch.object(cryptora.messagebox, "askyesno", return_value=True), \
             patch.object(cryptora.messagebox, "showinfo", return_value="ok"):
            migrate.invoke(); app.update_idletasks(); app.update()
        assert (app.data_root / "vault" / "config.json").is_file()
        assert (app.data_root / "profile_migration.json").is_file()
        after = {p.relative_to(legacy).as_posix(): p.read_bytes() for p in legacy.rglob("*") if p.is_file()}
        assert before == after, "legacy source profile must remain byte-for-byte unchanged"
        app.destroy()

    print("GUI profile-choice smoke passed: fresh setup and opt-in legacy migration.")


if __name__ == "__main__":
    main()
