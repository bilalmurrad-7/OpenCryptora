from __future__ import annotations

import json
import os
import secrets
import tempfile
import sys
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import cryptora


def find_button(root, text):
    found = []
    def walk(widget):
        try:
            if widget.winfo_class() == "Button" and widget.cget("text") == text:
                found.append(widget)
        except Exception:
            pass
        for child in widget.winfo_children():
            walk(child)
    walk(root)
    return found[0] if found else None


def find_entries(root):
    found = []
    def walk(widget):
        try:
            if widget.winfo_class() == "Entry" and widget.winfo_ismapped():
                found.append(widget)
        except Exception:
            pass
        for child in widget.winfo_children():
            walk(child)
    walk(root)
    return found


def fill(entry, value):
    entry.delete(0, "end")
    entry.insert(0, value)


def main():
    with tempfile.TemporaryDirectory(prefix="cryptora-v6-rekey-") as temp:
        os.environ["LOCALAPPDATA"] = temp
        app_root = Path(temp) / "Cryptora"
        legacy_profile = app_root / "V0.5.0"
        legacy_vault = legacy_profile / "vault"
        (legacy_vault / "objects").mkdir(parents=True)
        old_password = "Old-Vault-Password-2030!"
        old_master = secrets.token_bytes(32)
        old_recovery, _old_recovery_display = cryptora.new_recovery_key()
        old_config = {
            "version": 1,
            "password_wrapper": cryptora.create_wrapper(cryptora.normalized_password_bytes(old_password), old_master, cryptora.WRAP_PASSWORD_AAD),
            "recovery_wrapper": cryptora.create_wrapper(old_recovery, old_master, cryptora.WRAP_RECOVERY_AAD),
            "preferences": {"move_originals": False, "auto_lock_minutes": 5, "incognito_mode": False, "language": "de"},
        }
        cryptora.save_config(legacy_vault, old_config)
        cryptora.save_manifest(legacy_vault, old_master, {"version": 1, "items": []})
        source_config_bytes = (legacy_vault / "config.json").read_bytes()

        app = cryptora.CryptoraApp()
        app.update_idletasks(); app.update()
        assert app._screen_kind == "profile_choice"
        migrate = find_button(app, "Ausgewähltes Profil übernehmen")
        assert migrate is not None
        with patch.object(cryptora.messagebox, "askyesno", return_value=True), \
             patch.object(cryptora.messagebox, "showinfo", return_value="ok"):
            migrate.invoke(); app.update_idletasks(); app.update()
        assert app._screen_kind == "login", app._screen_kind
        assert app.config_data.get("migration_rekey_required") is True

        old_login_entry = find_entries(app)[0]
        fill(old_login_entry, old_password)
        unlock = find_button(app, "Entsperren")
        assert unlock is not None
        unlock.invoke(); app.update_idletasks(); app.update()
        assert app._screen_kind == "migration_rekey", app._screen_kind

        entries = find_entries(app)
        assert len(entries) >= 2, len(entries)
        fill(entries[0], old_password)
        fill(entries[1], old_password)
        new_pw_button = find_button(app, "Neues Passwort festlegen")
        assert new_pw_button is not None
        with patch.object(cryptora.messagebox, "showwarning", return_value="ok"):
            new_pw_button.invoke(); app.update_idletasks(); app.update()
        assert app._screen_kind == "migration_rekey", "old password must not be re-used as the new V6.0 password"

        new_password = "V6-New-Unique-Passphrase-2030!"
        entries = find_entries(app)
        assert len(entries) >= 2, len(entries)
        fill(entries[0], new_password)
        fill(entries[1], new_password)
        new_pw_button = find_button(app, "Neues Passwort festlegen")
        new_pw_button.invoke(); app.update_idletasks(); app.update()
        assert app._screen_kind == "recovery_key", app._screen_kind
        assert find_button(app, "Ich habe den neuen Generalschlüssel sicher gespeichert") is not None

        confirm_key = find_button(app, "Ich habe den neuen Generalschlüssel sicher gespeichert")
        confirm_key.invoke(); app.update_idletasks(); app.update()
        assert app._screen_kind == "main", app._screen_kind
        updated_config = cryptora.load_config(app.vault_dir)
        assert updated_config.get("migration_rekey_required") is False
        new_master = cryptora.open_wrapper(cryptora.normalized_password_bytes(new_password), updated_config["password_wrapper"], cryptora.WRAP_PASSWORD_AAD)
        assert new_master == old_master
        try:
            cryptora.open_wrapper(cryptora.normalized_password_bytes(old_password), updated_config["password_wrapper"], cryptora.WRAP_PASSWORD_AAD)
        except cryptora.CryptoraError:
            pass
        else:
            raise AssertionError("old password wrapper remained active in the new V6.0 profile")
        assert (legacy_vault / "config.json").read_bytes() == source_config_bytes, "source profile must remain untouched"
        assert (app.data_root / "profile_migration.json").is_file()
        app.destroy()

    print("GUI migration/rekey smoke passed: migrate old encrypted data, set new v6.0 password + recovery key, keep source unchanged.")


if __name__ == "__main__":
    main()
