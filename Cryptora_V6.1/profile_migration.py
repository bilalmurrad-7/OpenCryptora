"""Safe, opt-in migration helpers for Cryptora 6.0.

This module never deletes or edits a source profile. It copies only a selected
profile's vault and narrowly allow-listed sidecar files into a staging directory,
verifies the copy, and atomically publishes the new vault directory.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import uuid
from pathlib import Path
from path_safety import is_link_or_reparse
from typing import Iterable

PROFILE_SIDECARS = (
    "index_state.json",
    "index_state_initialized.json",
    "login_state.json",
)
MAX_PROFILE_FILES = 250_000


class ProfileMigrationError(Exception):
    """A migration was refused or could not be completed safely."""


def _is_link_or_reparse(path: Path) -> bool:
    return is_link_or_reparse(path)


def profile_has_vault(profile_dir: Path) -> bool:
    vault = profile_dir / "vault"
    config = vault / "config.json"
    if not vault.is_dir() or not config.is_file():
        return False
    return any((vault / name).is_file() for name in ("index.enc", "index.enc.bak")) or (
        (vault / "objects").is_dir() and any((vault / "objects").glob("*.cryo"))
    )


def discover_legacy_profiles(app_data_root: Path, target_profile: Path) -> list[Path]:
    """Find immediate Cryptora profile folders containing a structurally plausible vault."""
    root = app_data_root.resolve(strict=False)
    target = target_profile.resolve(strict=False)
    if not root.exists() or not root.is_dir():
        return []
    found: list[Path] = []
    for child in root.iterdir():
        try:
            if not child.is_dir() or _is_link_or_reparse(child):
                continue
            resolved = child.resolve(strict=True)
            if resolved == target or resolved.parent != root:
                continue
            if child.name.startswith(".") or child.name.casefold() in {"logs", "cache", "backups"}:
                continue
            if profile_has_vault(child):
                found.append(child)
        except OSError:
            continue
    return sorted(found, key=lambda p: p.name.casefold(), reverse=True)



def _target_has_vault_material(vault_dir: Path) -> bool:
    if not vault_dir.exists():
        return False
    if not vault_dir.is_dir() or _is_link_or_reparse(vault_dir):
        return True
    for child in vault_dir.iterdir():
        if child.name == "objects" and child.is_dir() and not child.is_symlink() and not any(child.iterdir()):
            continue  # empty skeleton created by Reset; safe to replace
        return True
    return False

def _walk_regular_tree(root: Path) -> list[Path]:
    if not root.is_dir() or _is_link_or_reparse(root):
        raise ProfileMigrationError("Der ausgewählte Quell-Tresor ist kein normales Verzeichnis.")
    files: list[Path] = []
    for current, dirs, names in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for dirname in list(dirs):
            child = current_path / dirname
            if _is_link_or_reparse(child):
                raise ProfileMigrationError(f"Der Quell-Tresor enthält einen Link oder Reparse-Point: {child.name}")
        dirs[:] = sorted(dirs, key=str.casefold)
        for filename in names:
            child = current_path / filename
            if _is_link_or_reparse(child):
                raise ProfileMigrationError(f"Der Quell-Tresor enthält eine verknüpfte Datei: {child.name}")
            try:
                if not child.is_file():
                    raise ProfileMigrationError(f"Nicht unterstützter Eintrag im Quell-Tresor: {child.name}")
            except OSError as exc:
                raise ProfileMigrationError("Der Quell-Tresor konnte nicht vollständig gelesen werden.") from exc
            files.append(child)
            if len(files) > MAX_PROFILE_FILES:
                raise ProfileMigrationError("Der Quell-Tresor enthält ungewöhnlich viele Dateien. Die Übernahme wurde abgebrochen.")
    return files


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_tree_copy(source_root: Path, target_root: Path) -> None:
    source_files = _walk_regular_tree(source_root)
    target_files = _walk_regular_tree(target_root)
    source_map = {p.relative_to(source_root).as_posix(): p for p in source_files}
    target_map = {p.relative_to(target_root).as_posix(): p for p in target_files}
    if source_map.keys() != target_map.keys():
        raise ProfileMigrationError("Die kopierte Tresorstruktur stimmt nicht mit dem Original überein.")
    for relative, source in source_map.items():
        target = target_map[relative]
        if source.stat().st_size != target.stat().st_size or _sha256(source) != _sha256(target):
            raise ProfileMigrationError(f"Die Integritätsprüfung der kopierten Datei ist fehlgeschlagen: {relative}")


def migrate_profile_copy(source_profile: Path, target_profile: Path) -> dict[str, object]:
    """Copy one existing profile into a new profile without modifying the source.

    The encrypted vault (including config.json and its existing wrappers) is copied
    byte-for-byte, so the existing password and recovery key continue to unlock it.
    The old profile is retained as a fallback and is never deleted by this function.
    """
    for candidate, label in ((source_profile, "Quellprofil"), (target_profile, "Zielprofil")):
        try:
            attrs = candidate.lstat().st_file_attributes
        except (OSError, AttributeError):
            attrs = 0
        if candidate.is_symlink() or attrs & 0x400:
            raise ProfileMigrationError(f"{label} darf kein Link oder Reparse-Point sein.")
    source_profile = source_profile.resolve(strict=True)
    target_profile = target_profile.resolve(strict=False)
    source_vault = source_profile / "vault"
    target_vault = target_profile / "vault"
    if source_profile == target_profile or source_profile in target_profile.parents:
        raise ProfileMigrationError("Quell- und Zielprofil dürfen sich nicht überschneiden.")
    if not profile_has_vault(source_profile):
        raise ProfileMigrationError("Im ausgewählten Profil wurde kein vollständiger Cryptora-Tresor gefunden.")
    if _target_has_vault_material(target_vault):
        raise ProfileMigrationError("Im neuen V6.0-Profil liegen bereits Tresordaten. Die Übernahme überschreibt nichts.")
    _walk_regular_tree(source_vault)

    target_profile.mkdir(parents=True, exist_ok=True)
    stage_root = Path(tempfile.mkdtemp(prefix=".cryptora-v6-migration-", dir=str(target_profile.parent)))
    stage_vault = stage_root / "vault"
    created_targets: list[Path] = []
    try:
        shutil.copytree(source_vault, stage_vault, copy_function=shutil.copy2, symlinks=False)
        _verify_tree_copy(source_vault, stage_vault)
        # Only the V6.0 copy receives this flag. The encrypted files and old profile
        # remain untouched; after the first old-password unlock the UI requires new
        # password + recovery-key wrappers before opening the migrated vault.
        config_path = stage_vault / "config.json"
        config_data = json.loads(config_path.read_text("utf-8"))
        if config_data.get("version") != 1 or "password_wrapper" not in config_data or "recovery_wrapper" not in config_data:
            raise ProfileMigrationError("Die alte Tresor-Konfiguration ist ungültig.")
        config_data["migration_rekey_required"] = True
        staged_config = stage_vault / ".config-migration.tmp"
        staged_config.write_text(json.dumps(config_data, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        os.replace(staged_config, config_path)

        copied_sidecars: list[str] = []
        for name in PROFILE_SIDECARS:
            src = source_profile / name
            if not src.exists():
                continue
            if _is_link_or_reparse(src) or not src.is_file():
                raise ProfileMigrationError(f"Eine Profildatei ist kein regulärer Dateieintrag: {name}")
            # Keep installer-selected V6.0 language if present; never replace it.
            dst = stage_root / name
            shutil.copy2(src, dst)
            if _sha256(src) != _sha256(dst):
                raise ProfileMigrationError(f"Die Integritätsprüfung der Profildatei ist fehlgeschlagen: {name}")
            copied_sidecars.append(name)

        if target_vault.exists():
            if _target_has_vault_material(target_vault):
                raise ProfileMigrationError("Das V6.0-Zielprofil wurde während der Übernahme verändert.")
            shutil.rmtree(target_vault)
        os.replace(stage_vault, target_vault)
        created_targets.append(target_vault)
        for name in copied_sidecars:
            src = stage_root / name
            dst = target_profile / name
            if dst.exists():
                # Preserve setup-created language and any existing local metadata.
                continue
            os.replace(src, dst)
            created_targets.append(dst)

        marker = {
            "format": 1,
            "mode": "copied-legacy-profile",
            "source_profile": source_profile.name,
            "source_profile_retained": True,
        "fresh_credentials_required": True,
        }
        marker_path = target_profile / "profile_migration.json"
        temp_marker = target_profile / (".profile_migration." + uuid.uuid4().hex + ".tmp")
        temp_marker.write_text(json.dumps(marker, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        os.replace(temp_marker, marker_path)
        created_targets.append(marker_path)
        return marker
    except Exception:
        # Roll back only files created by this migration; never touch source.
        for path in reversed(created_targets):
            try:
                if path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)


def write_profile_choice(target_profile: Path, mode: str) -> None:
    if mode not in {"fresh", "restored", "migrated"}:
        raise ValueError("unsupported profile mode")
    target_profile.mkdir(parents=True, exist_ok=True)
    data = {"format": 1, "mode": mode}
    temp = target_profile / (".profile_choice." + uuid.uuid4().hex + ".tmp")
    temp.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
    os.replace(temp, target_profile / "profile_choice.json")
