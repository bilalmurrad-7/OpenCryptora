"""Password-encrypted, streaming Cryptora profile backups (CRYBACK6).

The archive is ZIP/STORE data encrypted as a whole with AES-256-GCM. A backup
has its own Argon2id password and never exposes config.json as a loose file.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import shutil
import stat
import tempfile
import unicodedata
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from path_safety import (is_link_or_reparse, is_regular_file_no_reparse, is_regular_directory_no_reparse, has_reparse_component)
from vault_crypto import (
    ARGON_MEMORY_KIB, ARGON_PARALLELISM, ARGON_TIME_COST, TAG_LEN, NONCE_LEN,
    derive_key, CryptoraError,
)

BACKUP_MAGIC = b"CRYBACK6"
BACKUP_AAD = b"Cryptora independent encrypted backup v1"
SIDECARS = {
    "index_state.json", "index_state_initialized.json", "login_state.json",
    "ui_language.json", "profile_migration.json", "profile_choice.json",
}
MAX_BACKUP_FILES = 250_000
MAX_BACKUP_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024


class BackupError(CryptoraError):
    pass


def _regular_tree_files(root: Path) -> list[Path]:
    if not is_regular_directory_no_reparse(root):
        raise BackupError("Das Backup-Profil ist kein reguläres Verzeichnis.")
    output: list[Path] = []
    total = 0
    for current, dirs, names in os.walk(root, topdown=True, followlinks=False):
        base = Path(current)
        if is_link_or_reparse(base) or not is_regular_directory_no_reparse(base):
            raise BackupError("Das Profil enthält einen Link oder Reparse-Point. Backup abgebrochen.")
        safe_dirs: list[str] = []
        for name in sorted(dirs, key=str.casefold):
            child = base / name
            if is_link_or_reparse(child) or not is_regular_directory_no_reparse(child):
                raise BackupError("Das Profil enthält einen Link oder Reparse-Point. Backup abgebrochen.")
            safe_dirs.append(name)
        dirs[:] = safe_dirs
        for name in sorted(names, key=str.casefold):
            path = base / name
            if not is_regular_file_no_reparse(path):
                raise BackupError("Das Profil enthält eine nicht reguläre Datei. Backup abgebrochen.")
            try:
                size = path.lstat().st_size
            except OSError as exc:
                raise BackupError("Eine Profildatei konnte nicht sicher geprüft werden.") from exc
            total += size
            output.append(path)
            if total > MAX_BACKUP_TOTAL_BYTES or len(output) > MAX_BACKUP_FILES:
                raise BackupError("Das Profil überschreitet die Grenzen für eine verschlüsselte Sicherung.")
    return output


def _open_checked_regular(path: Path, profile_root: Path):
    """Open a regular profile file and reject path swaps/reparse points."""
    if is_link_or_reparse(path) or not is_regular_file_no_reparse(path):
        raise BackupError("Eine Profildatei ist ein Link oder keine reguläre Datei. Backup abgebrochen.")
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(profile_root.resolve(strict=True))
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        opened = os.fstat(fd)
        after = path.lstat()
        if (not stat.S_ISREG(opened.st_mode) or is_link_or_reparse(path) or
                (opened.st_dev, opened.st_ino) != (after.st_dev, after.st_ino)):
            os.close(fd)
            raise BackupError("Eine Profildatei wurde während der Backup-Prüfung verändert.")
        return os.fdopen(fd, "rb")
    except BackupError:
        raise
    except (OSError, ValueError) as exc:
        raise BackupError("Eine Profildatei liegt nicht sicher im Profil oder konnte nicht geöffnet werden.") from exc


class _EncryptingWriter:
    """Minimal non-seekable writer so zipfile streams directly into AES-GCM."""
    def __init__(self, raw: BinaryIO, encryptor) -> None:
        self.raw = raw
        self.encryptor = encryptor
        self.position = 0

    def write(self, data: bytes) -> int:
        encrypted = self.encryptor.update(data)
        if encrypted:
            self.raw.write(encrypted)
        self.position += len(data)
        return len(data)

    def tell(self) -> int:
        return self.position

    def seekable(self) -> bool:
        return False

    def flush(self) -> None:
        self.raw.flush()


class _DecryptingReader:
    """Not used by ZipFile directly; retained as an explicit protocol placeholder."""
    pass



def _target_has_vault_material(vault_dir: Path) -> bool:
    if not os.path.lexists(vault_dir):
        return False
    if not is_regular_directory_no_reparse(vault_dir):
        return True
    for child in vault_dir.iterdir():
        if child.name == "objects" and is_regular_directory_no_reparse(child) and not any(child.iterdir()):
            continue  # empty skeleton created by Reset; safe to replace
        return True
    return False

def create_encrypted_backup(profile_dir: Path, destination: Path, password: str) -> dict[str, object]:
    """Create a separately password-protected backup without writing a plaintext ZIP."""
    if (is_link_or_reparse(profile_dir) or not is_regular_directory_no_reparse(profile_dir) or
            has_reparse_component(profile_dir, Path(profile_dir.anchor))):
        raise BackupError("Das Backup-Profil oder ein Teil seines Pfads ist ein Link/Reparse-Point.")
    profile_dir = profile_dir.resolve(strict=True)
    vault = profile_dir / "vault"
    if not is_regular_directory_no_reparse(vault):
        raise BackupError("Der Vault-Ordner ist kein reguläres Verzeichnis.")
    for required in (vault / "config.json", vault / "index.enc", vault / "index.enc.bak"):
        if os.path.lexists(required) and not is_regular_file_no_reparse(required):
            raise BackupError("Eine erforderliche Tresordatei ist ein Link oder keine reguläre Datei.")
    if not is_regular_file_no_reparse(vault / "config.json") or not (
        is_regular_file_no_reparse(vault / "index.enc") or is_regular_file_no_reparse(vault / "index.enc.bak")
    ):
        raise BackupError("Das aktive Profil enthält keinen vollständigen Tresor.")
    vault_files = _regular_tree_files(vault)
    sidecar_files: list[Path] = []
    for name in sorted(SIDECARS):
        candidate = profile_dir / name
        if os.path.lexists(candidate):
            if not is_regular_file_no_reparse(candidate):
                raise BackupError(f"Die Profildatei {name} ist ein Link oder Reparse-Point. Backup abgebrochen.")
            sidecar_files.append(candidate)
    all_files = vault_files + sidecar_files
    total_size = sum(path.stat().st_size for path in all_files)
    if total_size > MAX_BACKUP_TOTAL_BYTES or len(all_files) > MAX_BACKUP_FILES:
        raise BackupError("Der Tresor ist für das begrenzte Backup-Format zu groß.")

    salt = os.urandom(16)
    nonce = os.urandom(NONCE_LEN)
    params = {"name": "argon2id", "time_cost": ARGON_TIME_COST, "memory_kib": ARGON_MEMORY_KIB,
              "parallelism": ARGON_PARALLELISM, "version": 19}
    key = derive_key(unicodedata.normalize("NFC", password).encode("utf-8"), salt, params)
    header = BACKUP_MAGIC + salt + nonce
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header + BACKUP_AAD)

    destination.parent.mkdir(parents=True, exist_ok=True)
    temp = destination.with_name(destination.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temp.open("xb") as raw:
            raw.write(header)
            writer = _EncryptingWriter(raw, encryptor)
            with zipfile.ZipFile(writer, mode="w", compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
                manifest = {
                    "format": 1,
                    "product": "Cryptora",
                    "profile_version": "6.0",
                    "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "files": len(all_files),
                    "uncompressed_bytes": total_size,
                }
                archive.writestr("backup_manifest.json", json.dumps(manifest, sort_keys=True).encode("utf-8"))
                for path in vault_files:
                    relative = path.relative_to(profile_dir).as_posix()
                    with _open_checked_regular(path, profile_dir) as source, archive.open(relative, "w") as member:
                        shutil.copyfileobj(source, member, length=CHUNK_BYTES)
                for path in sidecar_files:
                    relative = "profile/" + path.name
                    with _open_checked_regular(path, profile_dir) as source, archive.open(relative, "w") as member:
                        shutil.copyfileobj(source, member, length=CHUNK_BYTES)
            final = encryptor.finalize()
            if final:
                raw.write(final)
            raw.write(encryptor.tag)
            raw.flush()
            os.fsync(raw.fileno())
        os.replace(temp, destination)
    except Exception:
        temp.unlink(missing_ok=True)
        raise
    digest = hashlib.sha256()
    with destination.open("rb") as created:
        for chunk in iter(lambda: created.read(CHUNK_BYTES), b""):
            digest.update(chunk)
    return {"path": str(destination), "sha256": digest.hexdigest(), "files": len(all_files), "bytes": total_size}


def _safe_backup_member(name: str) -> PurePosixPath:
    if "\\" in name or name.startswith("/") or "\x00" in name:
        raise BackupError("Das Backup enthält einen ungültigen Dateipfad.")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise BackupError("Das Backup enthält einen ungültigen Dateipfad.")
    if name == "backup_manifest.json":
        return path
    if path.parts[0] == "vault":
        return path
    if len(path.parts) == 2 and path.parts[0] == "profile" and path.parts[1] in SIDECARS:
        return path
    raise BackupError("Das Backup enthält einen nicht erlaubten Eintrag.")


def _register_restore_temp(profile_dir: Path, temporary: Path) -> None:
    journal = profile_dir / "pending_plaintext.json"
    try:
        entries = json.loads(journal.read_text("utf-8")) if journal.exists() else []
        if not isinstance(entries, list):
            entries = []
    except (OSError, ValueError, TypeError):
        entries = []
    value = str(temporary.absolute())
    if value not in entries:
        entries.append(value)
    temp_journal = profile_dir / (".pending_plaintext." + uuid.uuid4().hex + ".tmp")
    temp_journal.write_text(json.dumps(entries, ensure_ascii=False), encoding="utf-8")
    os.replace(temp_journal, journal)


def _unregister_restore_temp(profile_dir: Path, temporary: Path) -> None:
    journal = profile_dir / "pending_plaintext.json"
    try:
        entries = json.loads(journal.read_text("utf-8")) if journal.exists() else []
        if not isinstance(entries, list):
            entries = []
        value = str(temporary.absolute())
        entries = [item for item in entries if item != value]
        if entries:
            temp_journal = profile_dir / (".pending_plaintext." + uuid.uuid4().hex + ".tmp")
            temp_journal.write_text(json.dumps(entries, ensure_ascii=False), encoding="utf-8")
            os.replace(temp_journal, journal)
        else:
            journal.unlink(missing_ok=True)
    except (OSError, ValueError, TypeError):
        # If cleanup fails, the journal remains for the next application startup.
        pass


def restore_encrypted_backup(backup_path: Path, password: str, target_profile: Path) -> dict[str, object]:
    """Authenticate and restore a backup into an empty profile; never overwrite existing vault data."""
    try:
        target_attrs = target_profile.lstat().st_file_attributes
    except (OSError, AttributeError):
        target_attrs = 0
    if target_profile.is_symlink() or target_attrs & 0x400:
        raise BackupError("Das Zielprofil darf kein Link oder Reparse-Point sein.")
    target_profile = target_profile.resolve(strict=False)
    target_vault = target_profile / "vault"
    if _target_has_vault_material(target_vault):
        raise BackupError("Das Zielprofil enthält bereits Tresordaten. Die Wiederherstellung überschreibt nichts.")
    file_size = backup_path.stat().st_size
    header_len = len(BACKUP_MAGIC) + 16 + NONCE_LEN
    if file_size < header_len + TAG_LEN or file_size > MAX_BACKUP_TOTAL_BYTES + 64 * 1024 * 1024:
        raise BackupError("Die Backup-Datei hat eine ungültige oder zu große Größe.")
    with backup_path.open("rb") as source:
        header = source.read(header_len)
        if header[:len(BACKUP_MAGIC)] != BACKUP_MAGIC:
            raise BackupError("Das ist kein unterstütztes Cryptora-6.0-Backup.")
        salt = header[len(BACKUP_MAGIC):len(BACKUP_MAGIC) + 16]
        nonce = header[len(BACKUP_MAGIC) + 16:]
        params = {"name": "argon2id", "time_cost": ARGON_TIME_COST, "memory_kib": ARGON_MEMORY_KIB,
                  "parallelism": ARGON_PARALLELISM, "version": 19}
        key = derive_key(unicodedata.normalize("NFC", password).encode("utf-8"), salt, params)
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).decryptor()
        decryptor.authenticate_additional_data(header + BACKUP_AAD)
        target_profile.mkdir(parents=True, exist_ok=True)
        restore_staging = target_profile / "restore-staging"
        restore_staging.mkdir(parents=True, exist_ok=True)
        plaintext_path = restore_staging / ("backup-restore.cryptora-tmp-" + uuid.uuid4().hex)
        _register_restore_temp(target_profile, plaintext_path)
        remaining = file_size - header_len - TAG_LEN
        try:
            with plaintext_path.open("xb") as plaintext:
                while remaining:
                    chunk = source.read(min(CHUNK_BYTES, remaining))
                    if not chunk:
                        raise BackupError("Die Backup-Datei ist abgeschnitten.")
                    remaining -= len(chunk)
                    plain = decryptor.update(chunk)
                    if plain:
                        plaintext.write(plain)
                tag = source.read(TAG_LEN)
                if len(tag) != TAG_LEN or source.read(1):
                    raise BackupError("Die Backup-Datei hat ein ungültiges Format.")
                try:
                    final = decryptor.finalize_with_tag(tag)
                except Exception as exc:
                    raise BackupError("Backup-Passwort falsch oder Sicherungsdatei beschädigt.") from exc
                if final:
                    plaintext.write(final)
                plaintext.flush()
                os.fsync(plaintext.fileno())

            stage_root = Path(tempfile.mkdtemp(prefix=".cryptora-v6-backup-restore-", dir=str(target_profile.parent)))
            created_targets: list[Path] = []
            try:
                with zipfile.ZipFile(plaintext_path, "r") as archive:
                    infos = archive.infolist()
                    if not infos or len(infos) > MAX_BACKUP_FILES:
                        raise BackupError("Das Backup enthält eine nicht unterstützte Anzahl von Dateien.")
                    total = 0
                    allowed: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
                    seen: set[str] = set()
                    for info in infos:
                        if info.is_dir():
                            continue
                        rel = _safe_backup_member(info.filename)
                        if rel.as_posix() in seen:
                            raise BackupError("Das Backup enthält doppelte Dateieinträge.")
                        seen.add(rel.as_posix())
                        mode = (info.external_attr >> 16) & 0xFFFF
                        if stat.S_ISLNK(mode):
                            raise BackupError("Das Backup enthält einen symbolischen Link.")
                        if info.compress_type != zipfile.ZIP_STORED or info.compress_size != info.file_size:
                            raise BackupError("Das Backup enthält ein unerwartet komprimiertes ZIP-Element.")
                        total += info.file_size
                        if info.file_size < 0 or total > MAX_BACKUP_TOTAL_BYTES:
                            raise BackupError("Das Backup überschreitet das Entpacklimit.")
                        allowed.append((info, rel))
                    if archive.testzip() is not None:
                        raise BackupError("Das Backup-Archiv ist beschädigt.")
                    if "vault/config.json" not in seen or not ({"vault/index.enc", "vault/index.enc.bak"} & seen):
                        raise BackupError("Das Backup enthält keinen vollständigen Tresor.")
                    for info, rel in allowed:
                        target = stage_root.joinpath(*rel.parts)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with archive.open(info, "r") as src, target.open("xb") as dst:
                            shutil.copyfileobj(src, dst, length=CHUNK_BYTES)
                    config_path = stage_root / "vault" / "config.json"
                    config = json.loads(config_path.read_text("utf-8"))
                    if config.get("version") != 1 or "password_wrapper" not in config or "recovery_wrapper" not in config:
                        raise BackupError("Die gesicherte Tresor-Konfiguration ist ungültig.")
                    # Restored data is copied into a new profile. Require a one-time
                    # old-password unlock followed by fresh V6.0 credential wrappers.
                    config["migration_rekey_required"] = True
                    temp_config = config_path.with_name(".config-restore.tmp")
                    temp_config.write_text(json.dumps(config, ensure_ascii=False, sort_keys=True), encoding="utf-8")
                    os.replace(temp_config, config_path)
                target_profile.mkdir(parents=True, exist_ok=True)
                if target_vault.exists():
                    if _target_has_vault_material(target_vault):
                        raise BackupError("Das Zielprofil wurde während der Wiederherstellung verändert.")
                    shutil.rmtree(target_vault)
                os.replace(stage_root / "vault", target_vault)
                created_targets.append(target_vault)
                for sidecar in SIDECARS:
                    src = stage_root / "profile" / sidecar
                    dst = target_profile / sidecar
                    if src.is_file() and not dst.exists():
                        os.replace(src, dst)
                        created_targets.append(dst)
                marker = target_profile / "profile_migration.json"
                if not marker.exists():
                    marker.write_text(json.dumps({"format": 1, "mode": "encrypted-backup-restore"}, sort_keys=True), encoding="utf-8")
                    created_targets.append(marker)
                return {"files": len(allowed), "uncompressed_bytes": total, "profile": str(target_profile)}
            except Exception:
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
        finally:
            try:
                plaintext_path.unlink(missing_ok=True)
            except OSError:
                pass
            _unregister_restore_temp(target_profile, plaintext_path)
