from __future__ import annotations

import base64
import ctypes
from bisect import bisect_right
import binascii
import hashlib
import io
import hmac
import json
import os
import queue
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import sys
import threading
import traceback
import time
import uuid
import unicodedata
import warnings
import zipfile
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

from vault_crypto import (
    CryptoraError, SourceChangedError, FILE_MAGIC, FILE_MAGIC_V2, FILE_MAGIC_V3, FILE_AAD,
    WRAP_PASSWORD_AAD, WRAP_RECOVERY_AAD, NONCE_LEN, TAG_LEN, CHUNK_SIZE,
    ARGON_TIME_COST, ARGON_MEMORY_KIB, ARGON_PARALLELISM, ARGON_HASH_LEN,
    b64e, b64d, derive_subkey, derive_key, derive_file_key, create_wrapper, open_wrapper,
    new_recovery_key, parse_recovery_key, stat_signature, file_aad_for_object_id,
    _aad_from_file_header, encrypt_file, decrypt_file_to_bytes,
    encrypt_bytes_to_file, verify_encrypted_file,
)

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except Exception as exc:  # pragma: no cover - Windows desktop runtime
    raise SystemExit(f"Tkinter konnte nicht geladen werden: {exc}")

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    RootWindow = TkinterDnD.Tk
    DRAG_DROP_AVAILABLE = True
except Exception:
    RootWindow = tk.Tk
    DND_FILES = None
    DRAG_DROP_AVAILABLE = False

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    from PIL import Image, ImageTk
except Exception:
    Image = None
    ImageTk = None

try:
    from pygments.lexers import get_lexer_for_filename, TextLexer
    from pygments.token import Comment, Keyword, Name, Number, Operator, Punctuation, String
    PYGMENTS_AVAILABLE = True
except Exception:  # syntax highlighting is optional; editing remains available
    get_lexer_for_filename = None
    TextLexer = None
    Comment = Keyword = Name = Number = Operator = Punctuation = String = None
    PYGMENTS_AVAILABLE = False

from i18n import LANGUAGES, get_language, load_language, save_language, set_language, tr, install_tk_translation_hooks
from profile_migration import (
    ProfileMigrationError, discover_legacy_profiles, migrate_profile_copy, write_profile_choice,
)
from backup_crypto import BackupError, create_encrypted_backup, restore_encrypted_backup
from windows_job import WindowsJobError, assign_parser_to_limited_job, close_job, resume_parser_process
from path_safety import is_link_or_reparse, has_reparse_component

# Per-application facades translate only explicit UI strings and never patch the
# process-wide tkinter modules used by unrelated code or tests.
tk, ttk, messagebox, filedialog, simpledialog = install_tk_translation_hooks(
    tk, ttk, messagebox, filedialog, __import__("tkinter.simpledialog", fromlist=["simpledialog"])
)

APP_NAME = "Cryptora"
def _read_app_version() -> str:
    runtime_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    try:
        value = (runtime_root / "VERSION").read_text(encoding="ascii").strip()
        if re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", value):
            return value
    except OSError:
        pass
    return "6.1"

APP_VERSION = _read_app_version()
APP_USER_MODEL_ID = "Cryptora.LocalVault.Desktop"
APP_DISPLAY_VERSION = ".".join(APP_VERSION.split(".")[:2])
INSTALL_MARKER_NAME = ".cryptora_install.json"
INSTALL_MARKER_TOKEN = "cryptora-install-v1-8f2d6c9e7a4b41b3"
INDEX_MAGIC = b"CRYIDX1!"
INDEX_AAD = b"Cryptora encrypted index v1"
MIN_PASSWORD_LENGTH = 10

CODE_EXTENSIONS = frozenset({
    ".txt", ".md", ".rst", ".csv", ".tsv", ".json", ".jsonc", ".json5", ".xml",
    ".html", ".htm", ".xhtml", ".css", ".scss", ".sass", ".less", ".js", ".jsx",
    ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte", ".py", ".pyw", ".ipynb",
    ".ini", ".cfg", ".conf", ".log", ".yaml", ".yml", ".toml", ".bat", ".cmd",
    ".ps1", ".sh", ".bash", ".zsh", ".sql", ".c", ".h", ".cc", ".cpp", ".hpp",
    ".hh", ".cs", ".java", ".kt", ".kts", ".go", ".rs", ".rb", ".php", ".swift",
    ".dart", ".lua", ".r", ".m", ".pl", ".gradle", ".properties", ".mk", ".env",
    ".proto", ".graphql", ".gql", ".tf", ".hcl",
})
EDITOR_MAX_BYTES = 16 * 1024 * 1024
SYNTAX_HIGHLIGHT_MAX_CHARS = 300_000






def run_parser_worker(kind: str, data: bytes, args: dict[str, Any] | None = None, timeout: int = 45) -> dict[str, Any]:
    """Run untrusted parsers in a separate, resource-limited process.

    On Windows the parser starts suspended, is assigned to a Job Object and its
    membership is verified before its thread is resumed or input is sent. The Job
    Object is resource containment, not a filesystem/network security sandbox.
    """
    if len(data) > 64 * 1024 * 1024:
        raise CryptoraError("Die Datei überschreitet die maximale Größe für die isolierte Vorschau.")
    request = {"kind": kind, "data": base64.b64encode(data).decode("ascii"), "args": args or {}}
    payload = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > 96 * 1024 * 1024:
        raise CryptoraError("Die Datei ist für die isolierte Vorschau zu groß.")
    if getattr(sys, "frozen", False):
        # The parser is built as an onedir executable. Unlike PyInstaller onefile,
        # it has no bootloader parent/child extraction process. Its input is not
        # written to stdin until after the Windows Job Object assignment succeeds.
        parser_exe = Path(sys.executable).resolve().parent / "CryptoraParser" / "CryptoraParser.exe"
        if not parser_exe.is_file():
            raise CryptoraError("Der isolierte Cryptora-Dateiparser fehlt (CryptoraParser\\CryptoraParser.exe). Bitte das Setup erneut ausführen.")
        command = [str(parser_exe)]
    else:
        worker_path = Path(__file__).resolve().with_name("cryptora_parser_worker.py")
        if not worker_path.is_file():
            raise CryptoraError("Der isolierte Cryptora-Dateiparser fehlt. Bitte die Installation reparieren.")
        command = [sys.executable, str(worker_path)]
    creation_flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) |
                      getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) |
                      0x00000004) if os.name == "nt" else 0  # CREATE_SUSPENDED
    process: subprocess.Popen[bytes] | None = None
    job_handle = 0
    try:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, creationflags=creation_flags)
        if os.name == "nt":
            try:
                job_handle = assign_parser_to_limited_job(process, timeout_seconds=timeout)
                resume_parser_process(process)
            except WindowsJobError as exc:
                process.kill()
                process.communicate()
                raise CryptoraError("Der Parser konnte nicht mit den vorgesehenen Windows-Ressourcenlimits gestartet werden.") from exc
        stdout, _stderr = process.communicate(input=payload, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        if process is not None:
            process.kill()
            try:
                process.communicate(timeout=5)
            except Exception:
                pass
        raise CryptoraError("Die isolierte Dateivorschau hat das Zeitlimit überschritten.") from exc
    except OSError as exc:
        raise CryptoraError("Der isolierte Dateiparser konnte nicht gestartet werden.") from exc
    finally:
        close_job(job_handle)

    if process is None or process.returncode != 0 or len(stdout) > 96 * 1024 * 1024:
        raise CryptoraError("Der isolierte Dateiparser wurde beendet oder hat eine ungültige Antwort geliefert.")
    try:
        response = json.loads(stdout.decode("utf-8"))
    except Exception as exc:
        raise CryptoraError("Der isolierte Dateiparser hat keine gültige Antwort geliefert.") from exc
    if not response.get("ok") or not isinstance(response.get("result"), dict):
        code = str(response.get("error", "parser-failed"))[:64]
        friendly = {
            "image-open-failed": "Cryptora erkennt das Bildformat nicht. Die Datei ist möglicherweise beschädigt oder kein gültiges Bild.",
            "image-frame-unreadable": "Das Bild oder der erste GIF-Frame konnte nicht gelesen werden. Die Datei ist möglicherweise beschädigt oder verwendet eine nicht unterstützte Kodierung.",
            "image-cache-limit": "Die GIF-Animation ist für die verfügbare Vorschau zu groß. Bitte eine kleinere Variante verwenden.",
            "animation-frame-limit": "Die Animation überschreitet das Limit von 300 Frames.",
            "image-dimensions-invalid": "Die Bildabmessungen überschreiten das sichere Vorschau-Limit.",
            "image-too-large": "Die Bilddatei ist größer als das Vorschau-Limit von 64 MB.",
            "parser-io-error": "Beim Lesen oder Schreiben der isolierten Vorschau ist ein Ein-/Ausgabefehler aufgetreten.",
        }
        if code in friendly:
            raise CryptoraError(friendly[code])
        raise CryptoraError(f"Die Datei konnte in der isolierten Vorschau nicht verarbeitet werden (Code: {code}).")
    return response["result"]


COMMON_PASSWORDS = frozenset({
    "123456", "123456789", "1234567890", "12345678", "111111", "000000",
    "password", "password1", "password123", "passwort", "passwort1", "passwort123",
    "qwerty", "qwerty123", "qwertz", "asdfgh", "asdfghjkl", "letmein", "welcome",
    "admin", "administrator", "iloveyou", "abc123", "abcdef", "abcdefgh", "football",
    "monkey", "dragon", "master", "sunshine", "princess", "secret", "login",
    "cryptora", "cryptora123", "hallo123", "hallo1234",
    "geheim123", "passwort!", "password!", "123qwe", "qwe123", "1q2w3e4r",
})


def normalize_password_text(password: str) -> str:
    """Normalize new password input to NFC; old credentials are tried raw first."""
    return unicodedata.normalize("NFC", str(password))


def normalized_password_bytes(password: str) -> bytes:
    return normalize_password_text(password).encode("utf-8")


def password_strength(password: str) -> tuple[int, str, str]:
    """Conservative local heuristic, with common-password and pattern rejection."""
    value = normalize_password_text(password)
    if not value:
        return 0, "Noch kein Passwort", "Gib ein Passwort ein, um die Stärke zu sehen."
    if len(value) < MIN_PASSWORD_LENGTH:
        return 0, "Zu kurz", f"Mindestens {MIN_PASSWORD_LENGTH} Zeichen erforderlich."
    folded = value.casefold().strip()
    leet_mapped = folded.translate(str.maketrans({"0":"o", "1":"i", "3":"e", "4":"a", "5":"s", "7":"t", "@":"a", "$":"s"}))
    compact = re.sub(r"[^a-z0-9]", "", folded)
    leet = re.sub(r"[^a-z0-9]", "", leet_mapped)
    common = any(word in folded or word in leet for word in COMMON_PASSWORDS)
    repeated_run = any(ch * 4 in value for ch in set(value))
    sequences = ("abcdef", "fedcba", "123456", "654321", "qwerty", "qwertz", "asdfgh")
    sequential = any(seq in compact for seq in sequences)
    unique_ratio = len(set(value)) / max(1, len(value))
    classes = sum((
        any(ch.islower() for ch in value), any(ch.isupper() for ch in value),
        any(ch.isdigit() for ch in value), any(not ch.isalnum() and not ch.isspace() for ch in value),
        any(ch.isspace() for ch in value),
    ))
    score = 1
    if len(value) >= 14: score = 2
    if len(value) >= 18: score = 3
    if len(value) >= 24: score = 4
    if classes >= 3: score += 1
    if unique_ratio < 0.50: score -= 1
    if common or repeated_run or sequential: score = 0
    score = max(0, min(4, score))
    labels = ("Schwach", "Schwach", "Mittel", "Stark", "Sehr stark")
    hints = (
        "Dieses Passwort ist leicht zu erraten. Nutze eine einzigartige Passphrase ohne bekannte Muster.",
        "Verlängere das Passwort deutlich und vermeide bekannte Wörter, Wiederholungen und Zahlenfolgen.",
        "Brauchbar, aber eine längere einzigartige Passphrase wäre sicherer.",
        "Gute Stärke. Verwende dieses Passwort nur für Cryptora.",
        "Sehr gute Einschätzung. Bewahre Passwort und Generalschlüssel getrennt auf.",
    )
    return score, labels[score], hints[score]


def open_password_wrapper_compat(password: str, wrapper: dict[str, Any]) -> tuple[bytes, bool]:
    """Open a legacy raw UTF-8 wrapper or NFC wrapper; signal NFD migration."""
    raw = str(password).encode("utf-8")
    normalized = normalized_password_bytes(password)
    try:
        return open_wrapper(raw, wrapper, WRAP_PASSWORD_AAD), raw != normalized
    except CryptoraError as raw_error:
        if normalized == raw:
            raise raw_error
        return open_wrapper(normalized, wrapper, WRAP_PASSWORD_AAD), False


def validate_new_password(password: str, confirmation: str) -> None:
    """Require at least ten NFC characters and reject common or weak patterns."""
    value = normalize_password_text(password)
    if len(value) < MIN_PASSWORD_LENGTH:
        raise CryptoraError(f"Bitte ein Passwort mit mindestens {MIN_PASSWORD_LENGTH} Zeichen verwenden.")
    if not value.strip():
        raise CryptoraError("Das Passwort darf nicht nur aus Leerzeichen bestehen.")
    if value != normalize_password_text(confirmation):
        raise CryptoraError("Die Passwörter stimmen nicht überein.")
    score, _label, _hint = password_strength(value)
    if score < 2:
        raise CryptoraError("Das Passwort ist zu schwach. Verwende eine längere, einzigartige Passphrase ohne häufige Wörter oder einfache Muster.")

def normalize_vault_search_query(value: str) -> str:
    """Normalize typed vault paths and filenames to case-insensitive slash paths."""
    query = str(value or "").strip().replace("\\", "/")
    if query.casefold().startswith("cryptora:"):
        query = query[len("cryptora:"):]
    elif query.casefold().startswith("vault:"):
        query = query[len("vault:"):]
    return query.strip("/ ").casefold()


def vault_path_matches_query(query: str, root_name: str, relative_path: str) -> bool:
    """Match a filename, a folder fragment, or a full path below the vault root."""
    normalized_query = normalize_vault_search_query(query)
    if not normalized_query:
        return True
    root = str(root_name or "").replace("\\", "/").strip("/")
    relative = str(relative_path or "").replace("\\", "/").strip("/")
    full_path = "/".join(part for part in (root, relative) if part).casefold()
    relative = relative.casefold()
    basename = PurePosixPath(relative).name.casefold() if relative else root.casefold()
    return (normalized_query in full_path or normalized_query in relative
            or normalized_query in basename or normalized_query in root.casefold())


def vault_node_display_path(node: dict[str, Any]) -> str:
    """Return a user-facing path for a visible tree node."""
    item = node.get("item") or {}
    root_name = str(item.get("name", ""))
    relative = str(node.get("relative_path", "")).strip("/")
    if item.get("kind") == "folder":
        return "\\".join(part for part in (root_name, relative.replace("/", "\\")) if part)
    return root_name


def vault_material_exists(vault_dir: Path) -> bool:
    """Detect any prior vault artifacts so a missing config can never be overwritten by first-run setup."""
    if any((vault_dir / name).exists() for name in ("config.json", "index.enc", "index.enc.bak")):
        return True
    objects_dir = vault_dir / "objects"
    return objects_dir.exists() and any(objects_dir.glob("*.cryo"))


def application_icon_path() -> Path:
    """Resolve the bundled Cryptora icon for source and PyInstaller launches."""
    runtime_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return runtime_root / "cryptora.ico"


def set_windows_app_user_model_id() -> bool:
    """Give Windows Explorer/taskbar a stable identity distinct from pythonw.exe."""
    if os.name != "nt":
        return False
    try:
        shell32 = ctypes.windll.shell32
        setter = shell32.SetCurrentProcessExplicitAppUserModelID
        setter.argtypes = [ctypes.c_wchar_p]
        setter.restype = ctypes.c_long
        return setter(APP_USER_MODEL_ID) == 0
    except (AttributeError, OSError, TypeError):
        return False


def installation_marker_path(root: Path) -> Path:
    return root / INSTALL_MARKER_NAME


def verify_installation_marker(root: Path) -> bool:
    try:
        value = json.loads(installation_marker_path(root).read_text("utf-8"))
        if value.get("product") != APP_NAME or value.get("version") != APP_VERSION:
            return False
        if not hmac.compare_digest(str(value.get("token", "")), INSTALL_MARKER_TOKEN):
            return False
        manifest = root / "release_files.json"
        if not manifest.is_file() or manifest.is_symlink():
            return False
        actual = hashlib.sha256(manifest.read_bytes()).hexdigest()
        supplied = str(value.get("manifest_sha256", ""))
        return bool(re.fullmatch(r"[0-9a-f]{64}", supplied)) and hmac.compare_digest(actual, supplied)
    except (OSError, ValueError, TypeError):
        return False


def app_data_dir() -> Path:
    """Return the persistent V6.0 data profile shared by compatible 6.x updates."""
    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / APP_NAME / "V6.0"
    return Path.home() / ".local" / "share" / APP_NAME / "V6.0"


def start_menu_shortcut_path() -> Path:
    """Return the per-user Programs shortcut path indexed by Windows Search."""
    if os.name == "nt":
        try:
            buffer = ctypes.create_unicode_buffer(32768)
            # CSIDL_PROGRAMS resolves the actual per-user Start Menu\Programs folder.
            result = ctypes.windll.shell32.SHGetFolderPathW(None, 0x0002, None, 0, buffer)
            if result == 0 and buffer.value:
                return Path(buffer.value) / "Cryptora.lnk"
        except (AttributeError, OSError, TypeError):
            pass
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Cryptora.lnk"
    return Path.home() / ".local" / "share" / "applications" / "Cryptora.lnk"


def write_error_log(data_root: Path, context: str, exc: BaseException) -> str:
    """Store technical exception details in a per-user private log; return a short reference ID."""
    reference = uuid.uuid4().hex[:10].upper()
    try:
        log_dir = data_root / "logs"
        ensure_private_dirs(log_dir)
        log_path = log_dir / "cryptora-errors.log"
        timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
        entry = (f"\n[{timestamp}] ID={reference} context={context}\n"
                 + "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)) + "\n")
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(entry)
        try: os.chmod(log_path, 0o600)
        except OSError: pass
    except Exception:
        pass
    return reference


def desktop_shortcut_path() -> Path:
    """Return the real Windows Desktop path, including redirected OneDrive desktops."""
    if os.name == "nt":
        try:
            import winreg
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                value, _ = winreg.QueryValueEx(key, "Desktop")
            return Path(os.path.expandvars(value)) / "Cryptora.lnk"
        except Exception:
            pass
    return Path.home() / "Desktop" / "Cryptora.lnk"


def set_desktop_shortcut_hidden(hidden: bool) -> bool:
    """Hide/show only the Desktop .lnk. This does not hide the process or installation."""
    shortcut = desktop_shortcut_path()
    if not shortcut.exists() or os.name != "nt":
        return False
    try:
        import ctypes
        FILE_ATTRIBUTE_HIDDEN = 0x2
        FILE_ATTRIBUTE_NORMAL = 0x80
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(shortcut))
        if attrs == -1 or attrs == 0xFFFFFFFF:
            return False
        if hidden:
            attrs = (attrs & ~FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_HIDDEN
        else:
            attrs &= ~FILE_ATTRIBUTE_HIDDEN
            if attrs == 0:
                attrs = FILE_ATTRIBUTE_NORMAL
        return bool(ctypes.windll.kernel32.SetFileAttributesW(str(shortcut), attrs))
    except Exception:
        return False


def ensure_private_dirs(root: Path) -> None:
    (root / "vault" / "objects").mkdir(parents=True, exist_ok=True)


def _fsync_directory(directory: Path) -> None:
    # Windows generally does not allow opening directories this way; best effort only.
    try:
        fd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temp.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        _fsync_directory(path.parent)
    finally:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")




















def _is_link_like(path: Path) -> bool:
    # Python 3.11 has no Path.is_junction(). lstat().st_file_attributes works
    # across supported Windows versions and covers junctions/reparse points.
    return is_link_or_reparse(path)


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


def _assert_regular_source(path: Path, vault_dir: Path) -> None:
    if not path.exists():
        raise CryptoraError(f"Datei oder Ordner nicht gefunden: {path.name}")
    if _is_link_like(path) or has_reparse_component(path, Path(path.anchor)):
        raise CryptoraError("Symbolische Links, Junctions und Reparse-Points im Quellpfad werden aus Sicherheitsgründen nicht importiert.")
    if ":" in path.name:
        raise CryptoraError("NTFS-Datenströme werden nicht importiert.")
    resolved_source = path.resolve(strict=False)
    resolved_vault = vault_dir.resolve(strict=False)
    if _is_within(resolved_source, resolved_vault):
        raise CryptoraError("Der Cryptora-Tresor selbst kann nicht importiert werden.")
    if resolved_source.is_dir() and _is_within(resolved_vault, resolved_source):
        raise CryptoraError("Der Cryptora-Appdatenordner oder ein übergeordneter Ordner des Tresors kann nicht importiert werden.")
    if not (path.is_file() or path.is_dir()):
        raise CryptoraError("Nur normale Dateien und Ordner werden unterstützt.")














_PENDING_PLAINTEXT_LOCK = threading.Lock()


def _pending_plaintext_registry_path() -> Path:
    return app_data_dir() / "pending_plaintext.json"


def _register_pending_plaintext(path: Path) -> None:
    registry = _pending_plaintext_registry_path()
    with _PENDING_PLAINTEXT_LOCK:
        try:
            entries = json.loads(registry.read_text("utf-8")) if registry.exists() else []
            if not isinstance(entries, list): entries = []
        except Exception:
            entries = []
        value = str(path.absolute())
        if value not in entries:
            entries.append(value)
        atomic_write(registry, json_bytes(entries))


def _unregister_pending_plaintext(path: Path) -> None:
    registry = _pending_plaintext_registry_path()
    with _PENDING_PLAINTEXT_LOCK:
        try:
            entries = json.loads(registry.read_text("utf-8")) if registry.exists() else []
            if not isinstance(entries, list): entries = []
            entries = [item for item in entries if item != str(path.absolute())]
            if entries:
                atomic_write(registry, json_bytes(entries))
            else:
                registry.unlink(missing_ok=True)
        except Exception:
            # Keep the journal; next launch can retry cleanup.
            pass


def cleanup_pending_plaintext() -> list[str]:
    """Remove only registered temporary exports bearing Cryptora's random suffix."""
    registry = _pending_plaintext_registry_path()
    try:
        entries = json.loads(registry.read_text("utf-8"))
    except (OSError, ValueError, TypeError):
        return []
    if not isinstance(entries, list):
        return []
    removed: list[str] = []
    remaining: list[str] = []
    for value in entries:
        try:
            candidate = Path(str(value))
            if not re.search(r"\.cryptora-tmp-[0-9a-f]{32}$", candidate.name):
                continue
            if candidate.is_symlink():
                continue
            if candidate.is_file():
                candidate.unlink()
                removed.append(str(candidate))
        except OSError:
            remaining.append(str(value))
    try:
        if remaining:
            atomic_write(registry, json_bytes(remaining))
        else:
            registry.unlink(missing_ok=True)
    except OSError:
        pass
    return removed


def decrypt_file_to_path(source: Path, destination: Path, master_key: bytes, object_id: str | None = None) -> None:
    """Authenticate into private app-data staging, then publish only verified plaintext."""
    file_size = source.stat().st_size
    header_size = len(FILE_MAGIC) + NONCE_LEN
    if file_size < header_size + TAG_LEN:
        raise CryptoraError("Die verschlüsselte Datei ist unvollständig.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise CryptoraError(f"Die Zieldatei existiert bereits: {destination.name}")

    staging_dir = app_data_dir() / "restore-staging"
    staging_dir.mkdir(parents=True, exist_ok=True)
    staging_file = staging_dir / ("restore.cryptora-tmp-" + uuid.uuid4().hex)
    publish_temp = destination.with_name(destination.name + ".cryptora-tmp-" + uuid.uuid4().hex)
    _register_pending_plaintext(staging_file)
    try:
        with source.open("rb") as src:
            magic = src.read(len(FILE_MAGIC))
            aad = _aad_from_file_header(magic, object_id)
            nonce = src.read(NONCE_LEN)
            if len(nonce) != NONCE_LEN:
                raise CryptoraError("Die verschlüsselte Datei ist unvollständig.")
            ciphertext_len = file_size - header_size - TAG_LEN
            file_key = derive_file_key(master_key, magic, object_id)
            decryptor = Cipher(algorithms.AES(file_key), modes.GCM(nonce)).decryptor()
            decryptor.authenticate_additional_data(aad)
            remaining = ciphertext_len
            with staging_file.open("xb") as dst:
                while remaining:
                    chunk = src.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        raise CryptoraError("Die verschlüsselte Datei ist unvollständig.")
                    remaining -= len(chunk)
                    plain = decryptor.update(chunk)
                    if plain:
                        dst.write(plain)
                tag = src.read(TAG_LEN)
                if len(tag) != TAG_LEN or src.read(1):
                    raise CryptoraError("Die verschlüsselte Datei hat ein ungültiges Format.")
                final = decryptor.finalize_with_tag(tag)
                if final:
                    dst.write(final)
                dst.flush()
                os.fsync(dst.fileno())

        # First attempt an atomic publish on the same volume. For cross-volume
        # restore targets, copy only already-authenticated plaintext to a target
        # sibling and register it for cleanup before writing.
        try:
            if destination.exists():
                raise CryptoraError(f"Die Zieldatei existiert bereits: {destination.name}")
            os.replace(staging_file, destination)
            _unregister_pending_plaintext(staging_file)
            return
        except OSError as exc:
            import errno
            if exc.errno != errno.EXDEV:
                raise

        _register_pending_plaintext(publish_temp)
        digest_src = hashlib.sha256()
        digest_dst = hashlib.sha256()
        with staging_file.open("rb") as src, publish_temp.open("xb") as dst:
            while True:
                chunk = src.read(CHUNK_SIZE)
                if not chunk:
                    break
                digest_src.update(chunk)
                dst.write(chunk)
                digest_dst.update(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        if not hmac.compare_digest(digest_src.digest(), digest_dst.digest()):
            raise CryptoraError("Die Integritätsprüfung beim Wiederherstellen ist fehlgeschlagen.")
        if destination.exists():
            raise CryptoraError(f"Die Zieldatei existiert bereits: {destination.name}")
        os.replace(publish_temp, destination)
        _unregister_pending_plaintext(publish_temp)
        staging_file.unlink(missing_ok=True)
        _unregister_pending_plaintext(staging_file)
    except Exception:
        for path in (staging_file, publish_temp):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            _unregister_pending_plaintext(path)
        raise


def save_config(vault_dir: Path, config: dict[str, Any]) -> None:
    atomic_write(vault_dir / "config.json", json_bytes(config))


def load_config(vault_dir: Path) -> dict[str, Any] | None:
    path = vault_dir / "config.json"
    if not path.exists():
        return None
    try:
        value = json.loads(path.read_text("utf-8"))
        if value.get("version") != 1 or "password_wrapper" not in value or "recovery_wrapper" not in value:
            raise ValueError("unsupported config")
        preferences = value.get("preferences")
        if not isinstance(preferences, dict):
            preferences = {}
        try:
            auto_lock = int(preferences.get("auto_lock_minutes", 5))
        except (TypeError, ValueError):
            auto_lock = 5
        if auto_lock not in (0, 1, 3, 5, 10, 15, 30):
            auto_lock = 5
        saved_language = str(preferences.get("language", "de")).lower()
        if saved_language not in LANGUAGES:
            saved_language = "de"
        value["preferences"] = {
            "move_originals": bool(preferences.get("move_originals", False)),
            "auto_lock_minutes": auto_lock,
            "incognito_mode": bool(preferences.get("incognito_mode", False)),
            "language": saved_language,
        }
        return value
    except Exception as exc:
        raise CryptoraError("Die Cryptora-Konfiguration ist beschädigt. Cryptora hat nichts überschrieben.") from exc


def _index_state_path(vault_dir: Path) -> Path:
    # Keep a local high-water mark outside the copied vault folder.
    return vault_dir.parent / "index_state.json"


def _index_state_initialized_path(vault_dir: Path) -> Path:
    # A separate lifecycle marker lets us fail closed if only the high-water file disappears.
    return vault_dir.parent / "index_state_initialized.json"


def _index_state_payload(master_key: bytes, generation: int, index_digest: str) -> dict[str, Any]:
    body = {"version": 1, "generation": generation, "sha256": index_digest}
    mac_key = derive_subkey(master_key, b"index-state-authentication")
    encoded = json_bytes(body)
    body["hmac"] = hmac.new(mac_key, encoded, hashlib.sha256).hexdigest()
    return body


def _write_index_state(vault_dir: Path, master_key: bytes, generation: int, blob: bytes) -> None:
    state = _index_state_payload(master_key, generation, hashlib.sha256(blob).hexdigest())
    atomic_write(_index_state_path(vault_dir), json_bytes(state))
    marker = {"version": 1, "initialized": True, "profile": APP_DISPLAY_VERSION}
    atomic_write(_index_state_initialized_path(vault_dir), json_bytes(marker))


def _verify_index_state(vault_dir: Path, master_key: bytes, generation: int, blob: bytes) -> None:
    path = _index_state_path(vault_dir)
    digest = hashlib.sha256(blob).hexdigest()
    if not path.exists():
        if _index_state_initialized_path(vault_dir).exists():
            raise CryptoraError("Der lokale Integritätsanker fehlt, obwohl Cryptora ihn bereits eingerichtet hatte. Der Tresor wurde nicht verändert. Stelle den vollständigen Profilordner aus einer vertrauenswürdigen Sicherung wieder her.")
        _write_index_state(vault_dir, master_key, generation, blob)
        return
    try:
        state = json.loads(path.read_text("utf-8"))
        supplied = str(state.pop("hmac"))
        body = json_bytes(state)
        key = derive_subkey(master_key, b"index-state-authentication")
        expected = hmac.new(key, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(supplied, expected):
            raise CryptoraError("Der lokale Integritätsanker ist ungültig. Der Tresor wurde nicht verändert.")
        anchor_generation = int(state.get("generation", -1))
        anchor_digest = str(state.get("sha256", ""))
        if generation < anchor_generation:
            raise CryptoraError("Der Tresor-Index ist älter als der zuletzt gespeicherte Stand. Möglicherweise wurde ein altes Backup zurückgespielt. Bitte sichere den gesamten Cryptora-Ordner, bevor du fortfährst.")
        if generation == anchor_generation and anchor_digest and not hmac.compare_digest(digest, anchor_digest):
            raise CryptoraError("Der Tresor-Index passt nicht zum lokalen Integritätsanker. Cryptora hat nichts überschrieben.")
        if generation > anchor_generation:
            _write_index_state(vault_dir, master_key, generation, blob)
        elif not _index_state_initialized_path(vault_dir).exists():
            marker = {"version": 1, "initialized": True, "profile": APP_DISPLAY_VERSION}
            atomic_write(_index_state_initialized_path(vault_dir), json_bytes(marker))
    except CryptoraError:
        raise
    except Exception as exc:
        raise CryptoraError("Der lokale Integritätsanker ist beschädigt. Cryptora hat keine Tresordaten verändert.") from exc


def save_manifest(vault_dir: Path, master_key: bytes, manifest: dict[str, Any]) -> None:
    index_path = vault_dir / "index.enc"
    backup_path = vault_dir / "index.enc.bak"
    state_path = vault_dir.parent / "index_state.json"
    if not index_path.exists() and not backup_path.exists() and state_path.exists():
        raise CryptoraError("Der verschlüsselte Index fehlt, obwohl ein Integritätsanker existiert. Bitte den Tresor aus einer gültigen Sicherung wiederherstellen.")
    current_generation = 0
    if index_path.exists() or backup_path.exists():
        current_manifest, _recovered = load_manifest(vault_dir, master_key)
        current_generation = int(current_manifest.get("generation", 0))
        expected_generation = int(manifest.get("generation", current_generation))
        if expected_generation != current_generation:
            raise CryptoraError("Der Tresor wurde zwischenzeitlich geändert. Änderungen wurden nicht überschrieben; bitte neu laden und erneut versuchen.")
    previous_generation = int(manifest.get("generation", 0) or 0)
    manifest["generation"] = current_generation + 1
    plain = json_bytes(manifest)
    nonce = secrets.token_bytes(NONCE_LEN)
    index_key = derive_subkey(master_key, b"index-encryption")
    encrypted = AESGCM(index_key).encrypt(nonce, plain, INDEX_AAD)
    blob = INDEX_MAGIC + nonce + encrypted
    index_path = vault_dir / "index.enc"
    backup_path = vault_dir / "index.enc.bak"
    # Primary encrypted index is the commit point. Maintain the local high-water
    # anchor immediately after commit; a mirror-write error must not roll it back.
    atomic_write(index_path, blob)
    try:
        _write_index_state(vault_dir, master_key, manifest["generation"], blob)
    except OSError:
        # The encrypted primary remains committed. Startup will repair the anchor.
        pass
    try:
        atomic_write(backup_path, blob)
    except OSError:
        pass


def _decrypt_manifest_file(path: Path, master_key: bytes) -> dict[str, Any]:
    if path.stat().st_size > 64 * 1024 * 1024:
        raise CryptoraError("Der verschlüsselte Index ist ungewöhnlich groß. Cryptora hat nichts verändert.")
    blob = path.read_bytes()
    if len(blob) < len(INDEX_MAGIC) + NONCE_LEN + TAG_LEN or blob[:len(INDEX_MAGIC)] != INDEX_MAGIC:
        raise CryptoraError("Der Tresor-Index ist beschädigt oder hat ein unbekanntes Format.")
    nonce = blob[len(INDEX_MAGIC):len(INDEX_MAGIC) + NONCE_LEN]
    index_key = derive_subkey(master_key, b"index-encryption")
    plain = AESGCM(index_key).decrypt(nonce, blob[len(INDEX_MAGIC) + NONCE_LEN:], INDEX_AAD)
    value = json.loads(plain.decode("utf-8"))
    if value.get("version") != 1 or not isinstance(value.get("items"), list):
        raise CryptoraError("Der Tresor-Index hat ein ungültiges Format.")
    generation = value.get("generation", 0)
    if not isinstance(generation, int) or generation < 0:
        raise CryptoraError("Die Generation des Tresor-Index ist ungültig.")
    return value


def load_manifest(vault_dir: Path, master_key: bytes) -> tuple[dict[str, Any], bool]:
    index_path = vault_dir / "index.enc"
    backup_path = vault_dir / "index.enc.bak"
    if not index_path.exists():
        if backup_path.exists():
            try:
                manifest = _decrypt_manifest_file(backup_path, master_key)
                _verify_index_state(vault_dir, master_key, int(manifest.get("generation", 0)), backup_path.read_bytes())
                return manifest, True
            except Exception as exc:
                raise CryptoraError("Das Index-Backup konnte nicht authentifiziert oder mit dem lokalen Integritätsanker abgeglichen werden. Cryptora hat nichts verändert.") from exc
        objects_dir = vault_dir / "objects"
        if objects_dir.exists() and any(objects_dir.glob("*.cryo")):
            raise CryptoraError("Der Tresor-Index fehlt, obwohl verschlüsselte Objekte vorhanden sind. Cryptora hat nichts überschrieben.")
        return {"version": 1, "items": []}, False
    try:
        manifest = _decrypt_manifest_file(index_path, master_key)
        _verify_index_state(vault_dir, master_key, int(manifest.get("generation", 0)), index_path.read_bytes())
        return manifest, False
    except Exception as primary_error:
        # An authenticated but older primary must not be silently replaced by a
        # backup; the local high-water mark is deliberately fail-closed.
        if isinstance(primary_error, CryptoraError) and ("älter als der zuletzt gespeicherte Stand" in str(primary_error) or "Integritätsanker" in str(primary_error)):
            raise
        if backup_path.exists():
            try:
                backup_manifest = _decrypt_manifest_file(backup_path, master_key)
                _verify_index_state(vault_dir, master_key, int(backup_manifest.get("generation", 0)), backup_path.read_bytes())
                return backup_manifest, True
            except Exception:
                pass
        raise CryptoraError(
            "Der Tresor-Index konnte nicht authentifiziert werden. Cryptora hat keine Dateien gelöscht. "
            "Lege zuerst eine Kopie des gesamten Cryptora-Ordners an."
        ) from primary_error


def collect_folder(source: Path) -> tuple[list[tuple[Path, str]], list[str]]:
    files: list[tuple[Path, str]] = []
    directories: list[str] = []
    if _is_link_like(source) or not source.is_dir():
        raise CryptoraError("Der ausgewählte Ordner ist kein reguläres Verzeichnis. Der Import wurde abgebrochen.")
    for current, dirnames, filenames in os.walk(source, topdown=True, followlinks=False):
        current_path = Path(current)
        if _is_link_like(current_path):
            raise CryptoraError("Der Ordnerpfad enthält einen Link oder Reparse-Point. Der Import wurde abgebrochen.")
        # Check before os.walk can descend into any directory. On Windows this
        # includes NTFS junctions even on Python 3.11.
        safe_dirs: list[str] = []
        for dirname in sorted(dirnames, key=str.casefold):
            child = current_path / dirname
            if _is_link_like(child) or not child.is_dir():
                raise CryptoraError("Der Ordner enthält einen symbolischen Link, eine Junction oder einen Reparse-Point. Der Import wurde abgebrochen.")
            safe_dirs.append(dirname)
            directories.append(child.relative_to(source).as_posix())
        dirnames[:] = safe_dirs
        for filename in sorted(filenames, key=str.casefold):
            file_path = current_path / filename
            if _is_link_like(file_path):
                raise CryptoraError("Der Ordner enthält eine verknüpfte Datei oder einen Reparse-Point. Der Import wurde abgebrochen.")
            if ":" in file_path.name:
                raise CryptoraError("NTFS-Datenströme werden nicht importiert.")
            if not file_path.is_file():
                raise CryptoraError("Der Ordner enthält einen nicht unterstützten Dateityp.")
            rel = file_path.relative_to(source).as_posix()
            files.append((file_path, rel))
    return files, directories


def _safe_relative_path(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise CryptoraError("Der Tresor enthält einen ungültigen Dateipfad.")
    if "\\" in value or ":" in value:
        raise CryptoraError("Der Tresor enthält einen ungültigen Dateipfad.")
    return path


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _remove_originals_after_commit(
    records: list[tuple[Path, tuple[int, int, int], str]], folders: list[Path], source_root: Path | None = None
) -> tuple[int, int]:
    removed = 0
    kept = 0
    for path, expected_stat, expected_hash in records:
        try:
            # Recheck the leaf and every ancestor immediately before unlinking.
            # This prevents a swapped-in junction/reparse component from redirecting
            # the deletion outside the selected source tree.
            if (not path.exists() or _is_link_like(path) or
                    has_reparse_component(path, Path(path.anchor)) or
                    (source_root is not None and not _is_within(path, source_root)) or
                    stat_signature(path) != expected_stat):
                kept += 1
                continue
            # Re-hash immediately before unlinking. If a file changed after it was
            # encrypted, the original is kept even though the encrypted snapshot exists.
            current_hash = _sha256_file(path)
            if (stat_signature(path) != expected_stat or _is_link_like(path) or
                    has_reparse_component(path, Path(path.anchor)) or
                    (source_root is not None and not _is_within(path, source_root)) or
                    not hmac.compare_digest(current_hash, expected_hash)):
                kept += 1
                continue
            path.unlink()
            removed += 1
        except OSError:
            kept += 1
    for folder in sorted(folders, key=lambda p: len(p.parts), reverse=True):
        try:
            folder.rmdir()  # only removes if empty; never recursively deletes unexpected contents
        except OSError:
            pass
    return removed, kept


def import_path(source: Path, vault_dir: Path, master_key: bytes, manifest: dict[str, Any], move_originals: bool) -> str:
    source = source.expanduser().absolute()
    _assert_regular_source(source, vault_dir)
    source = source.resolve(strict=True)
    object_dir = vault_dir / "objects"
    object_dir.mkdir(parents=True, exist_ok=True)
    created_objects: list[Path] = []
    source_records: list[tuple[Path, tuple[int, int, int], str]] = []
    parent_folders: list[Path] = []

    if source.is_file():
        sources = [(source, source.name)]
        directories: list[str] = []
        kind = "file"
    else:
        sources, directories = collect_folder(source)
        kind = "folder"
        # Use the already-validated relative directory list. rglob() can traverse
        # platform-specific reparse points before a later filter sees them.
        parent_folders = [source / relative for relative in directories] + [source]
        # Include the directory tree in the preflight; reject a newly added file before moving anything.

    encrypted_entries: list[dict[str, Any]] = []
    item_id: str | None = None
    committed = False
    try:
        for original, relative_name in sources:
            object_id = uuid.uuid4().hex
            final_path = object_dir / f"{object_id}.cryo"
            temp_path = object_dir / f".{object_id}.tmp"
            info = encrypt_file(original, temp_path, master_key, object_id=object_id)
            verify_encrypted_file(temp_path, master_key, info["sha256"], object_id=object_id)
            os.replace(temp_path, final_path)
            _fsync_directory(object_dir)
            created_objects.append(final_path)
            source_records.append((original, info["source_signature"], info["sha256"]))
            encrypted_entries.append({
                "object_id": object_id,
                "relative_path": relative_name,
                "size": info["size"],
                "sha256": info["sha256"],
            })

        if kind == "folder":
            # Abort the move if the folder contents changed while being encrypted.
            current_files, current_dirs = collect_folder(source)
            current_map = {str(p): stat_signature(p) for p, _ in current_files}
            old_map = {str(p): sig for p, sig, _digest in source_records}
            if current_map != old_map or set(current_dirs) != set(directories):
                raise SourceChangedError("Der Ordnerinhalt hat sich während des Imports geändert. Originale bleiben erhalten.")

        item_id = uuid.uuid4().hex
        item = {
            "id": item_id,
            "name": source.name or "Ohne Namen",
            "kind": kind,
            "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "files": encrypted_entries,
            "directories": directories,
        }
        manifest["items"].append(item)
        try:
            save_manifest(vault_dir, master_key, manifest)
        except Exception:
            manifest["items"].remove(item)
            raise
        committed = True

        if move_originals:
            removed, kept = _remove_originals_after_commit(source_records, parent_folders, source_root=source if kind == "folder" else source.parent)
            if kind == "file":
                return f"{source.name}: sicher verschlüsselt; Original {'entfernt' if removed else 'nicht entfernt'}."
            return f"{source.name}: sicher verschlüsselt; {removed} Originaldatei(en) entfernt, {kept} behalten."
        return f"{source.name}: verschlüsselt importiert; Originale wurden beibehalten."
    except Exception:
        # Only remove files that were not yet committed in the manifest.
        # Once the manifest is saved, the encrypted vault copy is the committed copy.
        if not committed:
            for path in created_objects:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
        raise


def validate_vault_path_addition(
    existing_files: set[str], existing_dirs: set[str], new_files: list[str], new_dirs: list[str]
) -> None:
    """Reject path collisions using Windows' case-insensitive path semantics."""
    normalized_files = {_safe_relative_path(x).as_posix().casefold() for x in existing_files if x}
    normalized_dirs = {_safe_relative_path(x).as_posix().casefold() for x in existing_dirs if x}
    normalized_new_files = [_safe_relative_path(x).as_posix().casefold() for x in new_files]
    normalized_new_dirs = [_safe_relative_path(x).as_posix().casefold() for x in new_dirs]
    proposed = normalized_new_files + normalized_new_dirs
    if len(proposed) != len(set(proposed)):
        raise CryptoraError("Der Eintrag enthält doppelte Namen oder Pfade (Windows unterscheidet Groß-/Kleinschreibung nicht).")
    all_files = normalized_files | set(normalized_new_files)
    occupied_existing = normalized_files | normalized_dirs
    all_paths = occupied_existing | set(normalized_new_files) | set(normalized_new_dirs)
    for path in normalized_new_files + normalized_new_dirs:
        if path in occupied_existing:
            raise CryptoraError(f"Im Zielordner gibt es bereits einen Eintrag mit diesem Namen: {path}")
        parts = PurePosixPath(path).parts
        for index in range(1, len(parts)):
            ancestor = "/".join(parts[:index])
            if ancestor in all_files:
                raise CryptoraError(f"Eine vorhandene Datei blockiert den Zielpfad: {ancestor}")
    for file_path in normalized_new_files:
        prefix = file_path + "/"
        if any(value.startswith(prefix) for value in all_paths - {file_path}):
            raise CryptoraError(f"Der Dateiname würde einen bereits vorhandenen Unterordner blockieren: {file_path}")


def merge_root_item_into_folder(
    manifest: dict[str, Any], source_item_id: str, target_item_id: str, target_prefix: str = ""
) -> None:
    """Move a newly imported top-level item into a Cryptora folder, without re-encrypting objects."""
    items = manifest.get("items", [])
    source_item = next((x for x in items if str(x.get("id")) == source_item_id), None)
    target_item = next((x for x in items if str(x.get("id")) == target_item_id), None)
    if source_item is None or target_item is None or source_item is target_item:
        raise CryptoraError("Der Zielordner oder der Import-Eintrag ist nicht mehr vorhanden.")
    if target_item.get("kind") != "folder":
        raise CryptoraError("Dateien können nur in einen Cryptora-Ordner eingefügt werden.")

    prefix = target_prefix.strip("/")
    if prefix:
        _safe_relative_path(prefix)
    existing_dirs = {str(x) for x in target_item.get("directories", [])}
    existing_files = {str(x.get("relative_path", "")) for x in target_item.get("files", [])}
    new_dirs: list[str] = []
    new_files: list[tuple[dict[str, Any], str]] = []

    def join(*parts: str) -> str:
        return "/".join(x.strip("/") for x in parts if x.strip("/"))

    if source_item.get("kind") == "file":
        files = source_item.get("files", [])
        if len(files) != 1:
            raise CryptoraError("Der importierte Datei-Eintrag ist ungültig.")
        new_files.append((files[0], join(prefix, str(source_item.get("name", "Datei")))))
    elif source_item.get("kind") == "folder":
        root_name = str(source_item.get("name", "Ordner"))
        root_path = join(prefix, root_name)
        new_dirs.append(root_path)
        for directory in source_item.get("directories", []):
            value = str(directory)
            _safe_relative_path(value)
            new_dirs.append(join(root_path, value))
        for entry in source_item.get("files", []):
            value = str(entry.get("relative_path", ""))
            _safe_relative_path(value)
            new_files.append((entry, join(root_path, value)))
    else:
        raise CryptoraError("Dieser Eintragstyp kann nicht in einen Ordner verschoben werden.")

    validate_vault_path_addition(
        existing_files, existing_dirs,
        [value for _entry, value in new_files], new_dirs,
    )

    target_item.setdefault("directories", []).extend(new_dirs)
    for entry, new_path in new_files:
        entry["relative_path"] = new_path
        target_item.setdefault("files", []).append(entry)
    items.remove(source_item)


def replace_encrypted_entry_in_vault(
    vault_dir: Path, master_key: bytes, manifest: dict[str, Any], entry: dict[str, Any], data: bytes
) -> None:
    """Commit edited bytes as a new ciphertext object before retiring the old object."""
    object_dir = vault_dir / "objects"
    object_dir.mkdir(parents=True, exist_ok=True)
    new_id = uuid.uuid4().hex
    final_path = object_dir / f"{new_id}.cryo"
    temp_path = object_dir / f".{new_id}.tmp"
    old_id = str(entry.get("object_id", ""))
    current_entry = None
    for current_item in manifest.get("items", []):
        for candidate in current_item.get("files", []):
            if candidate is entry or (old_id and str(candidate.get("object_id", "")) == old_id):
                current_entry = candidate
                break
        if current_entry is not None:
            break
    if current_entry is None:
        raise CryptoraError("Die Datei wurde zwischenzeitlich geändert oder entfernt. Bitte schließe den Editor und öffne die aktuelle Datei erneut. Es wurde nichts überschrieben.")
    info = encrypt_bytes_to_file(data, temp_path, master_key, object_id=new_id)
    verify_encrypted_file(temp_path, master_key, info["sha256"], object_id=new_id)
    os.replace(temp_path, final_path)
    _fsync_directory(object_dir)
    old_values = (current_entry.get("object_id"), current_entry.get("size"), current_entry.get("sha256"))
    try:
        current_entry["object_id"] = new_id
        current_entry["size"] = info["size"]
        current_entry["sha256"] = info["sha256"]
        save_manifest(vault_dir, master_key, manifest)
        # Keep a detached editor reference coherent if the manifest object was refreshed.
        if current_entry is not entry:
            entry.update(current_entry)
    except Exception:
        current_entry["object_id"], current_entry["size"], current_entry["sha256"] = old_values
        final_path.unlink(missing_ok=True)
        raise
    if re.fullmatch(r"[0-9a-f]{32}", old_id):
        try:
            (object_dir / f"{old_id}.cryo").unlink(missing_ok=True)
        except OSError:
            pass


def object_path(object_dir: Path, object_id: Any) -> Path:
    value = str(object_id)
    if not re.fullmatch(r"[0-9a-f]{32}", value):
        raise CryptoraError("Der Tresor enthält eine ungültige Objekt-ID.")
    return object_dir / f"{value}.cryo"


def restore_item(item: dict[str, Any], vault_dir: Path, master_key: bytes, destination_dir: Path) -> str:
    kind = item.get("kind")
    name = str(item.get("name") or "restored")
    object_dir = vault_dir / "objects"
    if kind == "file":
        if (destination_dir / name).exists():
            raise CryptoraError(f"{name} existiert im Zielordner bereits. Es wurde nichts überschrieben.")
        files = item.get("files", [])
        if len(files) != 1:
            raise CryptoraError("Der Dateieintrag im Tresor ist ungültig.")
        entry = files[0]
        target = destination_dir / name
        source = object_path(object_dir, entry.get("object_id"))
        if not source.is_file():
            raise CryptoraError("Eine verschlüsselte Datei fehlt im Tresor.")
        checked = verify_encrypted_file(source, master_key, str(entry.get("sha256")), object_id=str(entry.get("object_id")))
        if checked["size"] != int(entry.get("size", -1)):
            raise CryptoraError("Die Größenprüfung der verschlüsselten Datei ist fehlgeschlagen.")
        decrypt_file_to_path(source, target, master_key, object_id=str(entry.get("object_id")))
        return f"{name} wurde wiederhergestellt."

    if kind != "folder":
        raise CryptoraError("Unbekannter Tresor-Eintrag.")
    files_to_restore: list[tuple[dict[str, Any], PurePosixPath, Path]] = []
    for entry in item.get("files", []):
        rel = _safe_relative_path(str(entry.get("relative_path", "")))
        source = object_path(object_dir, entry.get("object_id"))
        if not source.is_file():
            raise CryptoraError(f"Eine verschlüsselte Datei fehlt: {rel.name}")
        checked = verify_encrypted_file(source, master_key, str(entry.get("sha256")), object_id=str(entry.get("object_id")))
        if checked["size"] != int(entry.get("size", -1)):
            raise CryptoraError(f"Die Größenprüfung ist fehlgeschlagen: {rel.name}")
        files_to_restore.append((entry, rel, source))
    safe_directories = [_safe_relative_path(str(directory)) for directory in item.get("directories", [])]

    base = name
    root = destination_dir / base
    counter = 2
    while root.exists():
        root = destination_dir / f"{base} ({counter})"
        counter += 1
    root.mkdir()
    try:
        for rel in safe_directories:
            target_dir = root.joinpath(*rel.parts)
            target_dir.mkdir(parents=True, exist_ok=True)
        for entry, rel, source in files_to_restore:
            target = root.joinpath(*rel.parts)
            try:
                target.resolve().relative_to(root.resolve())
            except ValueError as exc:
                raise CryptoraError("Ungültiger Wiederherstellungspfad.") from exc
            target.parent.mkdir(parents=True, exist_ok=True)
            decrypt_file_to_path(source, target, master_key, object_id=str(entry.get("object_id")))
        return f"Ordner {root.name} wurde wiederhergestellt."
    except Exception:
        # Only this newly created destination tree is rolled back.
        try:
            shutil.rmtree(root)
        except OSError:
            pass
        raise


def create_encrypted_revision_backup(
    vault_dir: Path,
    master_key: bytes,
    manifest: dict[str, Any],
    item: dict[str, Any],
    entry: dict[str, Any],
    plaintext: bytes,
    suffix: str = "VorBearbeitung",
) -> str:
    """Store a recoverable encrypted pre-edit revision as a sibling vault item."""
    current_item = next((x for x in manifest.get("items", []) if x.get("id") == item.get("id")), None)
    if current_item is None:
        raise CryptoraError("Die Quelldatei ist nicht mehr im aktuellen Tresorindex vorhanden.")
    original_name = str(item.get("name") or Path(str(entry.get("relative_path", "Datei"))).name)
    source_rel = str(entry.get("relative_path", original_name))
    source_path = PurePosixPath(source_rel)
    base_name = f"{source_path.stem} ({suffix} {datetime.now().strftime('%Y%m%d-%H%M%S')}){source_path.suffix}"
    object_id = uuid.uuid4().hex
    object_dir = vault_dir / "objects"
    object_dir.mkdir(parents=True, exist_ok=True)
    final_path = object_dir / f"{object_id}.cryo"
    temp_path = object_dir / f".{object_id}.tmp"
    info = encrypt_bytes_to_file(plaintext, temp_path, master_key, object_id=object_id)
    verify_encrypted_file(temp_path, master_key, info["sha256"], object_id=object_id)
    os.replace(temp_path, final_path)
    _fsync_directory(object_dir)
    backup_entry = {
        "object_id": object_id,
        "relative_path": (source_path.parent / base_name).as_posix() if current_item.get("kind") == "folder" else base_name,
        "size": info["size"],
        "sha256": info["sha256"],
    }
    backup_item = None
    try:
        if current_item.get("kind") == "folder":
            existing = {str(x.get("relative_path", "")).casefold() for x in current_item.get("files", [])}
            if backup_entry["relative_path"].casefold() in existing:
                raise CryptoraError("Ein Versionsbackup mit diesem Namen existiert bereits.")
            current_item.setdefault("files", []).append(backup_entry)
        else:
            backup_item = {
                "id": uuid.uuid4().hex,
                "name": base_name,
                "kind": "file",
                "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                "files": [backup_entry],
                "directories": [],
            }
            manifest.setdefault("items", []).append(backup_item)
        save_manifest(vault_dir, master_key, manifest)
        return backup_entry["relative_path"]
    except Exception:
        if backup_item is not None:
            manifest.get("items", []).remove(backup_item)
        else:
            try:
                current_item.get("files", []).remove(backup_entry)
            except ValueError:
                pass
        final_path.unlink(missing_ok=True)
        raise


def valid_windows_entry_name(name: str) -> bool:
    if not name or len(name) > 120 or name.strip(" .") != name:
        return False
    if any(ch in name for ch in '\\/:*?"<>|' ) or any(ord(ch) < 32 for ch in name):
        return False
    stem = name.split(".", 1)[0].casefold()
    reserved = {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}
    return stem not in reserved


def validate_office_archive(data: bytes, max_total_uncompressed: int = 128 * 1024 * 1024) -> None:
    """Bound Office ZIP expansion before passing the archive to a document library."""
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
            entries = archive.infolist()
            if not entries or len(entries) > 10_000:
                raise CryptoraError("Das Office-Dokument enthält eine nicht unterstützte Anzahl von ZIP-Einträgen.")
            total = 0
            for info in entries:
                if info.file_size < 0 or info.file_size > 128 * 1024 * 1024:
                    raise CryptoraError("Ein Office-Dokumentbestandteil ist für die Vorschau zu groß.")
                total += info.file_size
                if total > max_total_uncompressed:
                    raise CryptoraError("Das Office-Dokument würde für die Vorschau zu viel Speicher entpacken.")
                if info.compress_size > 0 and info.file_size > 8 * 1024 * 1024 and info.file_size / info.compress_size > 500:
                    raise CryptoraError("Das Office-Dokument enthält eine ungewöhnlich stark komprimierte Datei und wird vorsichtshalber nicht geöffnet.")
    except zipfile.BadZipFile as exc:
        raise CryptoraError("Die Office-Datei ist kein gültiges ZIP-Dokument oder ist beschädigt.") from exc


def extract_pptx_slides(data: bytes) -> list[dict[str, Any]]:
    """Extract slide text and rasterized pictures in a child process without the vault key."""
    result = run_parser_worker("pptx_extract", data, timeout=60)
    slides: list[dict[str, Any]] = []
    for slide in result.get("slides", []):
        images: list[bytes] = []
        for encoded in slide.get("images", []):
            try:
                images.append(base64.b64decode(encoded, validate=True))
            except Exception:
                continue
        slides.append({"number": int(slide.get("number", len(slides) + 1)),
                       "images": images, "text": str(slide.get("text", ""))})
    return slides


def simpledialog_name(parent: tk.Widget, initial: str = "") -> str | None:
    """Small themed name prompt used for virtual Cryptora folders and renaming."""
    from tkinter import simpledialog
    return simpledialog.askstring(APP_NAME, "Name:", initialvalue=initial, parent=parent)


class CryptoraApp(RootWindow):
    DARK = {
        "bg": "#101318", "panel": "#191E26", "panel2": "#202733", "border": "#303946",
        "text": "#E9EDF2", "muted": "#98A3B2", "accent": "#E6A15A", "accent_hover": "#F0B879",
        "danger": "#D96C6C", "warning": "#E6A15A", "input": "#0D1117", "tree_sel": "#3B4655",
    }

    def __init__(self) -> None:
        # Must be set before the first native window is created, otherwise Windows
        # may group the window under the generic python/pythonw taskbar identity.
        set_windows_app_user_model_id()
        set_language(load_language())
        self.language = get_language()
        self._icon_path = application_icon_path()
        self._logo_photos: dict[int, Any] = {}
        super().__init__()
        self.title(f"{APP_NAME} {APP_DISPLAY_VERSION} · Local Encrypted Vault")
        self._apply_window_icon(self)
        self.geometry("1280x800")
        self.minsize(900, 600)
        self.configure(bg=self.DARK["bg"])
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.data_root = app_data_dir()
        self.data_root.mkdir(parents=True, exist_ok=True)
        self.vault_dir = self.data_root / "vault"
        cleanup_pending_plaintext()
        self.master_key: bytes | None = None
        self.config_data: dict[str, Any] | None = None
        self.manifest: dict[str, Any] = {"version": 1, "items": []}
        self.failed_attempts = 0
        self.busy = False
        self.last_activity = time.monotonic()
        self._last_tab_press: float | None = None
        self._quick_lock_active = False
        self._screen_kind = "start"
        self._recovery_key_acknowledged = False
        self._auto_lock_warning_shown = False
        self._auto_lock_in_progress = False
        self._parser_trust_warning_shown = False
        self._clipboard_secret: str | None = None
        self._quick_lock_bindtag = "CryptoraQuickLock"
        self.bind_class(self._quick_lock_bindtag, "<KeyPress-Tab>", self._on_tab_hotkey, add="+")
        self.main_tree: ttk.Treeview | None = None  # left folder navigation tree
        self.file_tree: ttk.Treeview | None = None  # central file/folder list
        self.tree_nodes: dict[str, dict[str, Any]] = {}
        self.current_folder_ref: tuple[str, str] | None = None
        self._building_trees = False
        self.detail_window: tk.Toplevel | None = None
        self.search_var = tk.StringVar(value="")
        self.path_var = tk.StringVar(value="Cryptora:\\")
        self._search_trace_id: str | None = None
        self.search_entry: tk.Entry | None = None
        self._search_clear_button: tk.Button | None = None
        self.sort_var = tk.StringVar(value=tr("Name"))
        self.viewer_windows: set[tk.Toplevel] = set()
        self.editor_closers: dict[tk.Toplevel, Any] = {}
        self.status_var = tk.StringVar(value=tr("Bereit"))
        self._setup_styles()
        self.bind_all("<Key>", self._activity, add="+")
        self.bind_all("<Button>", self._activity, add="+")
        self.bind_all("<MouseWheel>", self._activity, add="+")
        self.bind_all("<Button-4>", self._activity, add="+")
        self.bind_all("<Button-5>", self._activity, add="+")
        self.bind_all("<Map>", self._on_widget_map, add="+")
        self.after(5000, self._check_auto_lock)
        self.show_start_screen()

    def _set_capture_exclusion(self, enabled: bool, window: tk.Misc | None = None) -> bool:
        """Best-effort Windows screenshot exclusion for recovery-key screens (Windows 10 2004+)."""
        if os.name != "nt":
            return False
        target = window or self
        try:
            hwnd = int(target.winfo_id())
            affinity = 0x11 if enabled else 0  # WDA_EXCLUDEFROMCAPTURE / WDA_NONE
            return bool(ctypes.windll.user32.SetWindowDisplayAffinity(hwnd, affinity))
        except (AttributeError, OSError, TypeError, tk.TclError):
            return False

    def _apply_window_icon(self, window: tk.Misc) -> None:
        """Apply the Cryptora ICO to the main window and every dialog/viewer."""
        applied = False
        try:
            if self._icon_path.is_file():
                # Explicit default and per-window assignment cover the root and
                # independently-created Toplevel windows on Windows.
                window.iconbitmap(default=str(self._icon_path))
                window.iconbitmap(str(self._icon_path))
                applied = True
        except (tk.TclError, OSError, AttributeError):
            pass
        if not applied:
            # Pillow/Tk PNG fallback for platforms that do not accept ICO paths.
            photo = self._logo_photo(48)
            if photo is not None:
                try:
                    window.iconphoto(True, photo)
                except (tk.TclError, OSError, AttributeError):
                    pass

    def _logo_photo(self, size: int) -> Any | None:
        """Load the provided multi-resolution ICO into a Tk image for visible branding."""
        if size in self._logo_photos:
            return self._logo_photos[size]
        if Image is None or ImageTk is None or not self._icon_path.is_file():
            return None
        try:
            with Image.open(self._icon_path) as source:
                image = source.convert("RGBA")
                image.thumbnail((size, size), Image.Resampling.LANCZOS)
                photo = ImageTk.PhotoImage(image)
            self._logo_photos[size] = photo
            return photo
        except Exception:
            return None

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        c = self.DARK
        style.configure("Treeview", background=c["panel"], foreground=c["text"], fieldbackground=c["panel"],
                        rowheight=34, bordercolor=c["border"], font=("Segoe UI", 10))
        style.configure("Treeview.Heading", background=c["panel2"], foreground=c["muted"],
                        relief="flat", font=("Segoe UI Semibold", 9))
        style.map("Treeview", background=[("selected", c["tree_sel"])], foreground=[("selected", c["text"])])
        style.configure("TCombobox", fieldbackground=c["input"], background=c["panel2"], foreground=c["text"],
                        arrowcolor=c["text"], bordercolor=c["border"])
        style.map("TCombobox", fieldbackground=[("readonly", c["input"])],
                  foreground=[("readonly", c["text"])], selectbackground=[("readonly", c["input"])],
                  selectforeground=[("readonly", c["text"])])

    def _activity(self, _event: Any = None) -> None:
        self.last_activity = time.monotonic()
        self._auto_lock_warning_shown = False

    def _on_tab_hotkey(self, event: Any) -> str | None:
        """TAB is a vault shortcut only on the main/quick-lock surfaces, never in forms."""
        widget = getattr(event, "widget", None)
        if getattr(widget, "_cryptora_code_editor", False):
            return None
        if self._screen_kind not in {"main", "quick_lock"}:
            return None
        try:
            # Do not steal normal keyboard navigation from forms or modal dialogs.
            if widget is not None and widget.winfo_toplevel() is not self:
                return None
            widget_class = widget.winfo_class() if widget is not None else ""
            if widget_class in {"Entry", "TEntry", "Text", "Spinbox", "TCombobox", "Combobox", "Listbox"}:
                return None
        except tk.TclError:
            return None
        now = time.monotonic()
        if self._last_tab_press is not None and now - self._last_tab_press <= 0.65:
            self._last_tab_press = None
            self.on_close()
            return "break"
        self._last_tab_press = now
        if self.master_key is not None and not self.lock_now(show_message=False):
            self._last_tab_press = None
        return "break"

    def _on_widget_map(self, event: Any) -> None:
        """Apply the app icon and quick-lock binding to newly mapped dialog windows."""
        try:
            widget = event.widget
            if isinstance(widget, tk.Toplevel):
                self._apply_window_icon(widget)
            self._install_quick_lock_bindings(widget)
        except (tk.TclError, AttributeError):
            pass

    def _install_quick_lock_bindings(self, parent: tk.Widget | None = None) -> None:
        """Insert the hotkey bindtag before widget class bindings, preserving widget-level handlers."""
        root = parent or self
        try:
            tags = tuple(root.bindtags())
            if self._quick_lock_bindtag not in tags:
                root.bindtags((tags[0], self._quick_lock_bindtag, *tags[1:]))
            children = root.winfo_children()
        except tk.TclError:
            return
        for child in children:
            self._install_quick_lock_bindings(child)

    def _check_auto_lock(self) -> None:
        try:
            if self.master_key and not self.busy and self.config_data and self._screen_kind == "main":
                minutes = int(self.config_data.get("preferences", {}).get("auto_lock_minutes", 5))
                expired = minutes > 0 and time.monotonic() - self.last_activity >= minutes * 60
                if expired and not self._auto_lock_warning_shown:
                    self._auto_lock_in_progress = True
                    try:
                        locked = self.lock_now(show_message=True)
                    finally:
                        self._auto_lock_in_progress = False
                    if not locked:
                        # Wait for explicit activity (e.g. correcting an unsaved editor) before warning again.
                        self._auto_lock_warning_shown = True
        finally:
            if self.winfo_exists():
                self.after(5000, self._check_auto_lock)

    def clear_screen(self) -> None:
        for child in self.winfo_children():
            if child is not None:
                child.destroy()
        self.after_idle(self._install_quick_lock_bindings)

    def card(self, parent: tk.Widget, padx: int = 26, pady: int = 22) -> tk.Frame:
        frame = tk.Frame(parent, bg=self.DARK["panel"], highlightbackground=self.DARK["border"], highlightthickness=1)
        frame.pack(fill="both", expand=True, padx=padx, pady=pady)
        return frame

    def label(self, parent: tk.Widget, text: str, size: int = 10, color: str | None = None,
              bold: bool = False, **kwargs: Any) -> tk.Label:
        return tk.Label(parent, text=text, bg=self.DARK["panel"], fg=color or self.DARK["text"],
                        font=("Segoe UI Semibold" if bold else "Segoe UI", size), **kwargs)

    def button(self, parent: tk.Widget, text: str, command: Any, primary: bool = False, **kwargs: Any) -> tk.Button:
        c = self.DARK
        bg = c["accent"] if primary else c["panel2"]
        fg = "#161616" if primary else c["text"]
        return tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                         activebackground=c["accent_hover"] if primary else c["border"],
                         activeforeground=fg, relief="flat", bd=0, padx=16, pady=10,
                         font=("Segoe UI Semibold", 10), cursor="hand2", **kwargs)

    def entry(self, parent: tk.Widget, show: str | None = None, width: int = 42) -> tk.Entry:
        return tk.Entry(parent, width=width, show=show or "", bg=self.DARK["input"], fg=self.DARK["text"],
                        insertbackground=self.DARK["text"], relief="flat", bd=0,
                        highlightthickness=1, highlightbackground=self.DARK["border"],
                        highlightcolor=self.DARK["accent"], font=("Segoe UI", 11))

    def brand_header(self, parent: tk.Widget, subtitle: str = "LOCAL ENCRYPTED VAULT") -> None:
        head = tk.Frame(parent, bg=self.DARK["panel"])
        head.pack(fill="x", padx=30, pady=(28, 14))
        logo_photo = self._logo_photo(48)
        if logo_photo is not None:
            mark = tk.Label(head, image=logo_photo, bg=self.DARK["panel"])
            mark.image = logo_photo
        else:
            mark = tk.Label(head, text="C", bg=self.DARK["accent"], fg="#151515",
                            font=("Segoe UI Semibold", 18), width=2, height=1)
        mark.pack(side="left", padx=(0, 12))
        titlebox = tk.Frame(head, bg=self.DARK["panel"])
        titlebox.pack(side="left")
        tk.Label(titlebox, text="CRYPTORA", bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 17)).pack(anchor="w")
        tk.Label(titlebox, text=subtitle, bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(anchor="w")

    def show_start_screen(self) -> None:
        self._screen_kind = "start"
        try:
            self.config_data = load_config(self.vault_dir)
        except CryptoraError as exc:
            self.config_data = None
            self.render_profile_warning(str(exc))
            return
        self.failed_attempts = self._load_failed_attempts()
        if self.config_data is not None:
            prefs = self.config_data.get("preferences", {})
            if prefs.get("incognito_mode"):
                set_desktop_shortcut_hidden(True)
        if self.config_data is None and vault_material_exists(self.vault_dir):
            self.render_profile_warning(
                "Es sind noch verschlüsselte Tresordaten vorhanden, aber die zugehörige Konfiguration fehlt. "
                "Cryptora überschreibt diese Dateien nicht und kann sie ohne die passende Konfiguration nicht öffnen."
            )
        elif self.config_data is None:
            choice_file = self.data_root / "profile_choice.json"
            try:
                choice = json.loads(choice_file.read_text("utf-8")).get("mode")
            except (OSError, ValueError, TypeError):
                choice = None
            app_root = self.data_root.parent
            legacy_profiles = discover_legacy_profiles(app_root, self.data_root)
            if choice != "fresh":
                self.render_migration_choice(legacy_profiles)
            else:
                self.render_create_vault()
        elif self.failed_attempts >= 3:
            self.render_recovery()
        else:
            self.render_login()

    def render_migration_choice(self, profiles: list[Path]) -> None:
        """Ask once, before first setup, whether to start clean or copy an older vault."""
        self._screen_kind = "profile_choice"
        self.clear_screen()
        self.brand_header(self, "CRYPTORA 6.1 · ERSTEINRICHTUNG")
        box = self.card(self, padx=70, pady=28)
        self.label(box, "Wie möchtest du mit deinen bisherigen Cryptora-Daten umgehen?", 18, bold=True).pack(anchor="w", pady=(6, 12))
        intro = ("Es wurde mindestens ein älteres Datenprofil gefunden. Standardmäßig startet Cryptora 6.1 mit einem vollständig neuen, leeren Tresor und neuen Zugangsdaten. Alte Profile werden dabei nicht verändert oder gelöscht."
                 if profiles else "Cryptora 6.1 richtet einen eigenen Datenbereich ein. Du kannst einen leeren Tresor mit neuen Zugangsdaten erstellen oder später eine vorhandene verschlüsselte Sicherung wiederherstellen.")
        self.label(box, intro, 10, self.DARK["muted"], wraplength=760, justify="left").pack(anchor="w", pady=(0, 18))
        selected_profile = tk.StringVar(value=profiles[0].name if profiles else "")
        self.label(box, "Erkanntes älteres Profil", 9, bold=True).pack(anchor="w", pady=(0, 5))
        if profiles:
            profile_combo = ttk.Combobox(box, textvariable=selected_profile, values=[p.name for p in profiles],
                                         state="readonly", width=34)
            profile_combo.pack(anchor="w", ipady=5, pady=(0, 12))
        else:
            self.label(box, "Kein älteres Profil gefunden. Du kannst einen neuen Tresor einrichten oder eine separat verschlüsselte Sicherung wiederherstellen.",
                       9, self.DARK["muted"], wraplength=760, justify="left").pack(anchor="w", pady=(0, 12))
        self.label(box,
                   "NEU EINRICHTEN: keine alten Dateien, Passwörter, Generalschlüssel oder Einstellungen übernehmen. Du legst danach ein neues Passwort und einen neuen Generalschlüssel fest. Das ist die empfohlene Standardoption.",
                   9, self.DARK["text"], wraplength=760, justify="left").pack(anchor="w", pady=(3, 10))
        self.label(box,
                   "DATEN ÜBERNEHMEN: Cryptora kopiert die verschlüsselten Dateien in das neue V6.0-Profil. Das alte Profil bleibt unverändert als Rückfallebene bestehen. Du entsperrst die Kopie einmal mit dem bisherigen Passwort. Danach richtest du ein neues V6.0-Passwort und einen neuen Generalschlüssel ein.",
                   9, self.DARK["text"], wraplength=760, justify="left").pack(anchor="w", pady=(3, 18))

        def start_fresh() -> None:
            # Do not persist the choice until the new config is committed. If the
            # user closes the setup screen midway, the profile-choice screen returns.
            self.config_data = None
            self.render_create_vault()

        def migrate() -> None:
            if not profiles:
                messagebox.showinfo(APP_NAME, "Es wurde kein älteres Cryptora-Profil gefunden.", parent=self)
                return
            choice = selected_profile.get()
            source = next((item for item in profiles if item.name == choice), None)
            if source is None:
                messagebox.showwarning(APP_NAME, "Bitte wähle ein erkanntes Quellprofil aus.", parent=self)
                return
            if not messagebox.askyesno(APP_NAME,
                    f"Daten aus {source.name} nach Cryptora 6.1 kopieren?\n\n"
                    "Der Kopiervorgang verändert oder löscht das alte Profil nicht. Das bisherige Passwort wird nur einmal benötigt, um den vorhandenen Master-Key zu öffnen. Danach richtest du neue V6.0-Zugangsdaten ein.",
                    icon="warning", parent=self):
                return
            try:
                # Refuse damaged or incomplete profiles before copying them.
                source_config = load_config(source / "vault")
                if source_config is None or not vault_material_exists(source / "vault"):
                    raise ProfileMigrationError("Das ausgewählte Profil hat keine gültige Konfiguration oder keinen vollständigen Tresor.")
                result = migrate_profile_copy(source, self.data_root)
                self.config_data = load_config(self.vault_dir)
                if self.config_data is None:
                    raise ProfileMigrationError("Die übernommene Konfiguration konnte nach dem Kopieren nicht gelesen werden.")
                messagebox.showinfo(APP_NAME,
                    f"Datenübernahme abgeschlossen.\n\nQuelle: {source.name}\nZiel: V6.0\n\n"
                    "Das alte Profil wurde nicht verändert. Melde dich einmal mit deinem bisherigen Passwort an. Danach fordert Cryptora dich auf, ein neues Passwort und einen neuen Generalschlüssel festzulegen.",
                    parent=self)
                self.show_start_screen()
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Datenübernahme", exc, parent=self,
                                     safe_message="Die Datenübernahme konnte nicht abgeschlossen werden. Das alte Profil bleibt unverändert; das neue Zielprofil wurde zurückgerollt.")

        actions = tk.Frame(box, bg=self.DARK["panel"])
        actions.pack(fill="x", pady=(8, 0))
        self.button(actions, "Komplett neu einrichten", start_fresh, primary=True).pack(side="left", padx=(0, 10))
        migrate_button = self.button(actions, "Ausgewähltes Profil übernehmen", migrate, primary=False)
        migrate_button.pack(side="left", padx=(0, 10))
        if not profiles:
            migrate_button.configure(state="disabled")
        self.button(actions, "Verschlüsselte Sicherung wiederherstellen …",
                    self.restore_backup_from_first_run, primary=False).pack(side="left")

    def restore_backup_from_first_run(self) -> None:
        backup_name = filedialog.askopenfilename(
            parent=self, title="Cryptora-Sicherung auswählen",
            filetypes=[("Cryptora encrypted backup", "*.cryobak"), ("All files", "*.*")],
        )
        if not backup_name:
            return
        backup_password = simpledialog.askstring(
            APP_NAME, "Unabhängiges Backup-Passwort eingeben:", show="•", parent=self
        )
        if backup_password is None:
            return
        try:
            restore_encrypted_backup(Path(backup_name), backup_password, self.data_root)
            write_profile_choice(self.data_root, "restored")
            messagebox.showinfo(
                APP_NAME,
                "Die Sicherung wurde in das neue V6.0-Profil wiederhergestellt.\n\n"
                "Die Backup-Datei und das ältere Profil bleiben unverändert. Melde dich einmal mit dem bisherigen Tresor-Passwort an. Danach richtest du ein neues V6.0-Passwort und einen neuen Generalschlüssel ein.\n"
                "Das unabhängige Backup-Passwort wird nur zum Öffnen der Sicherung verwendet.",
                parent=self,
            )
            self.show_start_screen()
        except Exception as exc:
            self.show_safe_error(APP_NAME, "Backup wiederherstellen", exc, parent=self,
                                 safe_message="Die Sicherung konnte nicht wiederhergestellt werden. Das vorhandene Profil und die Backup-Datei wurden nicht überschrieben.")

    def render_profile_warning(self, reason: str) -> None:
        self._screen_kind = "profile_warning"
        self.clear_screen()
        self.brand_header(self, "DATENPROFIL GESCHÜTZT")
        box = self.card(self, padx=80, pady=35)
        self.label(box, "Tresor-Profil kann nicht geöffnet werden", 18, bold=True).pack(anchor="w", pady=(8, 12))
        self.label(box, reason, 10, self.DARK["danger"], wraplength=690, justify="left").pack(anchor="w")
        self.label(box, "Cryptora löscht oder überschreibt vorhandene Daten nicht automatisch. Ältere Versionsprofile bleiben bei einem normalen Update unangetastet.",
                   9, self.DARK["muted"], wraplength=690, justify="left").pack(anchor="w", pady=12)
        self.label(box, "Da die Zugangsdaten-Konfiguration fehlt oder beschädigt ist, kann Cryptora dein Passwort hier nicht sicher prüfen. Eine automatische Löschung wird deshalb nicht angeboten. Bitte schließe Cryptora und sichere den gesamten Cryptora-Appdatenordner, bevor du weitere Schritte unternimmst.",
                   9, self.DARK["muted"], wraplength=690, justify="left").pack(anchor="w", pady=(12, 14))
        self.button(box, "Cryptora schließen", self.destroy).pack(anchor="w")

    def _load_failed_attempts(self) -> int:
        path = self.data_root / "login_state.json"
        try:
            value = json.loads(path.read_text("utf-8"))
            return max(0, min(3, int(value.get("failed", 0))))
        except Exception:
            return 0

    def _save_failed_attempts(self) -> None:
        atomic_write(self.data_root / "login_state.json", json_bytes({"failed": self.failed_attempts}))

    def _clear_failed_attempts(self) -> None:
        self.failed_attempts = 0
        self._save_failed_attempts()

    def add_password_strength_meter(self, parent: tk.Widget, password_entry: tk.Entry) -> None:
        """Show a live four-segment, local password-strength estimate."""
        wrap = tk.Frame(parent, bg=self.DARK["panel"])
        wrap.pack(fill="x", anchor="w", pady=(6, 8))
        top = tk.Frame(wrap, bg=self.DARK["panel"])
        top.pack(fill="x")
        tk.Label(top, text=tr("Passwortstärke"), bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI Semibold", 8)).pack(side="left")
        value = tk.StringVar(value=tr("Noch kein Passwort"))
        value_label = tk.Label(top, textvariable=value, bg=self.DARK["panel"], fg=self.DARK["muted"],
                               font=("Segoe UI Semibold", 8))
        value_label.pack(side="right")
        bars = tk.Frame(wrap, bg=self.DARK["panel"])
        bars.pack(fill="x", pady=(5, 3))
        segments = []
        for index in range(4):
            segment = tk.Frame(bars, height=5, bg=self.DARK["border"])
            segment.pack(side="left", fill="x", expand=True, padx=(0 if index == 0 else 3, 0))
            segment.pack_propagate(False)
            segments.append(segment)
        hint = tk.Label(wrap, text=tr("Gib ein Passwort ein, um die Stärke zu sehen."),
                        bg=self.DARK["panel"], fg=self.DARK["muted"], justify="left",
                        font=("Segoe UI", 8), wraplength=560)
        hint.pack(anchor="w")
        tk.Label(wrap, text=tr("Nur eine lokale Einschätzung, keine Garantie."),
                 bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 7)).pack(anchor="w", pady=(2, 0))

        colors = ("#D96C6C", "#D99558", "#D8B85A", "#78B88A", "#54C59A")

        def refresh(_event: Any = None) -> None:
            score, label, explanation = password_strength(password_entry.get())
            value.set(tr(label))
            value_label.configure(fg=colors[score] if password_entry.get() else self.DARK["muted"])
            active = max(1, score) if password_entry.get() else 0
            for index, segment in enumerate(segments):
                segment.configure(bg=colors[score] if index < active else self.DARK["border"])
            hint.configure(text=tr(explanation))

        password_entry.bind("<KeyRelease>", refresh, add="+")
        password_entry.bind("<<Paste>>", lambda _e: self.after_idle(refresh), add="+")
        password_entry.bind("<FocusOut>", refresh, add="+")
        refresh()

    def render_create_vault(self) -> None:
        self._screen_kind = "create_vault"
        self.clear_screen()
        self.brand_header(self)
        box = self.card(self, padx=100, pady=28)
        self.label(box, "Deinen lokalen Tresor erstellen", 19, bold=True).pack(anchor="w", pady=(4, 6))
        self.label(box, "Alles bleibt auf diesem PC. Cryptora 0.5.0 verwendet ein vollständig separates Datenprofil. Daten, Passwörter und Generalschlüssel aus früheren Versionen werden nicht übernommen. Richte hier ein neues Passwort und einen neuen Generalschlüssel ein.", 10, self.DARK["muted"], wraplength=690, justify="left").pack(anchor="w", pady=(0, 20))
        self.label(box, "Neues Passwort · mindestens 10 Zeichen", 10, bold=True).pack(anchor="w", pady=(0, 6))
        password = self.entry(box, show="•")
        password.pack(anchor="w", ipady=10)
        self.add_password_strength_meter(box, password)
        self.label(box, "Passwort wiederholen", 10, bold=True).pack(anchor="w", pady=(10, 6))
        confirm = self.entry(box, show="•")
        confirm.pack(anchor="w", ipady=10)
        self.label(box, "Wichtig: Ohne Passwort oder Generalschlüssel gibt es keine technische Hintertür.",
                   9, self.DARK["accent"], wraplength=690, justify="left").pack(anchor="w", pady=(20, 10))
        self.label(box, "Tastenkürzel: TAB sperrt Cryptora sofort · TAB TAB schließt Cryptora. Im Code-Editor fügt TAB weiterhin Einrückungen ein.",
                   9, self.DARK["muted"], wraplength=690, justify="left").pack(anchor="w", pady=(0, 10))

        def create() -> None:
            first, second = password.get(), confirm.get()
            try:
                validate_new_password(first, second)
            except CryptoraError as exc:
                messagebox.showwarning(APP_NAME, str(exc), parent=self)
                return
            if vault_material_exists(self.vault_dir):
                self.show_start_screen()
                messagebox.showwarning(APP_NAME, "Es wurden bereits Tresordaten gefunden. Cryptora erstellt keinen neuen Tresor über vorhandene Dateien.", parent=self)
                return
            try:
                master = secrets.token_bytes(32)
                recovery_raw, recovery_display = new_recovery_key()
                new_config = {
                    "version": 1,
                    "password_wrapper": create_wrapper(normalized_password_bytes(first), master, WRAP_PASSWORD_AAD),
                    "recovery_wrapper": create_wrapper(recovery_raw, master, WRAP_RECOVERY_AAD),
                    "preferences": {"move_originals": False, "auto_lock_minutes": 5, "incognito_mode": False, "language": get_language()},
                }
                # Commit an authenticated empty index first; only then publish its key wrappers.
                try:
                    save_manifest(self.vault_dir, master, {"version": 1, "items": []})
                    save_config(self.vault_dir, new_config)
                except Exception:
                    for filename in ("config.json", "index.enc", "index.enc.bak"):
                        try:
                            (self.vault_dir / filename).unlink(missing_ok=True)
                        except OSError:
                            pass
                    raise
                self.config_data = new_config
                self.master_key = master
                self._clear_failed_attempts()
                self._show_first_recovery_key(recovery_display)
            except Exception as exc:
                self.config_data = None
                self.master_key = None
                self.show_safe_error(APP_NAME, "Tresorerstellung", exc, parent=self)

        self.button(box, "Tresor erstellen", create, primary=True).pack(anchor="w", pady=(18, 8))
        password.focus_set()
        password.bind("<Return>", lambda _e: confirm.focus_set())
        confirm.bind("<Return>", lambda _e: create())

    def _show_first_recovery_key(self, recovery_display: str) -> None:
        self._screen_kind = "recovery_key"
        self._recovery_key_acknowledged = False
        self.clear_screen()
        self.brand_header(self, "EINMALIGER GENERALSCHLÜSSEL")
        box = self.card(self, padx=80, pady=30)
        self.label(box, "Generalschlüssel sicher aufbewahren", 19, bold=True).pack(anchor="w", pady=(4, 10))
        self.label(box, "Dieser Schlüssel ist dein Reset-Weg, wenn du dein Passwort dreimal falsch eingibst. Speichere ihn außerhalb dieses PCs, zum Beispiel auf Papier oder in einem Passwortmanager.",
                   10, self.DARK["muted"], wraplength=720, justify="left").pack(anchor="w", pady=(0, 18))
        keybox = tk.Text(box, height=3, wrap="word", bg=self.DARK["input"], fg=self.DARK["accent"],
                         insertbackground=self.DARK["text"], relief="flat", font=("Consolas", 13), padx=12, pady=12)
        keybox.pack(fill="x")
        keybox.insert("1.0", recovery_display)
        keybox.configure(state="disabled")
        def copy_key() -> None:
            self._copy_secret_to_clipboard(recovery_display, self)
            messagebox.showinfo(APP_NAME, "Generalschlüssel wurde kopiert. Cryptora versucht, die Zwischenablage nach 60 Sekunden zu leeren. Windows-Zwischenablageverlauf (Win+V) und Cloud-Synchronisation können Kopien dennoch behalten.", parent=self)
        self.button(box, "Generalschlüssel kopieren", copy_key).pack(anchor="w", pady=(12, 16))
        self.label(box, "Cryptora zeigt diesen Schlüssel später nicht erneut an. Verlierst du ihn und dein Passwort, sind die Daten nicht wiederherstellbar.",
                   9, self.DARK["danger"], wraplength=720, justify="left").pack(anchor="w", pady=(0, 14))
        def acknowledge_recovery_key() -> None:
            self._recovery_key_acknowledged = True
            self._set_capture_exclusion(False)
            self.enter_vault()
        self.button(box, "Ich habe den Generalschlüssel sicher gespeichert", acknowledge_recovery_key, primary=True).pack(anchor="w")
        self.after_idle(lambda: self._set_capture_exclusion(True))

    def render_migration_rekey(self) -> None:
        """After migration unlock, replace the copied credential wrappers before opening the vault."""
        self._screen_kind = "migration_rekey"
        self.clear_screen()
        self.brand_header(self, "CRYPTORA 6.1 · NEUE ZUGANGSDATEN")
        box = self.card(self, padx=100, pady=34)
        self.label(box, "Neues Passwort für Cryptora 6.1", 19, bold=True).pack(anchor="w", pady=(4, 8))
        self.label(box,
                   "Das alte Passwort hat die vorhandenen verschlüsselten Daten geöffnet. Es wird nicht in Cryptora 6.1 übernommen. Lege jetzt ein neues Passwort fest; anschließend wird auch ein neuer Generalschlüssel erstellt.",
                   10, self.DARK["muted"], wraplength=720, justify="left").pack(anchor="w", pady=(0, 18))
        self.label(box, "Neues Passwort · mindestens 10 Zeichen", 10, bold=True).pack(anchor="w", pady=(0, 6))
        first = self.entry(box, show="•")
        first.pack(anchor="w", ipady=10)
        self.add_password_strength_meter(box, first)
        self.label(box, "Passwort wiederholen", 10, bold=True).pack(anchor="w", pady=(10, 6))
        second = self.entry(box, show="•")
        second.pack(anchor="w", ipady=10)

        def continue_setup() -> None:
            try:
                validate_new_password(first.get(), second.get())
                old_digest = getattr(self, "_migration_old_password_digest", None)
                if old_digest is not None:
                    new_digest = hashlib.sha256(normalized_password_bytes(first.get())).digest()
                    if hmac.compare_digest(old_digest, new_digest):
                        raise CryptoraError("Das neue V6.0-Passwort muss sich vom bisherigen Passwort unterscheiden.")
                raw_recovery, display_recovery = new_recovery_key()
                new_config = dict(self.config_data or {})
                prefs = dict(new_config.get("preferences", {}))
                prefs["language"] = get_language()
                new_config["preferences"] = prefs
                new_config["password_wrapper"] = create_wrapper(normalized_password_bytes(first.get()), self.master_key, WRAP_PASSWORD_AAD)
                new_config["recovery_wrapper"] = create_wrapper(raw_recovery, self.master_key, WRAP_RECOVERY_AAD)
                new_config["migration_rekey_required"] = False
                self.render_migration_recovery_key(display_recovery, new_config)
            except CryptoraError as exc:
                messagebox.showwarning(APP_NAME, str(exc), parent=self)
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Neue Zugangsdaten", exc, parent=self)

        self.button(box, "Neues Passwort festlegen", continue_setup, primary=True).pack(anchor="w", pady=(18, 0))
        second.bind("<Return>", lambda _e: continue_setup())
        first.focus_set()

    def render_migration_recovery_key(self, display_key: str, pending_config: dict[str, Any]) -> None:
        """Display new recovery key; commit both new wrappers only after explicit acknowledgement."""
        self._screen_kind = "recovery_key"
        self._recovery_key_acknowledged = False
        self.clear_screen()
        self.brand_header(self, "CRYPTORA 6.1 · NEUER GENERALSCHLÜSSEL")
        box = self.card(self, padx=70, pady=26)
        self.label(box, "Neuen Generalschlüssel jetzt sichern", 19, bold=True).pack(anchor="w", pady=(4, 8))
        self.label(box,
                   "Dieser Schlüssel gehört zu deinem neuen V6.0-Passwort. Er ersetzt den Schlüssel der übernommenen Version. Speichere ihn außerhalb des PCs an einem sicheren Ort. Er wird später nicht erneut angezeigt.",
                   10, self.DARK["muted"], wraplength=720, justify="left").pack(anchor="w", pady=(0, 14))
        key_box = tk.Text(box, height=3, wrap="word", bg=self.DARK["input"], fg=self.DARK["accent"],
                          relief="flat", font=("Consolas", 11), padx=10, pady=10)
        key_box.pack(fill="x")
        key_box.insert("1.0", display_key)
        key_box.configure(state="disabled")

        def copy_key() -> None:
            self._copy_secret_to_clipboard(display_key, self)
            messagebox.showinfo(APP_NAME,
                "Neuer Generalschlüssel kopiert. Cryptora versucht, die Zwischenablage nach 60 Sekunden zu leeren. Windows-Zwischenablageverlauf und Cloud-Synchronisation können Kopien dennoch behalten.",
                parent=self)
        self.button(box, "Generalschlüssel kopieren", copy_key).pack(anchor="w", pady=(10, 12))
        self.label(box, "Dein neues Passwort und dieser Generalschlüssel sind jetzt die Zugangsdaten für V6.0. Das alte Profil bleibt als unveränderte Rückfallebene erhalten.",
                   9, self.DARK["accent"], wraplength=720, justify="left").pack(anchor="w", pady=(0, 14))

        def commit_and_enter() -> None:
            try:
                save_config(self.vault_dir, pending_config)
                self.config_data = pending_config
                try:
                    migration_path = self.data_root / "profile_migration.json"
                    migration = json.loads(migration_path.read_text("utf-8")) if migration_path.exists() else {}
                    migration["credentials_rekeyed"] = True
                    atomic_write(migration_path, json_bytes(migration))
                except Exception:
                    # config.json is authoritative; this marker is informational only.
                    pass
                self._recovery_key_acknowledged = True
                self._set_capture_exclusion(False)
                self._clear_failed_attempts()
                self._migration_old_password_digest = None
                self.enter_vault()
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Neue Zugangsdaten speichern", exc, parent=self)

        self.button(box, "Ich habe den neuen Generalschlüssel sicher gespeichert", commit_and_enter, primary=True).pack(anchor="w")
        self.after_idle(lambda: self._set_capture_exclusion(True))

    def render_login(self, error_text: str | None = None) -> None:
        self._screen_kind = "login"
        self.clear_screen()
        self.brand_header(self)
        box = self.card(self, padx=120, pady=42)
        self.label(box, "Willkommen zurück", 20, bold=True).pack(anchor="w", pady=(4, 7))
        self.label(box, "Gib dein Cryptora-Passwort ein, um den Tresor zu entsperren.", 10, self.DARK["muted"]).pack(anchor="w", pady=(0, 20))
        self.label(box, "Passwort", 10, bold=True).pack(anchor="w", pady=(0, 6))
        password = self.entry(box, show="•")
        password.pack(anchor="w", ipady=10)
        attempts_left = max(0, 3 - self.failed_attempts)
        self.label(box, f"Verbleibende Versuche: {attempts_left} von 3", 9, self.DARK["muted"]).pack(anchor="w", pady=(10, 4))
        if error_text:
            self.label(box, error_text, 9, self.DARK["danger"]).pack(anchor="w", pady=(4, 0))

        def unlock() -> None:
            try:
                master, migrate_to_nfc = open_password_wrapper_compat(password.get(), self.config_data["password_wrapper"])
                self.master_key = master
                if migrate_to_nfc:
                    try:
                        self.config_data["password_wrapper"] = create_wrapper(normalized_password_bytes(password.get()), master, WRAP_PASSWORD_AAD)
                        save_config(self.vault_dir, self.config_data)
                    except Exception:
                        # Keep the existing wrapper usable; migration can be retried on a later login.
                        pass
                self._clear_failed_attempts()
                if self.config_data.get("migration_rekey_required"):
                    self._migration_old_password_digest = hashlib.sha256(normalized_password_bytes(password)).digest()
                    self.render_migration_rekey()
                    return
                self.enter_vault()
            except CryptoraError:
                self.failed_attempts += 1
                self._save_failed_attempts()
                if self.failed_attempts >= 3:
                    self.render_recovery()
                else:
                    self.render_login(f"Passwort falsch. Noch {3 - self.failed_attempts} Versuch(e).")

        self.button(box, "Entsperren", unlock, primary=True).pack(anchor="w", pady=(18, 10))
        password.bind("<Return>", lambda _e: unlock())
        password.focus_set()

    def render_recovery(self, error_text: str | None = None) -> None:
        self._screen_kind = "recovery"
        self.clear_screen()
        self.brand_header(self, "ZUGANG GESPERRT · WIEDERHERSTELLUNG")
        box = self.card(self, padx=100, pady=32)
        self.label(box, "Drei falsche Passwortversuche", 19, bold=True).pack(anchor="w", pady=(4, 8))
        self.label(box, "Der Tresor ist gesperrt. Deine verschlüsselten Dateien wurden nicht gelöscht oder verändert. Gib jetzt deinen Generalschlüssel ein, um das Passwort zurückzusetzen.",
                   10, self.DARK["muted"], wraplength=720, justify="left").pack(anchor="w", pady=(0, 18))
        key_entry = self.entry(box, width=58)
        key_entry.pack(anchor="w", ipady=10)
        if error_text:
            self.label(box, error_text, 9, self.DARK["danger"]).pack(anchor="w", pady=(8, 0))

        def recover() -> None:
            try:
                raw = parse_recovery_key(key_entry.get())
                self.master_key = open_wrapper(raw, self.config_data["recovery_wrapper"], WRAP_RECOVERY_AAD)
                if self.config_data.get("migration_rekey_required"):
                    self.render_migration_rekey()
                else:
                    self.render_reset_password()
            except CryptoraError:
                messagebox.showerror(APP_NAME, "Generalschlüssel nicht korrekt. Deine Dateien bleiben unverändert.", parent=self)

        self.button(box, "Generalschlüssel prüfen", recover, primary=True).pack(anchor="w", pady=(18, 0))
        key_entry.bind("<Return>", lambda _e: recover())
        key_entry.focus_set()

    def render_reset_password(self) -> None:
        self._screen_kind = "reset_password"
        self.clear_screen()
        self.brand_header(self, "PASSWORT ZURÜCKSETZEN")
        box = self.card(self, padx=100, pady=35)
        self.label(box, "Neues Passwort festlegen", 19, bold=True).pack(anchor="w", pady=(4, 8))
        self.label(box, "Der Generalschlüssel hat den Tresor freigeschaltet. Lege jetzt ein neues Passwort fest.", 10, self.DARK["muted"]).pack(anchor="w", pady=(0, 18))
        p1 = self.entry(box, show="•")
        p2 = self.entry(box, show="•")
        self.label(box, "Neues Passwort · mindestens 10 Zeichen", 10, bold=True).pack(anchor="w", pady=(0, 6))
        p1.pack(anchor="w", ipady=10)
        self.add_password_strength_meter(box, p1)
        self.label(box, "Passwort wiederholen", 10, bold=True).pack(anchor="w", pady=(10, 6))
        p2.pack(anchor="w", ipady=10)

        def reset() -> None:
            first, second = p1.get(), p2.get()
            try:
                validate_new_password(first, second)
            except CryptoraError as exc:
                messagebox.showwarning(APP_NAME, str(exc), parent=self)
                return
            try:
                self.config_data["password_wrapper"] = create_wrapper(normalized_password_bytes(first), self.master_key, WRAP_PASSWORD_AAD)
                save_config(self.vault_dir, self.config_data)
                self._clear_failed_attempts()
                self.master_key = None
                self.manifest = {"version": 1, "items": []}
                self.render_login("Passwort wurde zurückgesetzt. Bitte melde dich mit dem neuen Passwort an.")
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Passwortänderung", exc, parent=self)

        self.button(box, "Passwort zurücksetzen und Tresor öffnen", reset, primary=True).pack(anchor="w", pady=(18, 0))
        p1.focus_set()

    def render_quick_lock_screen(self, error_text: str | None = None) -> None:
        self._screen_kind = "quick_lock"
        """Minimal lock screen: the large Cryptora mark reveals the password form."""
        self._quick_lock_active = True
        self.clear_screen()
        self.configure(bg="#0B0E13")
        outer = tk.Frame(self, bg="#0B0E13")
        outer.pack(fill="both", expand=True)
        center = tk.Frame(outer, bg="#0B0E13")
        center.place(relx=0.5, rely=0.48, anchor="center")
        tk.Label(center, text="CRYPTORA", bg="#0B0E13", fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 24)).pack(pady=(0, 22))
        lock_logo_photo = self._logo_photo(112)
        if lock_logo_photo is not None:
            logo = tk.Button(center, image=lock_logo_photo, command=lambda: reveal_password(),
                             bg="#0B0E13", activebackground="#0B0E13",
                             relief="flat", bd=0, cursor="hand2", highlightthickness=0)
            logo.image = lock_logo_photo
        else:
            logo = tk.Button(center, text="C", command=reveal_password,
                             bg=self.DARK["accent"], fg="#151515", activebackground=self.DARK["accent_hover"],
                             activeforeground="#151515", relief="flat", bd=0, cursor="hand2",
                             font=("Segoe UI Semibold", 66), width=2, height=1)
        logo.pack(pady=(0, 18))
        tk.Label(center, text="TRESOR GESPERRT", bg="#0B0E13", fg=self.DARK["muted"],
                 font=("Segoe UI Semibold", 10)).pack(pady=(0, 8))
        tk.Label(center, text="Klicke auf das Logo, um dich wieder anzumelden.", bg="#0B0E13",
                 fg=self.DARK["muted"], font=("Segoe UI", 9)).pack()
        password_panel = tk.Frame(center, bg="#0B0E13")
        state = {"shown": False}

        def reveal_password() -> None:
            if state["shown"]: return
            state["shown"] = True
            tk.Label(password_panel, text="Cryptora-Passwort", bg="#0B0E13", fg=self.DARK["text"],
                     font=("Segoe UI", 9)).pack(anchor="w", pady=(16, 5))
            password = self.entry(password_panel, show="•", width=34)
            password.pack(anchor="w", ipady=9)
            if error_text:
                tk.Label(password_panel, text=error_text, bg="#0B0E13", fg=self.DARK["danger"],
                         font=("Segoe UI", 8), wraplength=350).pack(anchor="w", pady=(8, 0))
            def unlock() -> None:
                try:
                    master, migrate_to_nfc = open_password_wrapper_compat(password.get(), self.config_data["password_wrapper"])
                    self.master_key = master
                    if migrate_to_nfc:
                        try:
                            self.config_data["password_wrapper"] = create_wrapper(normalized_password_bytes(password.get()), master, WRAP_PASSWORD_AAD)
                            save_config(self.vault_dir, self.config_data)
                        except Exception:
                            pass
                    self._clear_failed_attempts()
                    self._last_tab_press = None
                    self._quick_lock_active = False
                    self.enter_vault()
                except CryptoraError:
                    self.failed_attempts += 1
                    self._save_failed_attempts()
                    if self.failed_attempts >= 3:
                        self.render_recovery()
                    else:
                        remaining = 3 - self.failed_attempts
                        if get_language() == "en":
                            error = f"Incorrect password. {remaining} attempt(s) remaining."
                        elif get_language() == "fr":
                            error = f"Mot de passe incorrect. Encore {remaining} tentative(s)."
                        else:
                            error = f"Passwort falsch. Noch {remaining} Versuch(e)."
                        self.render_quick_lock_screen(error)
            self.button(password_panel, "Entsperren", unlock, primary=True).pack(anchor="w", pady=(12, 0))
            password.bind("<Return>", lambda _e: unlock())
            password.focus_set()
            self.after_idle(self._install_quick_lock_bindings)

        password_panel.pack(fill="x", pady=(0, 8))
        tk.Label(outer, text="TAB = Schnell sperren  ·  TAB TAB = Cryptora schließen",
                 bg="#0B0E13", fg="#697584", font=("Segoe UI", 8)).pack(side="bottom", pady=18)

    def enter_vault(self) -> None:
        if not self.master_key:
            self.render_login()
            return
        self._quick_lock_active = False
        self._last_tab_press = None
        try:
            self.manifest, recovered_backup = load_manifest(self.vault_dir, self.master_key)
            if recovered_backup or not (self.vault_dir / "index.enc").exists():
                save_manifest(self.vault_dir, self.master_key, self.manifest)
        except CryptoraError as exc:
            self.show_safe_error(APP_NAME, "Vorgang", exc, parent=self)
            self.lock_now()
            return
        self.render_main()
        self.last_activity = time.monotonic()
        if recovered_backup:
            self.set_status("Hinweis: Der letzte gültige Index-Backup wurde geladen. Erstelle zeitnah eine Tresor-Sicherung.")

    def render_main(self) -> None:
        self._screen_kind = "main"
        """Archive-first workspace: editable folder tree, expansive file list, compact chrome."""
        self.clear_screen()
        self.configure(bg=self.DARK["bg"])
        self._toolbar_buttons = []

        toolbar = tk.Frame(self, bg=self.DARK["panel"], highlightbackground=self.DARK["border"], highlightthickness=1)
        toolbar.pack(fill="x", padx=12, pady=(10, 7))
        logo_photo = self._logo_photo(34)
        if logo_photo is not None:
            brand = tk.Label(toolbar, image=logo_photo, bg=self.DARK["panel"])
            brand.image = logo_photo
        else:
            brand = tk.Label(toolbar, text="C", bg=self.DARK["accent"], fg="#151515",
                             font=("Segoe UI Semibold", 14), width=2)
        brand.pack(side="left", padx=(10, 9), pady=5)

        plus_button = self.button(toolbar, "+", lambda: self.show_add_menu(plus_button), primary=True)
        plus_button.configure(padx=13, pady=6, font=("Segoe UI Semibold", 14))
        plus_button.pack(side="left", padx=(0, 7), pady=5)
        self._toolbar_buttons.append(plus_button)
        for label, command in (("Öffnen", self.open_selected),
                               ("Einstellungen", self.open_settings),
                               ("Details", self.show_selected_details),
                               ("Jetzt sperren", self.lock_now)):
            button = self.button(toolbar, label, command, primary=False)
            button.configure(padx=10, pady=6)
            button.pack(side="left", padx=(0, 5), pady=5)
            self._toolbar_buttons.append(button)
            if label == "Öffnen":
                self.open_button = button
        workspace = tk.PanedWindow(self, orient="horizontal", bg=self.DARK["bg"], sashwidth=6,
                                   sashrelief="flat", bd=0, showhandle=False, opaqueresize=True)
        workspace.pack(fill="both", expand=True, padx=12, pady=(0, 7))
        sidebar = tk.Frame(workspace, bg=self.DARK["panel"], highlightbackground=self.DARK["border"], highlightthickness=1)
        main = tk.Frame(workspace, bg=self.DARK["panel"], highlightbackground=self.DARK["border"], highlightthickness=1)
        workspace.add(sidebar, minsize=175, width=248, stretch="never")
        workspace.add(main, minsize=440, stretch="always")
        self.workspace_paned = workspace

        side_head = tk.Frame(sidebar, bg=self.DARK["panel"])
        side_head.pack(fill="x", padx=9, pady=(8, 4))
        tk.Label(side_head, text="ORDNERSTRUKTUR", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI Semibold", 8)).pack(side="left")
        add_folder_btn = self.button(side_head, "+ Ordner", self.create_folder, primary=False)
        add_folder_btn.configure(padx=7, pady=3, font=("Segoe UI", 8))
        add_folder_btn.pack(side="right")
        self._toolbar_buttons.append(add_folder_btn)
        side_root = tk.Frame(sidebar, bg=self.DARK["panel"])
        side_root.pack(fill="x", padx=8, pady=(1, 5))
        self.vault_root_button = self.button(side_root, "◇  Mein Tresor", self.navigate_to_vault_root, primary=False)
        self.vault_root_button.configure(anchor="w", padx=9, pady=6)
        self.vault_root_button.pack(fill="x")
        side_tree_frame = tk.Frame(sidebar, bg=self.DARK["panel"])
        side_tree_frame.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.main_tree = ttk.Treeview(side_tree_frame, show="tree", selectmode="browse")
        side_scroll = ttk.Scrollbar(side_tree_frame, orient="vertical", command=self.main_tree.yview)
        self.main_tree.configure(yscrollcommand=side_scroll.set)
        self.main_tree.pack(side="left", fill="both", expand=True)
        side_scroll.pack(side="right", fill="y")
        self.main_tree.bind("<<TreeviewSelect>>", self.on_sidebar_select)
        self.main_tree.bind("<Button-3>", self.show_tree_context_menu)
        self.main_tree.bind("<Button-1>", self.clear_selection_on_blank_click, add="+")

        # Center archive panel: no always-visible details column, so the file list gets nearly all space.
        self.main_heading = tk.Frame(main, bg=self.DARK["panel"])
        self.main_heading.pack(fill="x", padx=12, pady=(9, 4))
        self.folder_title_var = tk.StringVar(value="Mein Tresor")
        self.folder_subtitle_var = tk.StringVar(value="Deine verschlüsselten Dateien und Ordner")
        tk.Label(self.main_heading, textvariable=self.folder_title_var, bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 12)).pack(anchor="w")
        tk.Label(self.main_heading, textvariable=self.folder_subtitle_var, bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(anchor="w", pady=(1, 0))

        path_bar = tk.Frame(main, bg=self.DARK["input"], highlightbackground=self.DARK["border"], highlightthickness=1)
        path_bar.pack(fill="x", padx=11, pady=(2, 7))
        tk.Label(path_bar, text="PFAD", bg=self.DARK["input"], fg=self.DARK["muted"],
                 font=("Segoe UI Semibold", 8)).pack(side="left", padx=(8, 7), pady=5)
        self.path_entry = tk.Entry(path_bar, textvariable=self.path_var, bg=self.DARK["input"], fg=self.DARK["text"],
                                   insertbackground=self.DARK["text"], relief="flat", font=("Consolas", 9), borderwidth=0)
        self.path_entry.pack(side="left", fill="x", expand=True, ipady=5)
        self.path_entry.bind("<Return>", self.navigate_to_path)
        up_button = self.button(path_bar, "↑", self.navigate_up, primary=False)
        up_button.configure(padx=8, pady=3)
        up_button.pack(side="left", padx=(3, 0), pady=3)
        go_button = self.button(path_bar, "Gehe zu", self.navigate_to_path, primary=False)
        go_button.configure(padx=8, pady=3)
        go_button.pack(side="left", padx=(4, 5), pady=3)

        file_frame = tk.Frame(main, bg=self.DARK["panel"])
        file_frame.pack(fill="both", expand=True, padx=10, pady=(0, 7))
        columns = ("path", "type", "size", "created")
        self.file_tree = ttk.Treeview(file_frame, columns=columns, show="tree headings", selectmode="browse")
        self.file_tree.heading("#0", text="NAME")
        self.file_tree.heading("path", text="PFAD")
        self.file_tree.heading("type", text="TYP")
        self.file_tree.heading("size", text="GRÖSSE")
        self.file_tree.heading("created", text="GEÄNDERT")
        self.file_tree.column("#0", width=300, minwidth=140, stretch=True)
        self.file_tree.column("path", width=220, minwidth=90, stretch=True)
        self.file_tree.column("type", width=72, minwidth=55, anchor="center", stretch=False)
        self.file_tree.column("size", width=100, minwidth=70, anchor="e", stretch=False)
        self.file_tree.column("created", width=100, minwidth=80, anchor="center", stretch=False)
        file_scroll = ttk.Scrollbar(file_frame, orient="vertical", command=self.file_tree.yview)
        self.file_tree.configure(yscrollcommand=file_scroll.set)
        self.file_tree.pack(side="left", fill="both", expand=True)
        file_scroll.pack(side="right", fill="y")
        self.file_tree.bind("<<TreeviewSelect>>", self.on_file_tree_select)
        self.file_tree.bind("<Double-1>", self.on_tree_double_click)
        self.file_tree.bind("<Button-3>", self.show_file_context_menu)
        self.file_tree.bind("<Button-1>", self.clear_file_selection_on_blank_click, add="+")

        list_foot = tk.Frame(main, bg=self.DARK["panel2"])
        list_foot.pack(fill="x", padx=10, pady=(0, 8))
        self.list_count_var = tk.StringVar(value="0 Einträge")
        tk.Label(list_foot, textvariable=self.list_count_var, bg=self.DARK["panel2"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=8, pady=4)
        self.detail_summary_var = tk.StringVar(value="Details sind bei Bedarf über die obere Schaltfläche verfügbar.")
        tk.Label(list_foot, textvariable=self.detail_summary_var, bg=self.DARK["panel2"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(side="right", padx=8, pady=4)

        # Drop directly into the current archive folder, or onto a folder in the sidebar.
        if DRAG_DROP_AVAILABLE:
            try:
                self.file_tree.drop_target_register(DND_FILES)
                self.file_tree.dnd_bind("<<Drop>>", self.on_file_list_drop)
                self.main_tree.drop_target_register(DND_FILES)
                self.main_tree.dnd_bind("<<Drop>>", self.on_tree_drop)
            except Exception:
                pass

        # Compact bottom control strip: search and sorting live beside the status
        # indicators instead of consuming a separate row above the archive.
        status = tk.Frame(self, bg=self.DARK["panel"], highlightbackground=self.DARK["border"], highlightthickness=1)
        status.pack(fill="x", padx=12, pady=(0, 9))
        self.status_frame = status

        tk.Label(status, text="Suchen", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI Semibold", 8)).pack(side="left", padx=(9, 7), pady=5)
        search_frame = tk.Frame(status, bg=self.DARK["input"], highlightthickness=1,
                                highlightbackground=self.DARK["border"], highlightcolor=self.DARK["accent"])
        search_frame.pack(side="left", fill="x", expand=True, padx=(0, 10), pady=4)
        search = tk.Entry(search_frame, textvariable=self.search_var, bg=self.DARK["input"], fg=self.DARK["text"],
                          insertbackground=self.DARK["text"], relief="flat", font=("Segoe UI", 9), borderwidth=0)
        self.search_entry = search
        search.pack(side="left", fill="x", expand=True, padx=(8, 2), pady=4, ipady=1)
        self._search_clear_button = tk.Button(
            search_frame, text="×", command=self.clear_search, bg=self.DARK["input"], fg=self.DARK["muted"],
            activebackground=self.DARK["input"], activeforeground=self.DARK["text"], relief="flat", bd=0,
            font=("Segoe UI Semibold", 13), padx=7, cursor="hand2", takefocus=False)
        self._search_clear_button.pack(side="right", padx=2)

        tk.Label(status, text="Sortieren", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=(0, 6), pady=5)
        sort_combo = ttk.Combobox(status, textvariable=self.sort_var, values=("Name", "Größe", "Datum"),
                                  state="readonly", width=9)
        self.sort_combo = sort_combo
        sort_combo.pack(side="left", padx=(0, 9), pady=4)
        sort_combo.bind("<<ComboboxSelected>>", lambda _e: self.populate_tree())

        tk.Frame(status, bg=self.DARK["border"], width=1).pack(side="left", fill="y", pady=4, padx=(0, 8))
        tk.Label(status, text="● ENTSPERRT", bg=self.DARK["panel"], fg="#78C79A",
                 font=("Segoe UI Semibold", 8)).pack(side="left", padx=(0, 7), pady=5)
        tk.Label(status, text="AES-256-GCM · OFFLINE", bg=self.DARK["panel"], fg=self.DARK["accent"],
                 font=("Segoe UI Semibold", 8)).pack(side="left", padx=(0, 9), pady=5)
        tk.Frame(status, bg=self.DARK["border"], width=1).pack(side="left", fill="y", pady=4, padx=(0, 8))
        tk.Label(status, textvariable=self.status_var, bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8), anchor="w").pack(side="left", fill="x", expand=True, padx=(0, 8))
        tk.Label(status, text=f"v{APP_DISPLAY_VERSION}", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(side="right", padx=9)

        if self._search_trace_id is not None:
            try:
                self.search_var.trace_remove("write", self._search_trace_id)
            except tk.TclError:
                pass
        self._search_trace_id = self.search_var.trace_add("write", self._on_search_changed)
        self._update_search_clear_button()

        self.populate_tree()

    def show_selected_details(self) -> None:
        node = self.selected_node()
        if node is None and self.current_folder_ref:
            item_id, rel = self.current_folder_ref
            item = next((x for x in self.manifest.get("items", []) if str(x.get("id")) == item_id), None)
            if item:
                node = {"node_type": "folder", "item": item, "relative_path": rel, "root": not bool(rel)}
        if node is None:
            messagebox.showinfo(APP_NAME, "Wähle zuerst eine Datei oder einen Ordner aus.", parent=self)
            return
        detail = tk.Toplevel(self)
        detail.title(f"Details · {APP_NAME}")
        detail.configure(bg=self.DARK["panel"])
        detail.geometry("430x260")
        detail.transient(self)
        self._register_viewer(detail)
        item = node["item"]
        if node.get("node_type") == "file":
            entry = node["entry"]
            kind = Path(str(node.get("relative_path", item.get("name", "")))).suffix.upper().lstrip(".") or "Datei"
            size = self.format_size(int(entry.get("size", 0)))
        else:
            kind = "Ordner"
            prefix = str(node.get("relative_path", "")).strip("/")
            if item.get("kind") == "file":
                size = self.format_size(int((item.get("files") or [{}])[0].get("size", 0)))
            else:
                relevant = [e for e in item.get("files", []) if not prefix or str(e.get("relative_path", "")).startswith(prefix + "/")]
                size = self.format_size(sum(int(e.get("size", 0)) for e in relevant))
        path = vault_node_display_path(node)
        tk.Label(detail, text="DETAILS", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI Semibold", 9)).pack(anchor="w", padx=18, pady=(16, 8))
        tk.Label(detail, text=PurePosixPath(path.replace("\\", "/")).name, bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 13)).pack(anchor="w", padx=18, pady=4)
        tk.Label(detail, text=f"Typ: {kind}\nGröße: {size}\n\nVollständiger Pfad:\n{('Cryptora:\\' + path) if path else 'Cryptora:\\'}\n\nSpeicherstatus: Verschlüsselt · AES-256-GCM",
                 bg=self.DARK["panel"], fg=self.DARK["muted"], justify="left",
                 font=("Segoe UI", 9), wraplength=390).pack(anchor="w", padx=18, pady=8)

    def show_add_menu(self, button: tk.Widget) -> None:
        """Show import/create/export actions in one compact + menu."""
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label="Datei(en) nach Cryptora importieren …", command=self.choose_files)
        menu.add_command(label="Ordner nach Cryptora importieren …", command=self.choose_folder)
        menu.add_separator()
        menu.add_command(label="Neue Code-Datei (.py) …", command=lambda: self.create_new_file("main.py"))
        menu.add_command(label="Neue HTML-Datei …", command=lambda: self.create_new_file("index.html"))
        menu.add_command(label="Neue JavaScript-Datei …", command=lambda: self.create_new_file("script.js"))
        menu.add_command(label="Neue JSON-Datei …", command=lambda: self.create_new_file("data.json"))
        menu.add_command(label="Neue TXT-Datei …", command=lambda: self.create_new_file("Notiz.txt"))
        menu.add_command(label="Andere Code-Datei …", command=lambda: self.create_new_file("Neue Datei.py"))
        menu.add_command(label="Neuen Ordner erstellen …", command=self.create_folder)
        menu.add_separator()
        selected = self.selected_node()
        if selected and selected.get("node_type") == "file":
            export_label = "Datei exportieren …"
        elif selected:
            export_label = "Ordner exportieren …"
        else:
            export_label = "Datei / Ordner exportieren …"
        menu.add_command(label=export_label, command=self.export_selected, state="normal" if selected else "disabled")
        try:
            menu.tk_popup(button.winfo_rootx(), button.winfo_rooty() + button.winfo_height())
        finally:
            menu.grab_release()

    def clear_selection_on_blank_click(self, event: Any) -> None:
        if self.main_tree and not self.main_tree.identify_row(event.y):
            selected = self.main_tree.selection()
            if selected:
                self.main_tree.selection_remove(*selected)
            self.update_selection_details()

    def clear_file_selection_on_blank_click(self, event: Any) -> None:
        if self.file_tree and not self.file_tree.identify_row(event.y):
            selected = self.file_tree.selection()
            if selected:
                self.file_tree.selection_remove(*selected)
            self.update_selection_details()

    def _update_search_clear_button(self) -> None:
        button = getattr(self, "_search_clear_button", None)
        if button is None:
            return
        try:
            button.configure(state="normal" if self.search_var.get() else "disabled",
                             fg=self.DARK["text"] if self.search_var.get() else self.DARK["muted"])
        except tk.TclError:
            pass

    def _on_search_changed(self, *_args: Any) -> None:
        self._update_search_clear_button()
        self.populate_tree()

    def clear_search(self) -> None:
        self.search_var.set("")
        self.populate_tree()
        if getattr(self, "search_entry", None):
            self.search_entry.focus_set()

    def _item_by_id(self, item_id: str) -> dict[str, Any] | None:
        return next((x for x in self.manifest.get("items", []) if str(x.get("id")) == str(item_id)), None)

    @staticmethod
    def _directory_paths(item: dict[str, Any]) -> set[str]:
        paths = {str(x).strip("/") for x in item.get("directories", []) if str(x).strip("/")}
        for entry in item.get("files", []):
            rel = str(entry.get("relative_path", "")).replace("\\", "/")
            parent = PurePosixPath(rel).parent
            while str(parent) not in ("", "."):
                paths.add(parent.as_posix())
                parent = parent.parent
        return paths

    def _current_path_text(self) -> str:
        if not self.current_folder_ref:
            return "Cryptora:\\"
        item = self._item_by_id(self.current_folder_ref[0])
        if not item:
            self.current_folder_ref = None
            return "Cryptora:\\"
        relative = self.current_folder_ref[1].strip("/")
        suffix = "\\".join(part for part in (str(item.get("name", "")), relative.replace("/", "\\")) if part)
        return "Cryptora:\\" + suffix

    def _set_current_folder(self, item_id: str | None, relative_path: str = "", *, clear_query: bool = True) -> None:
        if item_id is None:
            self.current_folder_ref = None
        else:
            item = self._item_by_id(item_id)
            if not item or item.get("kind") != "folder":
                return
            self.current_folder_ref = (str(item_id), relative_path.strip("/"))
        if clear_query and self.search_var.get():
            self.search_var.set("")
        self.populate_tree()

    def navigate_to_vault_root(self) -> None:
        self._set_current_folder(None)
        self.path_var.set("Cryptora:\\")
        if self.main_tree:
            selected = self.main_tree.selection()
            if selected:
                self.main_tree.selection_remove(*selected)
        self.set_status("Tresor-Stammverzeichnis")

    def navigate_up(self) -> None:
        if not self.current_folder_ref:
            return
        item_id, relative = self.current_folder_ref
        if relative:
            parent = PurePosixPath(relative).parent.as_posix()
            self._set_current_folder(item_id, "" if parent == "." else parent)
        else:
            self._set_current_folder(None)

    def navigate_to_path(self, _event: Any = None) -> str:
        raw_path = self.path_var.get().strip()
        normalized = normalize_vault_search_query(raw_path)
        if not normalized:
            self.navigate_to_vault_root()
            return "break"
        requested = normalized.strip("/")
        if not requested:
            self.navigate_to_vault_root()
            return "break"
        parts = requested.split("/")
        first = parts[0]
        match_item = next((x for x in self.manifest.get("items", [])
                           if x.get("kind") == "folder" and str(x.get("name", "")).casefold() == first), None)
        if match_item:
            rel = "/".join(parts[1:])
            valid_dirs = self._directory_paths(match_item)
            valid_files = {str(x.get("relative_path", "")).casefold() for x in match_item.get("files", [])}
            matched_dir = next((value for value in valid_dirs if value.casefold() == rel.casefold()), None) if rel else ""
            if not rel or matched_dir is not None:
                self._set_current_folder(str(match_item["id"]), matched_dir or "")
                self.path_var.set(self._current_path_text())
                return "break"
            file_entry = next((x for x in match_item.get("files", [])
                               if str(x.get("relative_path", "")).casefold() == rel.casefold()), None)
            if file_entry:
                self._set_current_folder(str(match_item["id"]), "")
                if self.file_tree:
                    for iid, node in self.file_tree_nodes.items():
                        if node.get("node_type") == "file" and node.get("entry") is file_entry:
                            self.file_tree.selection_set(iid)
                            self.file_tree.see(iid)
                            self.update_selection_details()
                            break
                return "break"
        # An incomplete/unknown path turns into a path search, without moving the real folder location.
        self.search_var.set(requested)
        self.path_var.set("Cryptora:\\" + requested.replace("/", "\\"))
        return "break"

    @staticmethod
    def format_size(value: int) -> str:
        amount = float(value)
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if amount < 1024 or unit == "TB":
                return f"{amount:.1f} {unit}" if unit != "B" else f"{int(amount)} B"
            amount /= 1024
        return f"{value} B"

    def selected_node(self) -> dict[str, Any] | None:
        if self.file_tree:
            selected = self.file_tree.selection()
            if selected and selected[0] in self.tree_nodes:
                return self.tree_nodes[selected[0]]
        if self.main_tree:
            selected = self.main_tree.selection()
            if selected and selected[0] in self.tree_nodes:
                return self.tree_nodes[selected[0]]
        return None

    def selected_item(self) -> dict[str, Any] | None:
        node = self.selected_node()
        return node.get("item") if node else None

    def _make_folder_tree_node(self, iid: str, item: dict[str, Any], relative: str, root: bool) -> dict[str, Any]:
        return {"node_type": "folder", "item": item, "relative_path": relative, "root": root}

    def populate_tree(self) -> None:
        if not self.main_tree or not self.file_tree:
            return
        self._building_trees = True
        try:
            self.main_tree.delete(*self.main_tree.get_children())
            self.file_tree.delete(*self.file_tree.get_children())
            self.tree_nodes.clear()
            self.file_tree_nodes = {}
            query = normalize_vault_search_query(self.search_var.get())
            sort_mode = self.sort_var.get() if hasattr(self, "sort_var") else tr("Name")
            items = list(self.manifest.get("items", []))

            def item_size(item: dict[str, Any]) -> int:
                return sum(int(entry.get("size", 0)) for entry in item.get("files", []))

            # Folder navigator always displays the complete structure, independent of search.
            folders = [item for item in items if item.get("kind") == "folder"]
            folders.sort(key=lambda x: str(x.get("name", "")).casefold())
            for item in folders:
                item_id = str(item.get("id"))
                root_iid = f"folder:{item_id}"
                self.main_tree.insert("", "end", iid=root_iid, text="📁 " + str(item.get("name", "Ordner")), open=False)
                root_node = self._make_folder_tree_node(root_iid, item, "", True)
                self.tree_nodes[root_iid] = root_node
                dirs = self._directory_paths(item)
                path_iids = {"": root_iid}
                def add_dir(path_text: str) -> str:
                    if path_text in path_iids:
                        return path_iids[path_text]
                    parent_text = PurePosixPath(path_text).parent.as_posix()
                    if parent_text == ".":
                        parent_text = ""
                    parent_iid = add_dir(parent_text)
                    iid = f"folder:{item_id}:{uuid.uuid5(uuid.NAMESPACE_URL, item_id + ':' + path_text).hex[:20]}"
                    label = PurePosixPath(path_text).name
                    self.main_tree.insert(parent_iid, "end", iid=iid, text="📁 " + label, open=False)
                    self.tree_nodes[iid] = self._make_folder_tree_node(iid, item, path_text, False)
                    path_iids[path_text] = iid
                    return iid
                for directory in sorted(dirs, key=lambda x: (x.count("/"), x.casefold())):
                    add_dir(directory)

            # Restore current-folder selection/expansion in the sidebar.
            if self.current_folder_ref:
                current_id, current_rel = self.current_folder_ref
                current_root = f"folder:{current_id}"
                if current_root in self.tree_nodes:
                    target_iid = current_root
                    if current_rel:
                        target_iid = next((iid for iid, node in self.tree_nodes.items()
                                           if node.get("item", {}).get("id") == current_id and node.get("relative_path") == current_rel), current_root)
                    if target_iid in self.tree_nodes:
                        parent = self.main_tree.parent(target_iid)
                        while parent:
                            self.main_tree.item(parent, open=True)
                            parent = self.main_tree.parent(parent)
                        self.main_tree.selection_set(target_iid)
                        self.main_tree.see(target_iid)

            rows: list[dict[str, Any]] = []
            if query:
                # Global search: every matching file and folder is shown with its full vault path.
                for item in items:
                    if item.get("kind") == "file":
                        entry = (item.get("files") or [None])[0]
                        if entry:
                            name = str(item.get("name", "Unbenannt"))
                            if vault_path_matches_query(query, "", name):
                                rows.append({"node_type": "file", "item": item, "entry": entry,
                                             "relative_path": name, "root": True, "display_path": name})
                        continue
                    root_name = str(item.get("name", "Ordner"))
                    if vault_path_matches_query(query, root_name, ""):
                        rows.append(self._make_folder_tree_node("", item, "", True) | {"display_path": root_name})
                    for directory in self._directory_paths(item):
                        if vault_path_matches_query(query, root_name, directory):
                            rows.append(self._make_folder_tree_node("", item, directory, not bool(directory)) | {"display_path": root_name + "\\" + directory.replace("/", "\\")})
                    for entry in item.get("files", []):
                        rel = str(entry.get("relative_path", ""))
                        if vault_path_matches_query(query, root_name, rel):
                            rows.append({"node_type": "file", "item": item, "entry": entry,
                                         "relative_path": rel, "root": False,
                                         "display_path": root_name + "\\" + rel.replace("/", "\\")})
            elif self.current_folder_ref is None:
                for item in items:
                    if item.get("kind") == "file":
                        entry = (item.get("files") or [None])[0]
                        if entry:
                            rows.append({"node_type": "file", "item": item, "entry": entry,
                                         "relative_path": str(item.get("name", "")), "root": True, "display_path": ""})
                    else:
                        rows.append(self._make_folder_tree_node("", item, "", True) | {"display_path": ""})
            else:
                current_id, current_rel = self.current_folder_ref
                item = self._item_by_id(current_id)
                if item and item.get("kind") == "folder":
                    dirs = self._directory_paths(item)
                    for directory in dirs:
                        parent = PurePosixPath(directory).parent.as_posix()
                        if ("" if parent == "." else parent) == current_rel:
                            rows.append(self._make_folder_tree_node("", item, directory, not bool(directory)) | {"display_path": PurePosixPath(directory).name})
                    for entry in item.get("files", []):
                        rel = str(entry.get("relative_path", ""))
                        parent = PurePosixPath(rel).parent.as_posix()
                        if ("" if parent == "." else parent) == current_rel:
                            rows.append({"node_type": "file", "item": item, "entry": entry,
                                         "relative_path": rel, "root": False,
                                         "display_path": PurePosixPath(rel).name})

            reverse = sort_mode in ("Größe", tr("Größe"), "Datum", tr("Datum"))
            if sort_mode in ("Größe", tr("Größe")):
                rows.sort(key=lambda n: int(n.get("entry", {}).get("size", item_size(n["item"]))), reverse=True)
            elif sort_mode in ("Datum", tr("Datum")):
                rows.sort(key=lambda n: str(n["item"].get("created_at", "")), reverse=True)
            else:
                rows.sort(key=lambda n: (0 if n.get("node_type") == "folder" else 1,
                                         str(n.get("display_path", "")).casefold()))

            for node in rows:
                iid = uuid.uuid4().hex
                node = dict(node)
                node["display_path"] = str(node.get("display_path", ""))
                if node.get("node_type") == "folder":
                    name = (str(node["item"].get("name", "Ordner")) if node.get("root")
                            else PurePosixPath(str(node.get("relative_path", ""))).name)
                    size = sum(int(e.get("size", 0)) for e in node["item"].get("files", [])
                               if not node.get("relative_path") or str(e.get("relative_path", "")).startswith(str(node["relative_path"]) + "/"))
                    kind = "Ordner"
                    date = str(node["item"].get("created_at", ""))[:10]
                else:
                    name = PurePosixPath(str(node.get("relative_path", node["item"].get("name", "Datei")))).name
                    size = int(node["entry"].get("size", 0))
                    kind = Path(name).suffix.upper().lstrip(".") or "Datei"
                    date = str(node["item"].get("created_at", ""))[:10]
                location = node["display_path"] if query else ("" if self.current_folder_ref is None else self.current_folder_ref[1].replace("/", "\\"))
                prefix = "📁 " if node.get("node_type") == "folder" else "📄 "
                self.file_tree.insert("", "end", iid=iid, text=prefix + name,
                                      values=(location, kind, self.format_size(size), date))
                self.tree_nodes[iid] = node
                self.file_tree_nodes[iid] = node

            file_count = sum(1 for n in rows if n.get("node_type") == "file")
            folder_count = len(rows) - file_count
            self.list_count_var.set(f"{file_count} Dateien · {folder_count} Ordner · {len(rows)} Einträge")
            if query:
                self.folder_title_var.set("Suchergebnisse")
                self.folder_subtitle_var.set(f"{len(rows)} Treffer · Dateiname und vollständige Tresorpfade")
                self.set_status(f"{len(rows)} Treffer für: {self.search_var.get().strip()}")
            else:
                if self.current_folder_ref:
                    item = self._item_by_id(self.current_folder_ref[0])
                    title = str(item.get("name", "Ordner")) if item else "Ordner"
                    rel = self.current_folder_ref[1]
                    if rel:
                        title = PurePosixPath(rel).name
                else:
                    title = "Mein Tresor"
                self.folder_title_var.set(title)
                size_total = sum(int(n.get("entry", {}).get("size", 0)) for n in rows if n.get("node_type") == "file")
                self.folder_subtitle_var.set(f"{file_count} Dateien · {folder_count} Unterordner · {self.format_size(size_total)}")
                self.set_status(f"Bereit · {self._current_path_text()}")
            self.path_var.set(self._current_path_text())
            selected = self.selected_node()
            self.detail_summary_var.set("Details: " + (vault_node_display_path(selected) if selected else "nicht ausgewählt"))
        finally:
            self._building_trees = False
        self.update_selection_details()

    def on_sidebar_select(self, _event: Any = None) -> None:
        if self._building_trees or not self.main_tree:
            return
        selected = self.main_tree.selection()
        if not selected:
            return
        node = self.tree_nodes.get(selected[0])
        if not node or node.get("node_type") != "folder":
            return
        if self.file_tree:
            active = self.file_tree.selection()
            if active:
                self.file_tree.selection_remove(*active)
        new_ref = (str(node["item"].get("id")), str(node.get("relative_path", "")))
        if new_ref == self.current_folder_ref:
            return
        if self.search_var.get():
            self.current_folder_ref = new_ref
            self.search_var.set("")
            return
        self.current_folder_ref = new_ref
        self.populate_tree()

    def on_file_tree_select(self, _event: Any = None) -> None:
        if self._building_trees:
            return
        if self.main_tree:
            selected = self.main_tree.selection()
            if selected:
                self.main_tree.selection_remove(*selected)
        self.update_selection_details()

    def update_selection_details(self, _event: Any = None) -> None:
        if self._building_trees:
            return
        node = self.selected_node()
        if node:
            path = vault_node_display_path(node)
            self.path_var.set("Cryptora:\\" + path.replace("/", "\\"))
            self.detail_summary_var.set("Ausgewählt: " + path)
        else:
            self.path_var.set(self._current_path_text())
            self.detail_summary_var.set("Details: nicht ausgewählt")

    def on_tree_double_click(self, event: Any) -> str:
        if not self.file_tree:
            return "break"
        iid = self.file_tree.identify_row(event.y)
        if iid:
            self.file_tree.selection_set(iid)
            node = self.tree_nodes.get(iid)
            if node and node.get("node_type") == "file":
                self.open_selected()
            elif node:
                self._set_current_folder(str(node["item"].get("id")), str(node.get("relative_path", "")))
        return "break"

    def _show_node_context_menu(self, node: dict[str, Any], event: Any) -> None:
        menu = tk.Menu(self, tearoff=0)
        if node.get("node_type") == "file":
            menu.add_command(label="In Cryptora öffnen", command=self.open_selected)
            menu.add_command(label="Datei exportieren …", command=self.export_selected)
        else:
            menu.add_command(label="In Ordner wechseln", command=self.open_selected)
            menu.add_command(label="Neue Datei hier erstellen …", command=self.create_new_file)
            menu.add_command(label="Neuen Unterordner erstellen …", command=self.create_folder)
            menu.add_command(label="Ordner exportieren …", command=self.export_selected)
        menu.add_separator()
        menu.add_command(label="Umbenennen …", command=self.rename_selected)
        menu.add_command(label="Aus Cryptora löschen …", command=self.delete_selected)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def show_tree_context_menu(self, event: Any) -> None:
        if not self.main_tree:
            return
        iid = self.main_tree.identify_row(event.y)
        if not iid:
            return
        if self.file_tree:
            active = self.file_tree.selection()
            if active:
                self.file_tree.selection_remove(*active)
        self.main_tree.selection_set(iid)
        node = self.tree_nodes.get(iid)
        if node:
            self._show_node_context_menu(node, event)

    def show_file_context_menu(self, event: Any) -> None:
        if not self.file_tree:
            return
        iid = self.file_tree.identify_row(event.y)
        if not iid:
            return
        if self.main_tree:
            active = self.main_tree.selection()
            if active:
                self.main_tree.selection_remove(*active)
        self.file_tree.selection_set(iid)
        node = self.tree_nodes.get(iid)
        if node:
            self._show_node_context_menu(node, event)

    def open_selected(self) -> None:
        node = self.selected_node()
        if not node:
            return
        if node.get("node_type") != "file":
            self._set_current_folder(str(node["item"].get("id")), str(node.get("relative_path", "")))
            return
        if self.busy or not self.master_key:
            return
        item, entry = node["item"], node["entry"]
        source = object_path(self.vault_dir / "objects", entry.get("object_id"))
        try:
            checked = verify_encrypted_file(source, self.master_key, str(entry.get("sha256")), object_id=str(entry.get("object_id")))
            if checked["size"] != int(entry.get("size", -1)):
                raise CryptoraError("Die Dateigröße stimmt nicht mit dem verschlüsselten Index überein.")
            extension = Path(str(node.get("relative_path", item.get("name", "")))).suffix.lower()
            if extension in (".pdf", ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tif", ".tiff", ".pptx"):
                max_size = 64 * 1024 * 1024
            elif extension in (".docx", ".xlsx"):
                max_size = 32 * 1024 * 1024
            else:
                max_size = 16 * 1024 * 1024
            data = decrypt_file_to_bytes(source, self.master_key, max_bytes=max_size, object_id=str(entry.get("object_id")))
            if extension in CODE_EXTENSIONS:
                self.open_text_editor(item, entry, data, str(node.get("relative_path", item.get("name", "Datei"))))
            elif extension in {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tif", ".tiff"}:
                self.open_image_viewer(data, str(node.get("relative_path", item.get("name", "Bild"))))
            elif extension == ".pdf":
                self.open_pdf_viewer(data, str(node.get("relative_path", item.get("name", "PDF"))))
            elif extension == ".docx":
                self.open_docx_viewer(item, entry, data, str(node.get("relative_path", item.get("name", "Word-Dokument"))))
            elif extension == ".xlsx":
                self.open_xlsx_viewer(item, entry, data, str(node.get("relative_path", item.get("name", "Excel-Arbeitsmappe"))))
            elif extension == ".pptx":
                self.open_pptx_viewer(data, str(node.get("relative_path", item.get("name", "PowerPoint-Präsentation"))))
            else:
                messagebox.showinfo(APP_NAME, "Dieses Dateiformat kann in dieser Version noch nicht direkt angezeigt oder bearbeitet werden.\n\nDie Datei bleibt vollständig verschlüsselt. Nutze 'Datei / Ordner exportieren', um eine unverschlüsselte Kopie außerhalb von Cryptora zu erstellen.", parent=self)
        except Exception as exc:
            self.show_safe_error(APP_NAME, "Datei öffnen", exc, parent=self)

    def _register_viewer(self, win: tk.Toplevel) -> None:
        self.viewer_windows.add(win)
        self._apply_window_icon(win)
        win.bind("<Destroy>", lambda event, w=win: self.viewer_windows.discard(w) if event.widget is w else None, add="+")
        self.after_idle(lambda w=win: self._install_quick_lock_bindings(w))

    def _focus_existing_editor(self, entry: dict[str, Any]) -> bool:
        """Prevent concurrent editable buffers for the same manifest entry."""
        for existing_window in list(self.editor_closers):
            if getattr(existing_window, "_cryptora_entry", None) is entry:
                try:
                    existing_window.deiconify()
                    existing_window.lift()
                    existing_window.focus_force()
                except tk.TclError:
                    pass
                return True
        return False

    def open_text_editor(self, item: dict[str, Any], entry: dict[str, Any], data: bytes, display_name: str) -> None:
        """Open UTF-8 source/text content in Cryptora; plaintext stays in memory only."""
        # Avoid two unsynchronised editor buffers for the same encrypted object.
        if self._focus_existing_editor(entry):
            return
        if len(data) > EDITOR_MAX_BYTES:
            messagebox.showerror(APP_NAME, "Diese Datei überschreitet das 16-MB-Limit des integrierten Editors.", parent=self)
            return
        try:
            text_value = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            messagebox.showinfo(APP_NAME, "Die Datei ist kein UTF-8-Textdokument und kann nicht im integrierten Editor geöffnet werden.", parent=self)
            return

        win = tk.Toplevel(self)
        win._cryptora_entry = entry  # type: ignore[attr-defined]
        win.title(f"{display_name} · Cryptora Code Editor")
        win.configure(bg=self.DARK["bg"])
        win.geometry("1120x780")
        win.minsize(720, 480)
        self._register_viewer(win)

        top = tk.Frame(win, bg=self.DARK["bg"])
        top.pack(fill="x", padx=16, pady=(12, 8))
        tk.Label(top, text=display_name, bg=self.DARK["bg"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 12)).pack(side="left")
        extension = Path(display_name).suffix.lower()
        language_label = extension[1:].upper() if extension else "TEXT"
        tk.Label(top, text=f"{language_label}  ·  LOKAL & VERSCHLÜSSELT", bg=self.DARK["panel"],
                 fg=self.DARK["accent"], padx=10, pady=5, font=("Segoe UI Semibold", 8)).pack(side="right")

        findbar = tk.Frame(win, bg=self.DARK["panel"])
        findbar.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(findbar, text="Suchen", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=(10, 5), pady=8)
        find_var = tk.StringVar()
        find_entry = tk.Entry(findbar, textvariable=find_var, bg=self.DARK["input"], fg=self.DARK["text"],
                              insertbackground=self.DARK["text"], relief="flat", width=24)
        find_entry.pack(side="left", padx=(0, 8), ipady=5)
        tk.Label(findbar, text="Ersetzen", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=(0, 5))
        replace_var = tk.StringVar()
        replace_entry = tk.Entry(findbar, textvariable=replace_var, bg=self.DARK["input"], fg=self.DARK["text"],
                                 insertbackground=self.DARK["text"], relief="flat", width=24)
        replace_entry.pack(side="left", padx=(0, 8), ipady=5)
        status = tk.StringVar(value=tr("Bereit · Änderungen werden nach kurzer Pause verschlüsselt gespeichert."))

        code_area = tk.Frame(win, bg=self.DARK["bg"])
        code_area.pack(fill="both", expand=True, padx=16, pady=(0, 8))
        gutter = tk.Text(code_area, width=5, padx=7, pady=12, takefocus=0, wrap="none",
                         bg=self.DARK["panel"], fg=self.DARK["muted"], relief="flat",
                         font=("Consolas", 10), state="disabled", cursor="arrow")
        gutter.pack(side="left", fill="y")
        editor = tk.Text(code_area, wrap="none", undo=True, bg=self.DARK["input"], fg=self.DARK["text"],
                         insertbackground=self.DARK["text"], selectbackground=self.DARK["tree_sel"],
                         relief="flat", font=("Consolas", 10), padx=12, pady=12,
                         tabs=("32p",), maxundo=-1)
        editor.pack(side="left", fill="both", expand=True)
        editor._cryptora_code_editor = True  # type: ignore[attr-defined]
        ybar = ttk.Scrollbar(code_area, orient="vertical")
        xbar = ttk.Scrollbar(win, orient="horizontal", command=editor.xview)
        ybar.pack(side="right", fill="y")
        xbar.pack(fill="x", padx=16, pady=(0, 6))

        def sync_scroll(first: str, last: str) -> None:
            ybar.set(first, last)
            gutter.yview_moveto(first)

        editor.configure(yscrollcommand=sync_scroll, xscrollcommand=xbar.set)
        ybar.configure(command=lambda *args: (editor.yview(*args), gutter.yview(*args)))
        editor.insert("1.0", text_value)
        editor.edit_modified(False)

        syntax_tags = ("keyword", "string", "comment", "number", "function", "class", "builtin",
                       "operator", "tag", "attribute", "decorator", "punctuation")
        for tag in syntax_tags:
            editor.tag_configure(tag, foreground=self.DARK["text"])
        editor.tag_configure("keyword", foreground="#C792EA")
        editor.tag_configure("string", foreground="#C3E88D")
        editor.tag_configure("comment", foreground="#7F8C98", font=("Consolas", 10, "italic"))
        editor.tag_configure("number", foreground="#F78C6C")
        editor.tag_configure("function", foreground="#82AAFF")
        editor.tag_configure("class", foreground="#FFCB6B")
        editor.tag_configure("builtin", foreground="#89DDFF")
        editor.tag_configure("operator", foreground="#89DDFF")
        editor.tag_configure("tag", foreground="#F07178")
        editor.tag_configure("attribute", foreground="#FFCB6B")
        editor.tag_configure("decorator", foreground="#C792EA")
        editor.tag_configure("punctuation", foreground="#A6ACCD")
        editor.tag_configure("search_hit", background="#69522D", foreground="#FFFFFF")

        dirty = {"value": False, "timer": None, "highlight_timer": None, "saving": False}

        def update_gutter() -> None:
            if not win.winfo_exists():
                return
            line_count = max(1, int(editor.index("end-1c").split(".")[0]))
            gutter.configure(state="normal")
            gutter.delete("1.0", "end")
            gutter.insert("1.0", "\n".join(str(i) for i in range(1, line_count + 1)))
            gutter.configure(state="disabled")
            gutter.yview_moveto(editor.yview()[0])

        def token_tag(token_type: Any) -> str | None:
            if not PYGMENTS_AVAILABLE:
                return None
            if token_type in Comment: return "comment"
            if token_type in Keyword: return "keyword"
            if token_type in String: return "string"
            if token_type in Number: return "number"
            if token_type in Operator: return "operator"
            if token_type in Punctuation: return "punctuation"
            if token_type in Name.Function: return "function"
            if token_type in Name.Class: return "class"
            if token_type in Name.Builtin: return "builtin"
            if token_type in Name.Decorator: return "decorator"
            if token_type in Name.Attribute: return "attribute"
            if token_type in Name.Tag: return "tag"
            return None

        def apply_highlighting() -> None:
            if not win.winfo_exists(): return
            content = editor.get("1.0", "end-1c")
            for tag in syntax_tags:
                editor.tag_remove(tag, "1.0", "end")
            if not PYGMENTS_AVAILABLE or len(content) > SYNTAX_HIGHLIGHT_MAX_CHARS:
                if len(content) > SYNTAX_HIGHLIGHT_MAX_CHARS:
                    status.set(tr("Syntaxfarben bei sehr großen Dateien deaktiviert · Text bleibt normal bearbeitbar."))
                return
            try:
                try:
                    lexer = get_lexer_for_filename(display_name, stripnl=False, ensurenl=False)
                except Exception:
                    lexer = TextLexer(stripnl=False, ensurenl=False)
                line_starts = [0]
                line_starts.extend(match.end() for match in re.finditer("\\n", content))
                grouped_ranges: dict[str, list[str]] = {tag: [] for tag in syntax_tags}
                for offset, token_type, value in lexer.get_tokens_unprocessed(content):
                    tag = token_tag(token_type)
                    if not tag or not value: continue
                    end_offset = offset + len(value)
                    start_line = max(0, bisect_right(line_starts, offset) - 1)
                    end_line = max(0, bisect_right(line_starts, end_offset) - 1)
                    start_index = f"{start_line + 1}.{offset - line_starts[start_line]}"
                    end_index = f"{end_line + 1}.{end_offset - line_starts[end_line]}"
                    grouped_ranges[tag].extend((start_index, end_index))
                for tag, ranges in grouped_ranges.items():
                    if ranges: editor.tag_add(tag, *ranges)
                editor.tag_raise("search_hit")
            except Exception:
                status.set(tr("Syntaxfarben konnten nicht aktualisiert werden · Bearbeitung bleibt verfügbar."))

        def schedule_highlighting(_event: Any = None) -> None:
            if dirty["highlight_timer"] is not None:
                try: win.after_cancel(dirty["highlight_timer"])
                except Exception: pass
            dirty["highlight_timer"] = win.after(280, apply_highlighting)

        def save_changes(show_message: bool = False) -> bool:
            if not dirty["value"]:
                if show_message:
                    messagebox.showinfo(APP_NAME, tr("Es gibt keine ungespeicherten Änderungen."), parent=win)
                return True
            if dirty["saving"]: return False
            dirty["saving"] = True
            try:
                encoded = editor.get("1.0", "end-1c").encode("utf-8")
                if len(encoded) > EDITOR_MAX_BYTES:
                    raise CryptoraError("Die bearbeitete Datei überschreitet das 16-MB-Limit des integrierten Editors.")
                self.replace_encrypted_entry(item, entry, encoded)
                dirty["value"] = False
                status.set(tr("Gespeichert und wieder verschlüsselt."))
                self.set_status(f"{Path(display_name).name} wurde verschlüsselt gespeichert.")
                if show_message:
                    messagebox.showinfo(APP_NAME, tr("Änderungen wurden verschlüsselt gespeichert."), parent=win)
                return True
            except Exception as exc:
                status.set(tr("Speichern fehlgeschlagen – Inhalt bleibt im Editor geöffnet."))
                if not getattr(self, "_auto_lock_in_progress", False):
                    self.show_safe_error(APP_NAME, "Editor speichern", exc, parent=win, safe_message=(str(exc) if isinstance(exc, CryptoraError) else None))
                return False
            finally:
                dirty["saving"] = False

        def schedule_save(_event: Any = None) -> None:
            if editor.edit_modified():
                editor.edit_modified(False)
                dirty["value"] = True
                status.set(tr("Änderungen erkannt · automatische Verschlüsselung nach kurzer Pause."))
                if dirty["timer"] is not None:
                    try: win.after_cancel(dirty["timer"])
                    except Exception: pass
                dirty["timer"] = win.after(1800, lambda: save_changes(False))
                schedule_highlighting()
                update_gutter()

        def insert_tab(_event: Any = None) -> str:
            editor.insert("insert", "    ")
            return "break"

        def insert_indented_newline(_event: Any = None) -> str:
            current_line = editor.get("insert linestart", "insert lineend")
            indent = re.match(r"[ \t]*", current_line).group(0) if current_line else ""
            editor.insert("insert", "\n" + indent)
            return "break"

        def find_next() -> None:
            query = find_var.get()
            if not query: return
            editor.tag_remove("search_hit", "1.0", "end")
            found = editor.search(query, editor.index("insert"), stopindex="end", nocase=True)
            if not found: found = editor.search(query, "1.0", stopindex="end", nocase=True)
            if found:
                finish = f"{found}+{len(query)}c"
                editor.tag_add("search_hit", found, finish)
                editor.mark_set("insert", finish)
                editor.see(found)
                editor.focus_set()
            else:
                status.set(tr("Suchtext nicht gefunden."))

        def replace_next() -> None:
            query = find_var.get()
            if not query: return
            find_next()
            ranges = editor.tag_ranges("search_hit")
            if ranges:
                editor.delete(ranges[0], ranges[1])
                editor.insert(ranges[0], replace_var.get())
                editor.tag_remove("search_hit", "1.0", "end")

        self.button(findbar, "Weiter", find_next).pack(side="left", padx=3)
        self.button(findbar, "Ersetzen", replace_next).pack(side="left", padx=(0, 8))
        editor.bind("<<Modified>>", schedule_save, add="+")
        editor.bind("<Tab>", insert_tab)
        editor.bind("<Return>", insert_indented_newline, add="+")
        editor.bind("<KeyRelease>", schedule_highlighting, add="+")
        editor.bind("<Control-s>", lambda _e: (save_changes(True), "break")[1])
        editor.bind("<Control-f>", lambda _e: (find_entry.focus_set(), "break")[1])
        editor.bind("<Control-h>", lambda _e: (replace_entry.focus_set(), "break")[1])
        find_entry.bind("<Return>", lambda _e: (find_next(), "break")[1])
        replace_entry.bind("<Return>", lambda _e: (replace_next(), "break")[1])

        footer = tk.Frame(win, bg=self.DARK["bg"])
        footer.pack(fill="x", padx=16, pady=(0, 12))
        tk.Label(footer, textvariable=status, bg=self.DARK["bg"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8), anchor="w").pack(side="left", fill="x", expand=True)
        self.button(footer, "Jetzt speichern", lambda: save_changes(True), primary=True).pack(side="left", padx=6)
        self.button(footer, "Schließen", lambda: close_editor(), primary=False).pack(side="right")

        def close_editor() -> bool:
            for key in ("timer", "highlight_timer"):
                if dirty[key] is not None:
                    try: win.after_cancel(dirty[key])
                    except Exception: pass
            if not save_changes(False): return False
            self.editor_closers.pop(win, None)
            win.destroy()
            return True

        self.editor_closers[win] = close_editor
        win.protocol("WM_DELETE_WINDOW", close_editor)
        self.after_idle(lambda w=win: self._install_quick_lock_bindings(w))
        update_gutter()
        apply_highlighting()
        editor.focus_set()

    def replace_encrypted_entry(self, item: dict[str, Any], entry: dict[str, Any], data: bytes) -> None:
        """Save edited text without creating an unencrypted temporary file."""
        if not self.master_key:
            raise CryptoraError("Der Tresor ist gesperrt.")
        replace_encrypted_entry_in_vault(self.vault_dir, self.master_key, self.manifest, entry, data)
        self.populate_tree()

    def open_image_viewer(self, data: bytes, display_name: str) -> None:
        """Image/GIF viewer with cached frames, cursor-anchored zoom and no per-wheel parsing."""
        if Image is None or ImageTk is None:
            raise CryptoraError("Für die Bildvorschau wird Pillow benötigt. Bitte die Installation reparieren.")

        win = tk.Toplevel(self)
        win.title(f"{display_name} · Cryptora")
        win.configure(bg=self.DARK["bg"])
        screen_w = max(640, int(win.winfo_screenwidth()))
        screen_h = max(480, int(win.winfo_screenheight()))
        # Start at a practical, console-like size and never exceed the available screen.
        initial_w = min(1100, max(520, screen_w - 80))
        initial_h = min(720, max(380, screen_h - 100))
        min_w = min(560, initial_w)
        min_h = min(360, initial_h)
        x = max(0, (screen_w - initial_w) // 2)
        y = max(0, (screen_h - initial_h) // 2)
        win.geometry(f"{initial_w}x{initial_h}+{x}+{y}")
        win.minsize(min_w, min_h)
        win.resizable(True, True)
        win.transient(self)
        self._register_viewer(win)

        toolbar = tk.Frame(win, bg=self.DARK["panel"], highlightbackground=self.DARK["border"], highlightthickness=1)
        toolbar.pack(fill="x", padx=12, pady=(10, 6))
        tk.Label(toolbar, text=display_name, bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 10), anchor="w").pack(side="left", padx=(10, 8), pady=8)
        frame_label = tk.Label(toolbar, text="BILD WIRD GELADEN …", bg=self.DARK["input"],
                               fg=self.DARK["accent"], font=("Consolas", 9, "bold"), padx=9, pady=5)
        frame_label.pack(side="left", padx=(0, 7))

        canvas_wrap = tk.Frame(win, bg=self.DARK["bg"])
        canvas_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 6))
        # Keep a normal arrow cursor. Zooming never switches to Tk's pan/move cursor.
        canvas = tk.Canvas(canvas_wrap, bg="#0D1117", highlightthickness=0, cursor="arrow")
        xbar = ttk.Scrollbar(canvas_wrap, orient="horizontal", command=canvas.xview)
        ybar = ttk.Scrollbar(canvas_wrap, orient="vertical", command=canvas.yview)
        canvas.configure(xscrollcommand=xbar.set, yscrollcommand=ybar.set)
        canvas.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        canvas_wrap.rowconfigure(0, weight=1)
        canvas_wrap.columnconfigure(0, weight=1)

        controlbar = tk.Frame(win, bg=self.DARK["panel"], highlightbackground=self.DARK["border"], highlightthickness=1)
        controlbar.pack(fill="x", padx=12, pady=(0, 10))
        state: dict[str, Any] = {
            "index": 0, "frame_count": 1, "animated": False,
            "zoom": 1.0, "fit_mode": True, "speed": 1.0,
            "playing": False, "loading": True,
            "source_frames": [], "frame_payloads": [], "durations": [100],
            "photos": [], "photo": None, "image_id": None,
            "rendered_width": 0, "rendered_height": 0,
            "after_id": None, "decode_poll_id": None,
            "decode_after_id": None, "preload_after_id": None, "zoom_after_id": None,
            "render_generation": 0, "pending_anchor": None,
            "render_resume": False, "resume_after_render": False,
            "decode_queue": queue.Queue(), "worker_thread": None,
        }
        win._cryptora_image_state = state  # type: ignore[attr-defined]
        win._cryptora_image_canvas = canvas  # type: ignore[attr-defined]
        win._cryptora_frame_label = frame_label  # type: ignore[attr-defined]

        previous_button = self.button(controlbar, "← Frame", lambda: previous_frame())
        previous_button.pack(side="left", padx=(8, 3), pady=5)
        play_button = self.button(controlbar, "Wird geladen …", lambda: toggle_playback(), primary=True)
        play_button.pack(side="left", padx=3, pady=5)
        next_button = self.button(controlbar, "Frame →", lambda: next_frame_manual())
        next_button.pack(side="left", padx=3, pady=5)
        tk.Label(controlbar, text="Geschwindigkeit", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=(14, 5))
        speed_var = tk.StringVar(value="1.0×")
        speed_combo = ttk.Combobox(controlbar, textvariable=speed_var,
                                   values=("0.5×", "0.75×", "1.0×", "1.25×", "1.5×", "2.0×"),
                                   state="disabled", width=7)
        speed_combo.pack(side="left", padx=3, pady=5)
        # Keep the control strip compact: the actual buttons and speed selector
        # must remain visible even on smaller notebook displays.

        def update_counter() -> None:
            partial_suffix = " · TEILWEISE" if state.get("partial", False) else ""
            if state["animated"]:
                frame_label.configure(text=f"FRAME {state['index'] + 1:03d} / {state['frame_count']:03d}{partial_suffix}")
            else:
                frame_label.configure(text=f"STANDBILD · {state['source_width']} × {state['source_height']} PX{partial_suffix}")

        def pause_animation() -> None:
            state["playing"] = False
            if state["after_id"] is not None:
                try:
                    win.after_cancel(state["after_id"])
                except tk.TclError:
                    pass
                state["after_id"] = None
            if state["animated"] and not state["loading"]:
                play_button.configure(text="▶ Wiedergabe")

        def set_canvas_photo(photo: Any, *, rebuild_view: bool = False,
                            reset_view: bool = False, anchor: Any = None) -> None:
            state["photo"] = photo  # Keep a strong reference for Tk.
            if state["image_id"] is None:
                state["image_id"] = canvas.create_image(0, 0, anchor="center", image=photo)
                rebuild_view = True
            else:
                canvas.itemconfigure(state["image_id"], image=photo)
            if rebuild_view:
                apply_image_geometry(reset_view=reset_view, anchor=anchor)
            update_counter()

        def apply_image_geometry(*, reset_view: bool = False, anchor: Any = None) -> None:
            if state["image_id"] is None or not win.winfo_exists():
                return
            canvas.update_idletasks()
            viewport_w = max(1, canvas.winfo_width())
            viewport_h = max(1, canvas.winfo_height())
            image_w = max(1, int(state["rendered_width"]))
            image_h = max(1, int(state["rendered_height"]))
            region_w = max(viewport_w, image_w)
            region_h = max(viewport_h, image_h)
            canvas.configure(scrollregion=(0, 0, region_w, region_h))
            center_x = region_w / 2
            center_y = region_h / 2
            canvas.coords(state["image_id"], center_x, center_y)
            if reset_view:
                canvas.xview_moveto(0)
                canvas.yview_moveto(0)
            elif anchor is not None:
                rel_x, rel_y, screen_x, screen_y = anchor
                left = center_x - image_w / 2
                top = center_y - image_h / 2
                target_x = left + rel_x * image_w
                target_y = top + rel_y * image_h
                max_left = max(0, region_w - viewport_w)
                max_top = max(0, region_h - viewport_h)
                view_left = max(0.0, min(float(max_left), target_x - screen_x))
                view_top = max(0.0, min(float(max_top), target_y - screen_y))
                canvas.xview_moveto(view_left / max(1, region_w))
                canvas.yview_moveto(view_top / max(1, region_h))

        def schedule_next_frame() -> None:
            if not state["animated"] or not state["playing"] or state["loading"] or not win.winfo_exists():
                return
            speed = max(0.25, min(4.0, float(state["speed"])))
            duration = int(state["durations"][state["index"]])
            delay = int(duration / speed)
            state["after_id"] = win.after(max(10, min(2000, delay)), advance_frame)

        def advance_frame() -> None:
            state["after_id"] = None
            if not state["playing"] or state["loading"] or not win.winfo_exists():
                return
            next_index = (int(state["index"]) + 1) % int(state["frame_count"])
            photos = state["photos"]
            if next_index >= len(photos) or photos[next_index] is None:
                pause_animation()
                return
            state["index"] = next_index
            # All frames have identical dimensions. Swapping the cached Tk image is
            # intentionally the only work done per animation tick.
            set_canvas_photo(photos[next_index], rebuild_view=False)
            schedule_next_frame()

        def start_animation() -> None:
            if not state["animated"] or state["loading"]:
                return
            photos = state["photos"]
            if not photos or len(photos) != state["frame_count"] or any(photo is None for photo in photos):
                return
            state["playing"] = True
            play_button.configure(text="Ⅱ Pause")
            schedule_next_frame()

        def toggle_playback() -> None:
            if not state["animated"] or state["loading"]:
                return
            if state["playing"]:
                pause_animation()
            else:
                start_animation()

        def set_frame(index: int) -> None:
            if not state["animated"] or state["loading"]:
                return
            state["index"] = index % int(state["frame_count"])
            photo = state["photos"][state["index"]]
            if photo is not None:
                set_canvas_photo(photo, rebuild_view=False)
            if state["playing"]:
                if state["after_id"] is not None:
                    try:
                        win.after_cancel(state["after_id"])
                    except tk.TclError:
                        pass
                    state["after_id"] = None
                schedule_next_frame()

        def previous_frame() -> None:
            if state["animated"]:
                set_frame(int(state["index"]) - 1)

        def next_frame_manual() -> None:
            if state["animated"]:
                set_frame(int(state["index"]) + 1)

        def calculate_render_size() -> tuple[int, int]:
            sources = state["source_frames"]
            if not sources:
                return 1, 1
            source_w, source_h = sources[0].size
            count = max(1, int(state["frame_count"]))
            requested = max(0.10, min(5.0, float(state["zoom"])))
            # Keep both the source cache and the displayed animation bounded.
            total_pixel_budget = 40_000_000 if count == 1 else 24_000_000
            max_per_frame = max(1, total_pixel_budget // count)
            limit_scale = (max_per_frame / max(1, source_w * source_h)) ** 0.5
            scale = min(requested, 8000 / max(1, source_w), 8000 / max(1, source_h), limit_scale)
            return max(1, int(source_w * scale)), max(1, int(source_h * scale))

        def render_cached_frames(*, reset_view: bool = False, anchor: Any = None,
                                 resume: bool | None = None) -> None:
            """Resize already-decoded frames in short UI batches; never re-run the GIF parser on zoom."""
            if (not state["source_frames"] or not win.winfo_exists()
                    or any(frame is None for frame in state["source_frames"])):
                return
            was_playing = bool(state["playing"] or state.get("render_resume", False)) if resume is None else bool(resume)
            pause_animation()
            state["loading"] = True
            state["render_resume"] = was_playing
            old_preload_id = state.get("preload_after_id")
            if old_preload_id is not None:
                try:
                    win.after_cancel(old_preload_id)
                except tk.TclError:
                    pass
                state["preload_after_id"] = None
            state["render_generation"] += 1
            generation = state["render_generation"]
            state["photos"] = [None] * int(state["frame_count"])
            target_w, target_h = calculate_render_size()
            state["rendered_width"] = target_w
            state["rendered_height"] = target_h
            state["render_anchor"] = anchor
            state["render_reset_view"] = reset_view
            current = min(int(state["index"]), int(state["frame_count"]) - 1)
            order = [current] + [idx for idx in range(int(state["frame_count"])) if idx != current]
            order_index = 0

            def render_chunk() -> None:
                nonlocal order_index
                state["preload_after_id"] = None
                if not win.winfo_exists() or generation != state["render_generation"]:
                    return
                stop = min(len(order), order_index + 4)
                while order_index < stop:
                    frame_index = order[order_index]
                    source_frame = state["source_frames"][frame_index]
                    if source_frame.size == (target_w, target_h):
                        rendered = source_frame
                    else:
                        rendered = source_frame.resize((target_w, target_h), Image.Resampling.LANCZOS)
                    photo = ImageTk.PhotoImage(rendered, master=win)
                    state["photos"][frame_index] = photo
                    if frame_index == current:
                        set_canvas_photo(
                            photo, rebuild_view=True,
                            reset_view=bool(state["render_reset_view"]),
                            anchor=state.get("render_anchor"),
                        )
                        state["render_anchor"] = None
                    order_index += 1
                if order_index < len(order):
                    state["preload_after_id"] = win.after(1, render_chunk)
                    return
                state["loading"] = False
                state["render_anchor"] = None
                state["render_resume"] = False
                update_counter()
                if was_playing and state["animated"]:
                    start_animation()
                elif state["animated"]:
                    play_button.configure(text="▶ Wiedergabe")

            render_chunk()

        def queue_zoom_render(anchor: Any = None) -> None:
            if state["zoom_after_id"] is not None:
                try:
                    win.after_cancel(state["zoom_after_id"])
                except tk.TclError:
                    pass
            state["pending_anchor"] = anchor
            was_playing = bool(state["playing"] or state.get("render_resume", False)
                               or state.get("resume_after_render", False))
            state["resume_after_render"] = was_playing
            def run_zoom() -> None:
                state["zoom_after_id"] = None
                should_resume = bool(state.get("resume_after_render", False))
                state["resume_after_render"] = False
                render_cached_frames(anchor=state.pop("pending_anchor", None), resume=should_resume)
            state["zoom_after_id"] = win.after(55, run_zoom)

        def change_zoom(factor: float, anchor: Any = None) -> None:
            if not state["source_frames"] or any(frame is None for frame in state["source_frames"]):
                return
            old_zoom = float(state["zoom"])
            new_zoom = max(0.08, min(5.0, old_zoom * factor))
            if abs(new_zoom - old_zoom) < 0.0005:
                return
            state["zoom"] = new_zoom
            state["fit_mode"] = False
            queue_zoom_render(anchor)

        def fit_to_window() -> None:
            if (not state["source_frames"]
                    or any(frame is None for frame in state["source_frames"])):
                state["fit_mode"] = True
                return
            if state["zoom_after_id"] is not None:
                try:
                    win.after_cancel(state["zoom_after_id"])
                except tk.TclError:
                    pass
                state["zoom_after_id"] = None
                state["pending_anchor"] = None
            win.update_idletasks()
            source_w, source_h = state["source_frames"][0].size
            available_w = max(160, canvas.winfo_width() - 24)
            available_h = max(160, canvas.winfo_height() - 24)
            state["zoom"] = min(1.0, available_w / max(1, source_w), available_h / max(1, source_h))
            state["fit_mode"] = True
            render_cached_frames(reset_view=True, resume=bool(state["playing"] or state.get("render_resume", False)))

        def zoom_anchor_from_event(event: Any) -> Any:
            if state["image_id"] is None or not state["rendered_width"] or not state["rendered_height"]:
                return None
            coordinates = canvas.coords(state["image_id"])
            if len(coordinates) < 2:
                return None
            center_x, center_y = coordinates[0], coordinates[1]
            image_left = center_x - state["rendered_width"] / 2
            image_top = center_y - state["rendered_height"] / 2
            pointer_x = canvas.canvasx(event.x)
            pointer_y = canvas.canvasy(event.y)
            rel_x = max(0.0, min(1.0, (pointer_x - image_left) / max(1, state["rendered_width"])))
            rel_y = max(0.0, min(1.0, (pointer_y - image_top) / max(1, state["rendered_height"])))
            return rel_x, rel_y, int(event.x), int(event.y)

        def on_wheel(event: Any) -> str:
            delta = int(getattr(event, "delta", 0) or 0)
            if delta:
                factor = 1.08 ** (delta / 120.0)
            else:
                factor = 1.08 if getattr(event, "num", 0) == 4 else (1 / 1.08)
            self._activity()
            change_zoom(factor, zoom_anchor_from_event(event))
            return "break"

        def update_speed(_event: Any = None) -> None:
            value = speed_var.get().replace("×", "").replace(",", ".").strip()
            try:
                state["speed"] = max(0.25, min(4.0, float(value)))
            except ValueError:
                state["speed"] = 1.0
            if state["playing"]:
                if state["after_id"] is not None:
                    try:
                        win.after_cancel(state["after_id"])
                    except tk.TclError:
                        pass
                    state["after_id"] = None
                schedule_next_frame()

        speed_combo.bind("<<ComboboxSelected>>", update_speed)
        speed_combo.bind("<Return>", lambda _event: (update_speed(), "break")[1])

        def on_canvas_configure(_event: Any = None) -> None:
            if state["fit_mode"] and state["source_frames"] and not state["loading"]:
                fit_to_window()
            else:
                apply_image_geometry()

        def on_decode_result() -> None:
            state["decode_poll_id"] = None
            try:
                result = state["decode_queue"].get_nowait()
            except queue.Empty:
                if win.winfo_exists():
                    state["decode_poll_id"] = win.after(25, on_decode_result)
                return
            if not win.winfo_exists():
                return
            status, value = result
            if status != "ok":
                state["loading"] = False
                frame_label.configure(text="BILD KONNTE NICHT GELADEN WERDEN", fg=self.DARK["danger"])
                play_button.configure(text="Nicht verfügbar", state="disabled")
                self.show_safe_error(APP_NAME, "Bildvorschau", value, parent=win)
                return
            payloads = value.get("frames", [])
            durations = value.get("durations", [])
            count = len(payloads)
            if count < 1 or count > 300 or len(durations) != count:
                state["loading"] = False
                raise CryptoraError("Die Bild- oder GIF-Frames sind unvollständig.")
            state["frame_count"] = count
            state["partial"] = bool(value.get("partial", False))
            state["animated"] = bool(value.get("animated", False) and count > 1)
            state["durations"] = [max(20, min(2000, int(x))) for x in durations]
            state["source_width"] = int(value.get("original_width", value.get("width", 0)))
            state["source_height"] = int(value.get("original_height", value.get("height", 0)))
            state["source_frames"] = [None] * count
            state["frame_payloads"] = list(payloads)
            frame_label.configure(fg=self.DARK["warning"] if state["partial"] else self.DARK["accent"])
            if state["partial"]:
                self.set_status("GIF-Vorschau teilweise geladen; nur lesbare Frames werden angezeigt.")
            if state["animated"]:
                previous_button.configure(state="normal")
                next_button.configure(state="normal")
                play_button.configure(state="normal", text="Ⅱ Pause")
                speed_combo.configure(state="readonly")
            else:
                previous_button.pack_forget()
                next_button.pack_forget()
                play_button.pack_forget()
                speed_combo.pack_forget()
                # Remove the now-unneeded speed caption next to the combo.
                for child in controlbar.winfo_children():
                    if isinstance(child, tk.Label) and child.cget("text") == "Geschwindigkeit":
                        child.pack_forget()
                frame_label.configure(text="STANDBILD WIRD VORBEREITET …")
                controlbar.pack_forget()

            decode_index = 0
            def decode_chunk() -> None:
                nonlocal decode_index
                state["decode_after_id"] = None
                if not win.winfo_exists():
                    return
                stop = min(count, decode_index + 4)
                while decode_index < stop:
                    try:
                        encoded = state["frame_payloads"][decode_index]
                        raw = base64.b64decode(encoded, validate=True)
                        with Image.open(io.BytesIO(raw)) as decoded:
                            decoded.load()
                            state["source_frames"][decode_index] = decoded.convert("RGBA")
                    except Exception:
                        state["loading"] = False
                        pause_animation()
                        frame_label.configure(text="FRAME-DECODIERUNG FEHLGESCHLAGEN", fg=self.DARK["danger"])
                        play_button.configure(text="Nicht verfügbar", state="disabled")
                        self.show_safe_error(APP_NAME, "Bildvorschau", "Ein vorbereiteter Bild-Frame konnte nicht dargestellt werden. Die Quelldatei ist möglicherweise beschädigt.", parent=win)
                        return
                    state["frame_payloads"][decode_index] = None
                    decode_index += 1
                if decode_index < count:
                    state["decode_after_id"] = win.after(1, decode_chunk)
                    return
                state["frame_payloads"] = []
                state["loading"] = False
                first = state["source_frames"][0]
                source_w, source_h = first.size
                win.update_idletasks()
                available_w = max(160, canvas.winfo_width() - 24)
                available_h = max(160, canvas.winfo_height() - 24)
                state["zoom"] = min(1.0, available_w / max(1, source_w), available_h / max(1, source_h))
                state["fit_mode"] = True
                render_cached_frames(reset_view=True, resume=bool(state["animated"]))
            state["decode_after_id"] = win.after(1, decode_chunk)

        def worker_decode() -> None:
            try:
                # One isolated parser process returns metadata and all frames. Mouse-wheel
                # zoom will work only from this cache and never starts another parser.
                result = run_parser_worker("image_bundle", data, {
                    "max_width": 8000,
                    "max_height": 8000,
                    "max_total_pixels": 24_000_000,
                }, timeout=90)
                state["decode_queue"].put(("ok", result))
            except Exception as exc:
                state["decode_queue"].put(("error", exc))

        def close_image_resources(event: Any) -> None:
            if event.widget is not win:
                return
            state["render_generation"] += 1
            for key in ("after_id", "decode_poll_id", "decode_after_id", "preload_after_id", "zoom_after_id"):
                callback_id = state.get(key)
                if callback_id is not None:
                    try:
                        win.after_cancel(callback_id)
                    except tk.TclError:
                        pass
                    state[key] = None
            state["playing"] = False
            state["source_frames"] = []
            state["frame_payloads"] = []
            state["photos"] = []
            state["photo"] = None

        canvas.bind("<MouseWheel>", on_wheel)
        canvas.bind("<Button-4>", on_wheel)
        canvas.bind("<Button-5>", on_wheel)
        canvas.bind("<Configure>", on_canvas_configure)
        win.bind("<Control-plus>", lambda _e: (change_zoom(1.12), "break")[1])
        win.bind("<Control-equal>", lambda _e: (change_zoom(1.12), "break")[1])
        win.bind("<Control-minus>", lambda _e: (change_zoom(1 / 1.12), "break")[1])
        win.bind("<Control-Key-0>", lambda _e: (fit_to_window(), "break")[1])
        win.bind("<space>", lambda _e: (toggle_playback(), "break")[1])
        win.bind("<Left>", lambda _e: (previous_frame(), "break")[1])
        win.bind("<Right>", lambda _e: (next_frame_manual(), "break")[1])
        win.bind("<Escape>", lambda _e: (win.destroy(), "break")[1])
        win.bind("<Destroy>", close_image_resources, add="+")
        win._cryptora_zoom_by = change_zoom  # type: ignore[attr-defined]
        win._cryptora_fit = fit_to_window  # type: ignore[attr-defined]
        win._cryptora_play_button = play_button  # type: ignore[attr-defined]
        win._cryptora_controlbar = controlbar  # type: ignore[attr-defined]
        win._cryptora_speed_combo = speed_combo  # type: ignore[attr-defined]
        win._cryptora_initial_size = (initial_w, initial_h)  # type: ignore[attr-defined]

        # Decode in a background process and poll its result from Tk's main thread.
        # Tk itself is never called from the worker thread.
        state["worker_thread"] = threading.Thread(target=worker_decode, name="CryptoraImageDecode", daemon=True)
        state["worker_thread"].start()
        state["decode_poll_id"] = win.after(25, on_decode_result)

    def open_pdf_viewer(self, data: bytes, display_name: str) -> None:
        info = run_parser_worker("pdf_info", data, timeout=45)
        page_count = int(info.get("pages", 0))
        if page_count < 1 or page_count > 500:
            raise CryptoraError("Die PDF-Datei hat eine nicht unterstützte Seitenzahl (1 bis 500 Seiten).")
        win = tk.Toplevel(self)
        win.title(f"{display_name} · Cryptora PDF")
        win.configure(bg=self.DARK["bg"])
        win.geometry("1050x820")
        self._register_viewer(win)
        page_state = {"index": 0, "photo": None}
        header = tk.Frame(win, bg=self.DARK["bg"])
        header.pack(fill="x", padx=16, pady=10)
        label = tk.Label(header, text="", bg=self.DARK["bg"], fg=self.DARK["text"], font=("Segoe UI", 10))
        label.pack(side="left")
        body = tk.Label(win, bg=self.DARK["bg"])
        body.pack(fill="both", expand=True, padx=10, pady=8)

        def show_page() -> None:
            result = run_parser_worker("pdf_page", data, {"index": page_state["index"]}, timeout=45)
            png = base64.b64decode(result["png"], validate=True)
            photo = tk.PhotoImage(data=base64.b64encode(png))
            body.configure(image=photo)
            body.image = photo
            page_state["photo"] = photo
            label.configure(text=f"{display_name} · Seite {page_state['index'] + 1} / {page_count}")

        def previous() -> None:
            if page_state["index"] > 0:
                page_state["index"] -= 1
                show_page()

        def next_page() -> None:
            if page_state["index"] + 1 < page_count:
                page_state["index"] += 1
                show_page()

        self.button(header, "← Zurück", previous).pack(side="right", padx=4)
        self.button(header, "Weiter →", next_page).pack(side="right", padx=4)
        show_page()

    def open_docx_viewer(self, item: dict[str, Any], entry: dict[str, Any], data: bytes, display_name: str) -> None:
        if self._focus_existing_editor(entry):
            return
        if len(data) > 32 * 1024 * 1024:
            raise CryptoraError("Das Word-Dokument ist für die integrierte Vorschau zu groß (maximal 32 MiB).")
        preview_text = str(run_parser_worker("docx_preview", data, timeout=45).get("text", ""))

        win = tk.Toplevel(self)
        win._cryptora_entry = entry  # type: ignore[attr-defined]
        win.title(f"{display_name} · Cryptora Word")
        win.configure(bg=self.DARK["bg"])
        win.geometry("900x720")
        self._register_viewer(win)
        tk.Label(win, text=display_name, bg=self.DARK["bg"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 12)).pack(anchor="w", padx=18, pady=(14, 8))
        tk.Label(win, text="Lesemodus + Text ergänzen. Cryptora lässt bestehende Absätze und Dokumentelemente unangetastet und fügt neue Absätze am Ende hinzu.",
                 bg=self.DARK["bg"], fg=self.DARK["muted"], font=("Segoe UI", 8), wraplength=850,
                 justify="left").pack(anchor="w", padx=18, pady=(0, 8))
        preview = tk.Text(win, wrap="word", bg=self.DARK["input"], fg=self.DARK["text"],
                          relief="flat", font=("Segoe UI", 10), padx=12, pady=12)
        preview.pack(fill="both", expand=True, padx=18, pady=(0, 10))
        preview.insert("1.0", preview_text or "(Das Dokument enthält keine auslesbaren Textabsätze.)")
        preview.configure(state="disabled")
        tk.Label(win, text="Text am Dokumentende hinzufügen", bg=self.DARK["bg"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 9)).pack(anchor="w", padx=18)
        add_text = tk.Text(win, height=5, wrap="word", bg=self.DARK["input"], fg=self.DARK["text"],
                           insertbackground=self.DARK["text"], relief="flat", padx=10, pady=8)
        add_text.pack(fill="x", padx=18, pady=8)
        working_data = {"data": data}
        save_confirmed = {"value": False}
        revision_backup_created = {"value": False}
        status = tk.StringVar(value="DOCX-Vorschau. Keine vollständige Word-Funktionsoberfläche.")
        tk.Label(win, textvariable=status, bg=self.DARK["bg"], fg=self.DARK["muted"],
                 font=("Segoe UI", 8)).pack(anchor="w", padx=18)

        def save_append() -> bool:
            extra = add_text.get("1.0", "end-1c")
            if not extra.strip():
                status.set("Kein zusätzlicher Text eingegeben.")
                return True
            if not save_confirmed["value"]:
                proceed = messagebox.askyesno(APP_NAME, "Cryptora unterstützt hier nur das Ergänzen neuer Textabsätze. Bei komplexen Dokumentfunktionen (z. B. Kommentaren, Formularfeldern oder speziellen Add-ins) kann die Bibliothek nicht alle Eigenschaften erhalten. Erstelle vorher eine externe Sicherung. Trotzdem speichern?", parent=win)
                if not proceed:
                    return False
                save_confirmed["value"] = True
            try:
                if not revision_backup_created["value"]:
                    backup_path = create_encrypted_revision_backup(self.vault_dir, self.master_key, self.manifest, item, entry, working_data["data"])
                    revision_backup_created["value"] = True
                    status.set(f"Verschlüsselte Vorversion gesichert: {backup_path}")
                result = run_parser_worker("docx_append", working_data["data"], {"text": extra}, timeout=45)
                updated_bytes = base64.b64decode(result["output"], validate=True)
                self.replace_encrypted_entry(item, entry, updated_bytes)
                working_data["data"] = updated_bytes
                add_text.delete("1.0", "end")
                status.set("Zusatztext gespeichert und wieder verschlüsselt.")
                messagebox.showinfo(APP_NAME, "Der zusätzliche Text wurde in Cryptora gespeichert.", parent=win)
                return True
            except Exception as exc:
                status.set("Speichern fehlgeschlagen. Dein Eingabetext bleibt sichtbar.")
                self.show_safe_error(APP_NAME, "Word-Datei speichern", exc, parent=win)
                return False

        self.button(win, "Zusatztext verschlüsselt speichern", save_append, primary=True).pack(anchor="e", padx=18, pady=12)

        def close_docx() -> bool:
            if add_text.get("1.0", "end-1c").strip():
                choice = messagebox.askyesnocancel(APP_NAME, "Es gibt noch nicht gespeicherten Zusatztext. Jetzt verschlüsselt speichern?", parent=win)
                if choice is None:
                    return False
                if choice and not save_append():
                    return False
            self.editor_closers.pop(win, None)
            win.destroy()
            return True

        self.editor_closers[win] = close_docx
        win.protocol("WM_DELETE_WINDOW", close_docx)

    def open_xlsx_viewer(self, item: dict[str, Any], entry: dict[str, Any], data: bytes, display_name: str) -> None:
        if self._focus_existing_editor(entry):
            return
        if len(data) > 32 * 1024 * 1024:
            raise CryptoraError("Die Excel-Datei ist für die integrierte Vorschau zu groß (maximal 32 MiB).")
        info = run_parser_worker("xlsx_preview", data, timeout=60)
        sheetnames = [str(x) for x in info.get("sheetnames", [])]
        if not sheetnames:
            raise CryptoraError("Die Excel-Arbeitsmappe enthält keine Tabellenblätter.")
        win = tk.Toplevel(self)
        win._cryptora_entry = entry  # type: ignore[attr-defined]
        win.title(f"{display_name} · Cryptora Excel")
        win.configure(bg=self.DARK["bg"])
        win.geometry("1050x720")
        self._register_viewer(win)
        bar = tk.Frame(win, bg=self.DARK["bg"])
        bar.pack(fill="x", padx=14, pady=12)
        tk.Label(bar, text=display_name, bg=self.DARK["bg"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 11)).pack(side="left", padx=(0, 18))
        sheet_var = tk.StringVar(value=sheetnames[0])
        sheet_combo = ttk.Combobox(bar, textvariable=sheet_var, values=sheetnames, state="readonly", width=24)
        sheet_combo.pack(side="left")
        columns = tuple(str(i) for i in range(1, 21))
        table = ttk.Treeview(win, columns=columns, show="headings", height=17)
        for col in range(1, 21):
            table.heading(str(col), text=chr(64 + col))
            table.column(str(col), width=95, minwidth=65, stretch=True)
        table.pack(fill="both", expand=True, padx=14, pady=(0, 10))
        tk.Label(win, text="Zelle bearbeiten (z. B. B2). Werte/Zahlen/Formeln eingeben; keine erweiterten Excel-Funktionen.",
                 bg=self.DARK["bg"], fg=self.DARK["muted"], font=("Segoe UI", 8)).pack(anchor="w", padx=14)
        editbar = tk.Frame(win, bg=self.DARK["bg"])
        editbar.pack(fill="x", padx=14, pady=10)
        address = tk.Entry(editbar, width=9, bg=self.DARK["input"], fg=self.DARK["text"], insertbackground=self.DARK["text"], relief="flat")
        address.insert(0, "A1")
        address.pack(side="left", ipady=7, padx=(0, 8))
        value_entry = tk.Entry(editbar, bg=self.DARK["input"], fg=self.DARK["text"], insertbackground=self.DARK["text"], relief="flat")
        value_entry.pack(side="left", fill="x", expand=True, ipady=7, padx=(0, 8))
        dirty = {"value": False}
        edits: dict[tuple[str, str], Any] = {}
        working_data = {"data": data}
        status = tk.StringVar(value="Vorschau der ersten 100 Zeilen und 20 Spalten. Änderungen werden nur nach Speichern übernommen.")
        tk.Label(win, textvariable=status, bg=self.DARK["bg"], fg=self.DARK["muted"], font=("Segoe UI", 8)).pack(anchor="w", padx=14)

        def show_sheet(*_args: Any) -> None:
            table.delete(*table.get_children())
            result = run_parser_worker("xlsx_sheet", working_data["data"], {"sheet": sheet_var.get()}, timeout=45)
            for row_index, values in enumerate(result.get("rows", []), start=1):
                adjusted = list(values)[:20]
                adjusted += [""] * (20 - len(adjusted))
                for (sheet_name, cell_ref), cell_value in edits.items():
                    if sheet_name != sheet_var.get():
                        continue
                    match = re.fullmatch(r"([A-Z]{1,3})([1-9][0-9]{0,6})", cell_ref)
                    if not match or int(match.group(2)) != row_index:
                        continue
                    col_num = 0
                    for ch in match.group(1):
                        col_num = col_num * 26 + ord(ch) - 64
                    if 1 <= col_num <= 20:
                        adjusted[col_num - 1] = str(cell_value)[:100]
                table.insert("", "end", iid=f"r{row_index}", values=adjusted)

        def load_selected_cell(_event: Any = None) -> None:
            sel = table.selection()
            if not sel:
                return
            row_num = int(sel[0][1:])
            address.delete(0, "end")
            address.insert(0, f"A{row_num}")
            value_entry.delete(0, "end")
            current = edits.get((sheet_var.get(), f"A{row_num}"))
            if current is None:
                values = table.item(sel[0], "values")
                current = values[0] if values else ""
            if current is not None:
                value_entry.insert(0, str(current))

        def parse_cell_value(raw: str) -> Any:
            if raw.startswith("="):
                return raw
            try:
                return float(raw) if "." in raw else int(raw)
            except ValueError:
                return raw

        def apply_cell() -> None:
            try:
                cell_ref = address.get().strip().upper()
                match = re.fullmatch(r"([A-Z]{1,3})([1-9][0-9]{0,6})", cell_ref)
                if not match:
                    raise CryptoraError("Bitte eine gültige Excel-Zelladresse angeben, zum Beispiel B2.")
                col_num = 0
                for ch in match.group(1):
                    col_num = col_num * 26 + ord(ch) - 64
                row_num = int(match.group(2))
                if row_num > 1_000_000 or col_num > 16_384:
                    raise CryptoraError("Zelladresse außerhalb des Excel-Bereichs.")
                edits[(sheet_var.get(), cell_ref)] = parse_cell_value(value_entry.get())
                dirty["value"] = True
                show_sheet()
                status.set(f"{cell_ref} geändert. Noch nicht gespeichert.")
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Excel-Zelle bearbeiten", exc, parent=win)

        save_confirmed = {"value": False}
        def save_book() -> bool:
            if not dirty["value"]:
                return True
            if not save_confirmed["value"]:
                proceed = messagebox.askyesno(APP_NAME, "Cryptora kann hier einfache Zellwerte ändern, bietet aber keine vollständigen Excel-Funktionen. Nicht unterstützte Erweiterungen oder Sonderfunktionen können beim Speichern verloren gehen. Eine verschlüsselte Vorversion wird im Tresor behalten. Trotzdem speichern?", parent=win)
                if not proceed:
                    return False
                save_confirmed["value"] = True
            try:
                backup_name = create_encrypted_revision_backup(self.vault_dir, self.master_key, self.manifest, item, entry,
                                                                working_data["data"], suffix="VorExcelBearbeitung")
                result = run_parser_worker("xlsx_apply", working_data["data"], {
                    "edits": [{"sheet": sheet, "cell": cell, "value": value} for (sheet, cell), value in edits.items()]
                }, timeout=60)
                updated = base64.b64decode(result["output"], validate=True)
                self.replace_encrypted_entry(item, entry, updated)
                working_data["data"] = updated
                edits.clear()
                dirty["value"] = False
                status.set(f"Arbeitsmappe verschlüsselt gespeichert · Vorversion: {backup_name}")
                messagebox.showinfo(APP_NAME, "Die Arbeitsmappe wurde in Cryptora gespeichert. Eine verschlüsselte Vorversion wurde ebenfalls angelegt.", parent=win)
                show_sheet()
                return True
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Excel-Datei speichern", exc, parent=win)
                return False

        self.button(editbar, "Zelle übernehmen", apply_cell).pack(side="left", padx=(0, 8))
        self.button(editbar, "Verschlüsselt speichern", save_book, primary=True).pack(side="left")
        def close_xlsx() -> bool:
            if dirty["value"]:
                choice = messagebox.askyesnocancel(APP_NAME, "Es gibt nicht gespeicherte Excel-Änderungen. Jetzt verschlüsselt speichern?", parent=win)
                if choice is None:
                    return False
                if choice and not save_book():
                    return False
            self.editor_closers.pop(win, None)
            win.destroy()
            return True

        self.editor_closers[win] = close_xlsx
        win.protocol("WM_DELETE_WINDOW", close_xlsx)
        table.bind("<<TreeviewSelect>>", load_selected_cell)
        sheet_combo.bind("<<ComboboxSelected>>", show_sheet)
        show_sheet()

    def open_pptx_viewer(self, data: bytes, display_name: str) -> None:
        slides = extract_pptx_slides(data)
        win = tk.Toplevel(self)
        win.title(f"{display_name} · Cryptora PowerPoint")
        win.configure(bg=self.DARK["bg"])
        win.geometry("1000x760")
        self._register_viewer(win)
        state = {"slide": 0, "image": 0, "photo": None}
        head = tk.Frame(win, bg=self.DARK["bg"])
        head.pack(fill="x", padx=16, pady=12)
        slide_label = tk.Label(head, text="", bg=self.DARK["bg"], fg=self.DARK["text"], font=("Segoe UI Semibold", 10))
        slide_label.pack(side="left")
        image_label = tk.Label(win, bg=self.DARK["bg"])
        image_label.pack(fill="both", expand=True, padx=14, pady=8)
        text_box = tk.Text(win, height=6, wrap="word", bg=self.DARK["input"], fg=self.DARK["text"], relief="flat", padx=10, pady=8)
        text_box.pack(fill="x", padx=14, pady=(0, 10))

        def render_slide() -> None:
            current = slides[state["slide"]]
            image_blobs = current["images"]
            if image_blobs:
                state["image"] = min(state["image"], len(image_blobs) - 1)
                try:
                    photo = tk.PhotoImage(data=base64.b64encode(image_blobs[state["image"]]))
                    image_label.configure(image=photo, text="")
                    image_label.image = photo
                    state["photo"] = photo
                except Exception:
                    image_label.configure(image="", text="Bildobjekt kann nicht angezeigt werden.", fg=self.DARK["muted"])
            else:
                image_label.configure(image="", text="Keine eingebettete Bilddatei auf dieser Folie.", fg=self.DARK["muted"])
            text_box.configure(state="normal")
            text_box.delete("1.0", "end")
            text_box.insert("1.0", current["text"] or "(Kein auslesbarer Folientext)")
            text_box.configure(state="disabled")
            slide_label.configure(text=f"Folie {state['slide'] + 1}/{len(slides)} · Bild {state['image'] + 1}/{max(1, len(image_blobs))}")

        def previous_image() -> None:
            if state["image"] > 0:
                state["image"] -= 1
                render_slide()
            elif state["slide"] > 0:
                state["slide"] -= 1
                state["image"] = 0
                render_slide()

        def next_image() -> None:
            count = len(slides[state["slide"]]["images"])
            if state["image"] + 1 < count:
                state["image"] += 1
            elif state["slide"] + 1 < len(slides):
                state["slide"] += 1
                state["image"] = 0
            render_slide()

        self.button(head, "← Zurück", previous_image).pack(side="right", padx=3)
        self.button(head, "Weiter →", next_image, primary=True).pack(side="right", padx=3)
        win.bind("<Left>", lambda _e: previous_image())
        win.bind("<Right>", lambda _e: next_image())
        if not slides:
            slide_label.configure(text="Die Präsentation enthält keine Folien.")
        else:
            render_slide()

    def set_status(self, text: str) -> None:
        self.status_var.set(text)

    def show_safe_error(self, title: str, context: str, exc: BaseException,
                        parent: tk.Widget | None = None, safe_message: str | None = None) -> None:
        if safe_message:
            message = safe_message
        elif isinstance(exc, CryptoraError):
            message = str(exc)
        else:
            reference = write_error_log(self.data_root, context, exc)
            message = f"{context} ist fehlgeschlagen. Technische Details wurden lokal protokolliert (Fehler-ID {reference})."
        messagebox.showerror(title, message, parent=parent or self)

    def choose_files(self) -> None:
        paths = filedialog.askopenfilenames(parent=self, title="Dateien für Cryptora auswählen")
        if paths:
            self.import_paths([Path(x) for x in paths])

    def choose_folder(self) -> None:
        path = filedialog.askdirectory(parent=self, title="Ordner für Cryptora auswählen")
        if path:
            self.import_paths([Path(path)])

    def _selected_import_target(self) -> tuple[str, str] | None:
        node = self.selected_node()
        if not node:
            return self.current_folder_ref
        item = node.get("item") or {}
        if item.get("kind") != "folder":
            return None
        if node.get("node_type") == "folder":
            return str(item.get("id")), str(node.get("relative_path", ""))
        if node.get("node_type") == "file":
            parent = PurePosixPath(str(node.get("relative_path", ""))).parent.as_posix()
            return str(item.get("id")), "" if parent == "." else parent
        return None

    def on_drop(self, event: Any) -> str:
        """Drop on the general drop area always imports at the vault root."""
        try:
            paths = [Path(p) for p in self.tk.splitlist(event.data)]
            if paths:
                self.import_paths(paths, target_override=None, use_selection=False)
        except Exception as exc:
            self.show_safe_error(APP_NAME, "Vorgang", exc, parent=self)
        return "copy"

    def _tree_drop_row(self, event: Any) -> str:
        """Resolve the drop row using screen coordinates; DnDEvent may not define local .y."""
        tree = self.main_tree
        if tree is None:
            return ""
        local_y: int | None = None
        y_root = getattr(event, "y_root", None)
        if y_root is not None:
            try:
                local_y = int(y_root) - int(tree.winfo_rooty())
            except (TypeError, ValueError, tk.TclError):
                local_y = None
        if local_y is None:
            # TkinterDnD builds can differ in which coordinate fields they expose.
            # Ask Tk for the live pointer position as a fallback.
            try:
                _pointer_x, pointer_y = tree.winfo_pointerxy()
                local_y = int(pointer_y) - int(tree.winfo_rooty())
            except (TypeError, ValueError, tk.TclError):
                local_y = None
        if local_y is None:
            y = getattr(event, "y", None)
            try:
                local_y = int(y) if y is not None else None
            except (TypeError, ValueError):
                local_y = None
        if local_y is None or local_y < 0 or local_y >= tree.winfo_height():
            return ""
        return tree.identify_row(local_y)

    def on_file_list_drop(self, event: Any) -> str:
        """Import files into the row folder or the currently displayed folder."""
        try:
            paths = [Path(p) for p in self.tk.splitlist(event.data)]
            if not paths:
                return "copy"
            tree = self.file_tree
            iid = ""
            if tree is not None:
                y_root = getattr(event, "y_root", None)
                local_y = None if y_root is None else int(y_root) - int(tree.winfo_rooty())
                if local_y is None:
                    _x, pointer_y = tree.winfo_pointerxy()
                    local_y = int(pointer_y) - int(tree.winfo_rooty())
                if 0 <= local_y < tree.winfo_height():
                    iid = tree.identify_row(local_y)
            node = self.tree_nodes.get(iid) if iid else None
            target = self.current_folder_ref
            if node and node.get("node_type") == "folder":
                target = (str(node["item"].get("id")), str(node.get("relative_path", "")))
            elif node and node.get("node_type") == "file" and node["item"].get("kind") == "folder":
                parent = PurePosixPath(str(node.get("relative_path", ""))).parent.as_posix()
                target = (str(node["item"].get("id")), "" if parent == "." else parent)
            self.import_paths(paths, target_override=target, use_selection=False)
        except Exception as exc:
            self.show_safe_error(APP_NAME, "Vorgang", exc, parent=self)
        return "copy"

    def on_tree_drop(self, event: Any) -> str:
        """Use the folder under the actual pointer, never a previously selected row."""
        try:
            paths = [Path(p) for p in self.tk.splitlist(event.data)]
            if not paths:
                return "copy"
            iid = self._tree_drop_row(event)
            target: tuple[str, str] | None = None
            node = self.tree_nodes.get(iid) if iid else None
            if node:
                item = node.get("item") or {}
                if item.get("kind") == "folder":
                    if node.get("node_type") == "folder":
                        target = (str(item.get("id")), str(node.get("relative_path", "")))
                    elif node.get("node_type") == "file":
                        parent = PurePosixPath(str(node.get("relative_path", ""))).parent.as_posix()
                        target = (str(item.get("id")), "" if parent == "." else parent)
            self.import_paths(paths, target_override=target, use_selection=False)
        except Exception as exc:
            self.show_safe_error(APP_NAME, "Vorgang", exc, parent=self)
        return "copy"

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        for button in getattr(self, "_toolbar_buttons", []):
            button.configure(state="disabled" if busy else "normal")
        if hasattr(self, "restore_button"):
            self.restore_button.configure(state="disabled" if busy else "normal")
        if hasattr(self, "open_button"):
            self.open_button.configure(state="disabled" if busy else "normal")

    def import_paths(
        self,
        paths: list[Path],
        target_override: tuple[str, str] | None = None,
        *,
        use_selection: bool = True,
    ) -> None:
        if self.busy or not self.master_key:
            return
        move = bool(self.config_data.get("preferences", {}).get("move_originals", False))
        target = self._selected_import_target() if use_selection else target_override
        if move:
            ok = messagebox.askyesno(
                APP_NAME,
                "Cryptora verschlüsselt die ausgewählten Inhalte zuerst und prüft die Verschlüsselung. "
                "Erst danach versucht es, die Originaldateien zu entfernen.\n\n"
                "Fortfahren?",
                parent=self,
            )
            if not ok:
                return
        if self.editor_closers and not self._close_open_editors():
            messagebox.showwarning(APP_NAME, "Ein geöffnetes Dokument konnte nicht gespeichert werden. Der Import wurde nicht gestartet.", parent=self)
            return
        self._set_busy(True)
        key = self.master_key
        self.set_status("Verschlüssele und prüfe Dateien …")
        thread = threading.Thread(target=self._import_worker, args=(paths, key, move, target), daemon=True)
        thread.start()

    def _import_worker(self, paths: list[Path], key: bytes, move: bool, target: tuple[str, str] | None = None) -> None:
        messages: list[str] = []
        working_manifest = json.loads(json_bytes(self.manifest))
        for path in paths:
            try:
                before_ids = {str(x.get("id")) for x in working_manifest.get("items", [])}
                result = import_path(path, self.vault_dir, key, working_manifest, move)
                if target:
                    new_items = [x for x in working_manifest.get("items", []) if str(x.get("id")) not in before_ids]
                    if len(new_items) == 1:
                        snapshot = json.loads(json_bytes(working_manifest))
                        try:
                            merge_root_item_into_folder(working_manifest, str(new_items[0].get("id")), target[0], target[1])
                            save_manifest(self.vault_dir, key, working_manifest)
                            result += " · im ausgewählten Cryptora-Ordner abgelegt"
                        except Exception:
                            working_manifest = snapshot
                            # The safely encrypted import remains at the top level if it cannot be nested.
                            result += " · konnte nicht in den Zielordner verschoben werden; bleibt auf oberster Ebene"
                messages.append(result)
            except Exception as exc:
                reference = write_error_log(self.data_root, "Import", exc)
                messages.append(f"{path.name}: FEHLER – technische Details lokal protokolliert (ID {reference})")
        self.after(0, lambda: self._finish_import(messages))

    def _finish_import(self, messages: list[str]) -> None:
        self._set_busy(False)
        try:
            self.manifest, _ = load_manifest(self.vault_dir, self.master_key)
            self.populate_tree()
        except Exception as exc:
            self.show_safe_error(APP_NAME, "Tresorindex laden", exc, parent=self)
        summary = "\n".join(messages[:12])
        if len(messages) > 12:
            summary += f"\n… und {len(messages) - 12} weitere Einträge."
        self.set_status("Import abgeschlossen.")
        messagebox.showinfo(APP_NAME, summary or "Keine Dateien verarbeitet.", parent=self)

    def create_new_file(self, initial_name: str = "Neue Datei.txt") -> None:
        if self.busy or not self.master_key:
            return
        name = simpledialog_name(self, initial=initial_name)
        if not name:
            return
        if not valid_windows_entry_name(name):
            messagebox.showwarning(APP_NAME, "Bitte einen gültigen Dateinamen ohne Windows-Sonderzeichen oder reservierte Gerätenamen eingeben.", parent=self)
            return
        if Path(name).suffix.lower() not in CODE_EXTENSIONS:
            messagebox.showwarning(APP_NAME, "Dieser Dateityp wird vom integrierten Text-/Code-Editor nicht unterstützt. Importiere andere Formate über das Plus-Menü.", parent=self)
            return
        target = self._selected_import_target()
        temp_path: Path | None = None
        final_path: Path | None = None
        committed = False
        try:
            if target:
                target_item = next((x for x in self.manifest.get("items", []) if str(x.get("id")) == target[0]), None)
                if target_item is None or target_item.get("kind") != "folder":
                    raise CryptoraError("Der ausgewählte Cryptora-Ordner ist nicht mehr verfügbar.")
                prefix = target[1].strip("/")
                path_value = "/".join(x for x in (prefix, name) if x)
                validate_vault_path_addition(
                    {str(x.get("relative_path", "")) for x in target_item.get("files", [])},
                    {str(x) for x in target_item.get("directories", [])},
                    [path_value], [],
                )
            else:
                if any(str(x.get("name", "")).casefold() == name.casefold() for x in self.manifest.get("items", [])):
                    raise CryptoraError("Ein Eintrag mit diesem Namen existiert bereits.")
            object_id = uuid.uuid4().hex
            object_dir = self.vault_dir / "objects"
            object_dir.mkdir(parents=True, exist_ok=True)
            final_path = object_dir / f"{object_id}.cryo"
            temp_path = object_dir / f".{object_id}.tmp"
            ext = Path(name).suffix.lower()
            templates = {
                ".json": b"{}\n",
                ".html": b"<!doctype html>\n<html lang=\"de\">\n<head>\n    <meta charset=\"utf-8\">\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n    <title>Neue Seite</title>\n</head>\n<body>\n    \n</body>\n</html>\n",
                ".py": b"# -*- coding: utf-8 -*-\n\n",
                ".js": b"// Cryptora-Projekt\n\n",
                ".css": b"/* Cryptora-Projekt */\n\n",
            }
            initial_content = templates.get(ext, b"")
            info = encrypt_bytes_to_file(initial_content, temp_path, self.master_key, object_id=object_id)
            verify_encrypted_file(temp_path, self.master_key, info["sha256"], object_id=object_id)
            os.replace(temp_path, final_path)
            _fsync_directory(object_dir)
            entry = {"object_id": object_id, "relative_path": name, "size": len(initial_content), "sha256": info["sha256"]}
            if target:
                target_item.setdefault("files", []).append({**entry, "relative_path": path_value})
            else:
                self.manifest.setdefault("items", []).append({
                    "id": uuid.uuid4().hex, "name": name, "kind": "file",
                    "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                    "files": [entry], "directories": [],
                })
            try:
                save_manifest(self.vault_dir, self.master_key, self.manifest)
                committed = True
            except Exception:
                self.manifest = load_manifest(self.vault_dir, self.master_key)[0]
                final_path.unlink(missing_ok=True)
                raise
            self.populate_tree()
            self.set_status(f"'{name}' wurde verschlüsselt in Cryptora erstellt.")
            # Select/open the new file through the normal editor pipeline.
            for iid, node in getattr(self, "file_tree_nodes", {}).items():
                if node.get("node_type") == "file" and str(node.get("relative_path", "")) == (path_value if target else name):
                    if self.file_tree:
                        self.file_tree.selection_set(iid)
                    self.open_selected()
                    break
        except Exception as exc:
            if not committed:
                for candidate in (temp_path, final_path):
                    if candidate is not None:
                        try:
                            candidate.unlink(missing_ok=True)
                        except OSError:
                            pass
            self.show_safe_error(APP_NAME, "Datei erstellen", exc, parent=self)

    def create_folder(self) -> None:
        if self.busy or not self.master_key:
            return
        name = simpledialog_name(self)
        if not name:
            return
        if not valid_windows_entry_name(name):
            messagebox.showwarning(APP_NAME, "Bitte einen gültigen Ordnernamen ohne Windows-Sonderzeichen oder reservierte Gerätenamen eingeben.", parent=self)
            return
        snapshot = json.loads(json_bytes(self.manifest))
        node = self.selected_node()
        if node is None and self.current_folder_ref:
            current_item = self._item_by_id(self.current_folder_ref[0])
            if current_item:
                node = {"node_type": "folder", "item": current_item,
                        "relative_path": self.current_folder_ref[1], "root": not bool(self.current_folder_ref[1])}
        if node and node.get("node_type") == "file":
            selected_item = node.get("item", {})
            if selected_item.get("kind") == "folder":
                file_path = PurePosixPath(str(node.get("relative_path", "")))
                parent_path = file_path.parent.as_posix()
                if parent_path == ".":
                    parent_path = ""
                node = {"node_type": "folder", "item": selected_item, "relative_path": parent_path, "root": not bool(parent_path)}
            else:
                node = None
        if node and node.get("node_type") == "folder" and node.get("item", {}).get("kind") == "folder":
            item = node["item"]
            base = str(node.get("relative_path", "")).strip("/")
            rel = f"{base}/{name}" if base else name
            dirs = item.setdefault("directories", [])
            try:
                validate_vault_path_addition(
                    {str(e.get("relative_path", "")) for e in item.get("files", [])},
                    {str(x) for x in dirs}, [], [rel],
                )
            except CryptoraError as exc:
                messagebox.showwarning(APP_NAME, str(exc), parent=self)
                return
            dirs.append(rel)
        else:
            if any(str(x.get("name", "")).casefold() == name.casefold() for x in self.manifest.get("items", [])):
                messagebox.showwarning(APP_NAME, "Ein Eintrag mit diesem Namen existiert bereits.", parent=self)
                return
            self.manifest.setdefault("items", []).append({
                "id": uuid.uuid4().hex, "name": name, "kind": "folder",
                "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                "files": [], "directories": [],
            })
            item = None
        try:
            save_manifest(self.vault_dir, self.master_key, self.manifest)
            self.populate_tree()
            self.set_status(f"Ordner '{name}' in Cryptora erstellt.")
        except Exception as exc:
            try:
                self.manifest, _ = load_manifest(self.vault_dir, self.master_key)
                self.populate_tree()
            except Exception:
                self.manifest = snapshot
            self.show_safe_error(APP_NAME, "Ordner erstellen", exc, parent=self)

    def export_selected(self) -> None:
        node = self.selected_node()
        if not node or self.busy or not self.master_key:
            return
        if self.editor_closers and not self._close_open_editors():
            messagebox.showwarning(APP_NAME, "Ein geöffnetes Dokument konnte nicht gespeichert werden. Der Export wurde abgebrochen.", parent=self)
            return
        destination = filedialog.askdirectory(parent=self, title="Export-Zielordner auswählen")
        if not destination:
            return
        if not messagebox.askyesno(APP_NAME, "Beim Export entstehen wieder unverschlüsselte Dateien im gewählten Ordner. Fortfahren?", parent=self):
            return
        try:
            self._export_node(node, Path(destination))
            self.set_status("Auswahl exportiert.")
            messagebox.showinfo(APP_NAME, "Die Auswahl wurde exportiert.", parent=self)
        except Exception as exc:
            self.show_safe_error(APP_NAME, "Export", exc, parent=self)

    def _export_node(self, node: dict[str, Any], destination_dir: Path) -> None:
        if not self.master_key:
            raise CryptoraError("Der Tresor ist gesperrt.")
        item = node["item"]
        object_dir = self.vault_dir / "objects"
        if node.get("node_type") == "file":
            entry = node["entry"]
            name = PurePosixPath(str(node.get("relative_path", item.get("name", "Datei")))).name
            target = destination_dir / name
            if target.exists():
                raise CryptoraError(f"Die Zieldatei {name} existiert bereits. Cryptora überschreibt sie nicht.")
            source = object_path(object_dir, entry.get("object_id"))
            checked = verify_encrypted_file(source, self.master_key, str(entry.get("sha256")), object_id=str(entry.get("object_id")))
            if checked["size"] != int(entry.get("size", -1)):
                raise CryptoraError("Die Dateigröße stimmt nicht mit dem Tresor-Index überein.")
            decrypt_file_to_path(source, target, self.master_key, object_id=str(entry.get("object_id")))
            return
        selected_rel = str(node.get("relative_path", "")).strip("/")
        folder_name = PurePosixPath(selected_rel).name if selected_rel else str(item.get("name", "Ordner"))
        base = destination_dir / folder_name
        target_root = base
        counter = 2
        while target_root.exists():
            target_root = destination_dir / f"{folder_name} ({counter})"
            counter += 1
        target_root.mkdir(parents=True, exist_ok=False)
        try:
            for directory in item.get("directories", []):
                rel = _safe_relative_path(str(directory))
                if selected_rel:
                    if str(rel) == selected_rel:
                        sub = PurePosixPath("")
                    elif str(rel).startswith(selected_rel + "/"):
                        sub = PurePosixPath(str(rel)[len(selected_rel) + 1:])
                    else:
                        continue
                else:
                    sub = rel
                if str(sub) not in ("", "."):
                    target_root.joinpath(*sub.parts).mkdir(parents=True, exist_ok=True)
            for entry in item.get("files", []):
                rel = _safe_relative_path(str(entry.get("relative_path", "")))
                if selected_rel:
                    if not str(rel).startswith(selected_rel + "/"):
                        continue
                    sub = PurePosixPath(str(rel)[len(selected_rel) + 1:])
                else:
                    sub = rel
                source = object_path(object_dir, entry.get("object_id"))
                checked = verify_encrypted_file(source, self.master_key, str(entry.get("sha256")), object_id=str(entry.get("object_id")))
                if checked["size"] != int(entry.get("size", -1)):
                    raise CryptoraError(f"Integritätsprüfung fehlgeschlagen: {sub.name}")
                target = target_root.joinpath(*sub.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                decrypt_file_to_path(source, target, self.master_key, object_id=str(entry.get("object_id")))
        except Exception:
            shutil.rmtree(target_root, ignore_errors=True)
            raise

    def rename_selected(self) -> None:
        node = self.selected_node()
        if not node or self.busy or not self.master_key:
            return
        old_path = str(node.get("relative_path", ""))
        old_name = PurePosixPath(old_path).name if old_path else str(node["item"].get("name", ""))
        new_name = simpledialog_name(self, initial=old_name)
        if not new_name or new_name == old_name:
            return
        if not valid_windows_entry_name(new_name):
            messagebox.showwarning(APP_NAME, "Bitte einen gültigen Namen ohne Windows-Sonderzeichen oder reservierte Gerätenamen eingeben.", parent=self)
            return
        snapshot = json.loads(json_bytes(self.manifest))
        item = node["item"]
        if node.get("root"):
            if any(x is not item and str(x.get("name", "")).casefold() == new_name.casefold() for x in self.manifest.get("items", [])):
                messagebox.showwarning(APP_NAME, "Ein Eintrag mit diesem Namen existiert bereits.", parent=self)
                return
            item["name"] = new_name
            if item.get("kind") == "file" and item.get("files"):
                item["files"][0]["relative_path"] = new_name
        else:
            parent = str(PurePosixPath(old_path).parent)
            if parent == ".":
                parent = ""
            new_path = f"{parent}/{new_name}" if parent else new_name
            def is_inside_old(value: str) -> bool:
                return value == old_path or value.startswith(old_path + "/")
            def change_prefix(value: str) -> str:
                return new_path + value[len(old_path):] if is_inside_old(value) else value
            remaining_files = {str(e.get("relative_path", "")) for e in item.get("files", []) if not is_inside_old(str(e.get("relative_path", "")))}
            remaining_dirs = {str(d) for d in item.get("directories", []) if not is_inside_old(str(d))}
            renamed_dirs = [change_prefix(str(d)) for d in item.get("directories", []) if is_inside_old(str(d))]
            renamed_files = [change_prefix(str(e.get("relative_path", ""))) for e in item.get("files", []) if is_inside_old(str(e.get("relative_path", "")))]
            validate_vault_path_addition(remaining_files, remaining_dirs, renamed_files, renamed_dirs)
            item["directories"] = [change_prefix(str(x)) for x in item.get("directories", [])]
            for entry in item.get("files", []):
                entry["relative_path"] = change_prefix(str(entry.get("relative_path", "")))
            if self.current_folder_ref and self.current_folder_ref[0] == str(item.get("id")):
                current_rel = self.current_folder_ref[1]
                if current_rel == old_path or current_rel.startswith(old_path + "/"):
                    self.current_folder_ref = (self.current_folder_ref[0], change_prefix(current_rel))
        try:
            save_manifest(self.vault_dir, self.master_key, self.manifest)
            self.populate_tree()
            self.set_status("Eintrag umbenannt.")
        except Exception as exc:
            try:
                self.manifest, _ = load_manifest(self.vault_dir, self.master_key)
                self.populate_tree()
            except Exception:
                self.manifest = snapshot
            self.show_safe_error(APP_NAME, "Umbenennen", exc, parent=self)

    def delete_selected(self) -> None:
        node = self.selected_node()
        if not node or self.busy or not self.master_key:
            return
        if self.editor_closers and not self._close_open_editors():
            messagebox.showwarning(APP_NAME, "Ein geöffnetes Dokument konnte nicht gespeichert werden. Der Eintrag wurde nicht gelöscht.", parent=self)
            return
        if not messagebox.askyesno(APP_NAME, "Diesen Eintrag aus Cryptora löschen? Die verschlüsselten Daten werden nach erfolgreichem Index-Update gelöscht. Dieser Vorgang ist nicht rückgängig zu machen.", parent=self):
            return
        snapshot = json.loads(json_bytes(self.manifest))
        item = node["item"]
        object_ids: list[str] = []
        if node.get("node_type") == "folder" and self.current_folder_ref and self.current_folder_ref[0] == str(item.get("id")):
            deleting_path = str(node.get("relative_path", "")).strip("/")
            current_rel = self.current_folder_ref[1]
            if not deleting_path or current_rel == deleting_path or current_rel.startswith(deleting_path + "/"):
                parent_path = PurePosixPath(deleting_path).parent.as_posix() if deleting_path else "."
                self.current_folder_ref = (str(item.get("id")), "" if parent_path == "." else parent_path)
        if node.get("root"):
            if self.current_folder_ref and self.current_folder_ref[0] == str(item.get("id")):
                self.current_folder_ref = None
            self.manifest["items"].remove(item)
            object_ids = [str(x.get("object_id")) for x in item.get("files", [])]
        elif node.get("node_type") == "file":
            entry = node["entry"]
            item.get("files", []).remove(entry)
            object_ids = [str(entry.get("object_id"))]
        else:
            prefix = str(node.get("relative_path", ""))
            removed = [e for e in item.get("files", []) if str(e.get("relative_path", "")) == prefix or str(e.get("relative_path", "")).startswith(prefix + "/")]
            item["files"] = [e for e in item.get("files", []) if e not in removed]
            item["directories"] = [d for d in item.get("directories", []) if str(d) != prefix and not str(d).startswith(prefix + "/")]
            object_ids = [str(e.get("object_id")) for e in removed]
        try:
            save_manifest(self.vault_dir, self.master_key, self.manifest)
            for object_id in object_ids:
                if re.fullmatch(r"[0-9a-f]{32}", object_id):
                    try:
                        object_path(self.vault_dir / "objects", object_id).unlink(missing_ok=True)
                    except OSError:
                        pass
            if self.current_folder_ref and not self._item_by_id(self.current_folder_ref[0]):
                self.current_folder_ref = None
            self.populate_tree()
            self.set_status("Eintrag aus Cryptora gelöscht.")
        except Exception as exc:
            try:
                self.manifest, _ = load_manifest(self.vault_dir, self.master_key)
                self.populate_tree()
            except Exception:
                self.manifest = snapshot
            self.show_safe_error(APP_NAME, "Eintrag entfernen", exc, parent=self)

    def restore_selected(self) -> None:
        # Export is node-aware: a selected nested file or folder exports only that selection.
        self.export_selected()

    def _restore_worker(self, item: dict[str, Any], key: bytes, destination: Path) -> None:
        try:
            result = restore_item(item, self.vault_dir, key, destination)
            error = None
        except Exception as exc:
            result = ""
            error = str(exc)
        self.after(0, lambda: self._finish_restore(result, error))

    def _finish_restore(self, result: str, error: str | None) -> None:
        self._set_busy(False)
        self.set_status("Wiederherstellung abgeschlossen." if not error else "Wiederherstellung fehlgeschlagen.")
        if error:
            messagebox.showerror(APP_NAME, error, parent=self)
        else:
            messagebox.showinfo(APP_NAME, result, parent=self)

    def open_settings(self) -> None:
        if self.busy:
            return
        win = tk.Toplevel(self)
        win.title("Cryptora · Einstellungen")
        win.configure(bg=self.DARK["panel"])
        win.geometry("650x760")
        win.resizable(False, False)
        win.transient(self)
        win.grab_set()
        tk.Label(win, text="Einstellungen", bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 17)).pack(anchor="w", padx=24, pady=(22, 16))
        prefs = self.config_data.setdefault("preferences", {})
        tk.Label(win, text="Sprache", bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 10)).pack(anchor="w", padx=24, pady=(0, 5))
        language_display = LANGUAGES.get(self.language, "Deutsch")
        language_var = tk.StringVar(value=language_display)
        language_combo = ttk.Combobox(win, textvariable=language_var,
                                      values=tuple(LANGUAGES.values()), state="readonly", width=18)
        language_combo.pack(anchor="w", padx=24, pady=(0, 14))
        move_var = tk.BooleanVar(value=bool(prefs.get("move_originals", False)))
        tk.Checkbutton(win, text="Beim Import Originaldateien nach erfolgreicher Prüfung entfernen (Verschieben)",
                       variable=move_var, bg=self.DARK["panel"], fg=self.DARK["text"], selectcolor=self.DARK["input"],
                       activebackground=self.DARK["panel"], activeforeground=self.DARK["text"],
                       font=("Segoe UI", 9), wraplength=560, justify="left").pack(anchor="w", padx=24, pady=(0, 16))
        tk.Label(win, text="Automatische Sperre bei Inaktivität", bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 10)).pack(anchor="w", padx=24, pady=(4, 6))
        auto_var = tk.StringVar(value=str(prefs.get("auto_lock_minutes", 5)))
        combo = ttk.Combobox(win, textvariable=auto_var, values=("1", "3", "5", "10", "15", "30", "0"), state="readonly", width=12)
        combo.pack(anchor="w", padx=24)
        tk.Label(win, text="Die Zeit gilt in Minuten ab der letzten Maus- oder Tastatureingabe in Cryptora. 0 = deaktiviert.",
                 bg=self.DARK["panel"], fg=self.DARK["muted"], font=("Segoe UI", 8), wraplength=570,
                 justify="left").pack(anchor="w", padx=24, pady=(3, 10))
        incognito_var = tk.BooleanVar(value=bool(prefs.get("incognito_mode", False)))
        tk.Checkbutton(win, text="Inkognito-Modus: nur die Desktop-Verknüpfung ausblenden",
                       variable=incognito_var, bg=self.DARK["panel"], fg=self.DARK["text"], selectcolor=self.DARK["input"],
                       activebackground=self.DARK["panel"], activeforeground=self.DARK["text"],
                       font=("Segoe UI", 9), wraplength=560, justify="left").pack(anchor="w", padx=24, pady=(6, 12))
        tk.Label(win, text="Der Modus tarnt oder beendet Cryptora nicht. Das Programm bleibt in Windows sichtbar (z. B. Task-Manager und Installationsordner). Zum erneuten Starten kannst du Start_Cryptora.bat verwenden.",
                 bg=self.DARK["panel"], fg=self.DARK["muted"], font=("Segoe UI", 8), wraplength=570,
                 justify="left").pack(anchor="w", padx=24, pady=(0, 12))

        def save_preferences() -> None:
            try:
                prefs["move_originals"] = move_var.get()
                prefs["auto_lock_minutes"] = int(auto_var.get())
                prefs["incognito_mode"] = incognito_var.get()
                selected_language = next((code for code, label in LANGUAGES.items() if label == language_var.get()), "de")
                prefs["language"] = selected_language
                save_language(selected_language)
                set_language(selected_language)
                self.language = selected_language
                self.sort_var.set(tr("Name"))
                save_config(self.vault_dir, self.config_data)
                if not set_desktop_shortcut_hidden(bool(prefs["incognito_mode"])):
                    # No shortcut is not fatal: a shortcut may not be installed or the OS may not be Windows.
                    if desktop_shortcut_path().exists():
                        raise CryptoraError("Die Desktop-Verknüpfung konnte nicht geändert werden.")
                self.last_activity = time.monotonic()
                win.destroy()
                self.render_main()
                self.set_status("Einstellungen gespeichert.")
                if prefs["incognito_mode"]:
                    messagebox.showinfo(APP_NAME, "Der Desktop-Link wurde ausgeblendet. Cryptora bleibt installiert und im Task-Manager sichtbar.", parent=self)
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Vorgang", exc, parent=win)

        self.button(win, "Einstellungen speichern", save_preferences, primary=True).pack(anchor="w", padx=24, pady=(8, 14))
        tk.Frame(win, bg=self.DARK["border"], height=1).pack(fill="x", padx=24, pady=8)
        self.button(win, "Passwort ändern", lambda: self.change_password_dialog(win)).pack(anchor="w", padx=24, pady=4)
        self.button(win, "Generalschlüssel erneuern", lambda: self.rotate_recovery_key(win)).pack(anchor="w", padx=24, pady=4)
        self.button(win, "Verschlüsselte Sicherung erstellen", self.create_backup).pack(anchor="w", padx=24, pady=4)
        self.button(win, "Erweitert …", lambda: self.open_advanced_settings(win)).pack(anchor="w", padx=24, pady=(8, 4))
        tk.Label(win, text="Office-Unterstützung: DOCX (Text ergänzen), XLSX (Zellwerte ändern), PPTX (Folienbilder ansehen). Keine vollständige Microsoft-Office-Funktionalität.",
                 bg=self.DARK["panel"], fg=self.DARK["muted"], font=("Segoe UI", 8), wraplength=570,
                 justify="left").pack(anchor="w", padx=24, pady=(10, 0))

    def open_advanced_settings(self, parent: tk.Toplevel) -> None:
        win = tk.Toplevel(parent)
        win.title("Cryptora · Erweitert")
        win.configure(bg=self.DARK["panel"])
        win.geometry("590x500")
        win.resizable(False, False)
        win.transient(parent)
        win.grab_set()
        self.after_idle(lambda w=win: self._set_capture_exclusion(True, w))
        self.after_idle(lambda w=win: self._set_capture_exclusion(True, w))
        tk.Label(win, text="Erweiterte Einstellungen", bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 16)).pack(anchor="w", padx=24, pady=(22, 12))
        tk.Label(win, text="Vollständig zurücksetzen", bg=self.DARK["panel"], fg=self.DARK["danger"],
                 font=("Segoe UI Semibold", 11)).pack(anchor="w", padx=24, pady=(8, 5))
        tk.Label(win, text="Der vollständige Reset löscht nur das aktive V6.0-Profil: Tresordaten, Zugangsdaten und Einstellungen. Ältere, nicht übernommene Profile bleiben als Rückfallebene erhalten. Cryptora selbst bleibt installiert. Danach richtest du ein neues Passwort und einen neuen Generalschlüssel ein.",
                 bg=self.DARK["panel"], fg=self.DARK["muted"], font=("Segoe UI", 9), wraplength=535,
                 justify="left").pack(anchor="w", padx=24, pady=(0, 12))
        self.button(win, "Cryptora-Daten vollständig zurücksetzen …", lambda: self.reset_cryptora_data(win), primary=False).pack(anchor="w", padx=24, pady=8)
        tk.Frame(win, bg=self.DARK["border"], height=1).pack(fill="x", padx=24, pady=16)
        self.button(win, "Cryptora vollständig deinstallieren …", self.uninstall_application, primary=False).pack(anchor="w", padx=24, pady=(8, 12))
        tk.Label(win, text="Hinweis zum Datenschutz", bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 10)).pack(anchor="w", padx=24, pady=(0, 5))
        tk.Label(win, text="Bei der Deinstallation werden der Programmordner, die Desktop-Verknüpfung und alle Cryptora-Appdaten einschließlich aller Versionsprofile gelöscht. Andere Dateien außerhalb dieser Cryptora-Ordner bleiben unangetastet.",
                 bg=self.DARK["panel"], fg=self.DARK["muted"], font=("Segoe UI", 8), wraplength=535,
                 justify="left").pack(anchor="w", padx=24)

    def _confirm_current_password(self, action_name: str) -> bool:
        """Require the unlocked vault password again before destructive actions."""
        if not self.master_key or not self.config_data or not self.config_data.get("password_wrapper"):
            messagebox.showerror(APP_NAME, "Das aktuelle Passwort kann nicht geprüft werden. Bitte entsperre Cryptora erneut.", parent=self)
            return False
        candidate = simpledialog.askstring(
            APP_NAME,
            f"Bitte gib dein aktuelles Cryptora-Passwort ein, um {action_name} zu bestätigen:",
            show="•", parent=self,
        )
        if candidate is None:
            return False
        try:
            verified_key, _legacy = open_password_wrapper_compat(candidate, self.config_data["password_wrapper"])
        except CryptoraError:
            messagebox.showerror(APP_NAME, "Das Passwort ist falsch. Es wurde nichts gelöscht.", parent=self)
            return False
        if not hmac.compare_digest(verified_key, self.master_key):
            messagebox.showerror(APP_NAME, "Das Passwort gehört nicht zu diesem entsperrten Tresor. Es wurde nichts gelöscht.", parent=self)
            return False
        return True

    def uninstall_application(self) -> None:
        if self.busy or os.name != "nt":
            messagebox.showwarning(APP_NAME, "Die integrierte Komplett-Deinstallation ist nur unter Windows verfügbar.", parent=self)
            return
        warning = (
            "CRYPTORA WIRD VOLLSTÄNDIG DEINSTALLIERT.\n\n"
            "Gelöscht werden:\n"
            "• bekannte Cryptora-Programmdateien sowie die von Cryptora erzeugte .venv und dist\\Cryptora-Buildausgabe,\n"
            "• Desktop- und Startmenü-Verknüpfung,\n"
            "• alle Cryptora-Appdaten einschließlich des aktiven V6.0-Profils und älterer Cryptora-Profile: verschlüsselte Dateien, Ordner, Passwort-/Generalschlüssel-Verpackungen und Einstellungen.\n\n"
            "Unbekannte Dateien, eigene Exporte und Sicherungen im Programmordner bleiben erhalten. Alle Cryptora-Appdatenprofile werden nach Bestätigung gelöscht. Dieser Vorgang ist nicht rückgängig zu machen. Möchtest du fortfahren?"
        )
        if not messagebox.askyesno(APP_NAME, warning, icon="warning", parent=self):
            return
        if not self._confirm_current_password("die vollständige Deinstallation"):
            return
        uninstall_word = {"de": "DEINSTALLIEREN", "en": "UNINSTALL", "fr": "DESINSTALLER"}.get(get_language(), "DEINSTALLIEREN")
        phrase_prompt = tr("Zur letzten Bestätigung exakt DEINSTALLIEREN eingeben:").replace("DEINSTALLIEREN", uninstall_word)
        phrase = simpledialog.askstring(APP_NAME, phrase_prompt, parent=self)
        if phrase != uninstall_word:
            messagebox.showinfo(APP_NAME, "Deinstallation abgebrochen. Es wurde nichts gelöscht.", parent=self)
            return
        if not self._close_open_viewers():
            messagebox.showwarning(APP_NAME, "Ein Dokument konnte nicht geschlossen werden. Cryptora bleibt geöffnet und nichts wurde gelöscht.", parent=self)
            return
        if getattr(sys, "frozen", False):
            executable_dir = Path(sys.executable).resolve().parent
            app_folder = executable_dir.parent.parent if executable_dir.parent.name.casefold() == "dist" else executable_dir
        else:
            app_folder = Path(__file__).resolve().parent
        if app_folder == Path(app_folder.anchor) or not verify_installation_marker(app_folder):
            messagebox.showerror(APP_NAME, "Der Installationsmarker fehlt oder passt nicht. Cryptora löscht aus Sicherheitsgründen keinen Programmordner. Führe das Setup dieser Version zuerst aus.", parent=self)
            return
        # Explicit full uninstall removes all Cryptora app data, as confirmed by the user.
        # A normal install/update never touches prior profiles; this deletion is password-gated.
        data_dir = self.data_root.parent if self.data_root.parent.name.casefold() == APP_NAME.casefold() else self.data_root
        shortcut = desktop_shortcut_path()
        start_menu_shortcut = start_menu_shortcut_path()

        def ps_quote(value: Path) -> str:
            return "'" + str(value).replace("'", "''") + "'"

        manifest_file = app_folder / "release_files.json"
        try:
            release_manifest = json.loads(manifest_file.read_text("utf-8"))
            if release_manifest.get("product") != APP_NAME or release_manifest.get("version") != APP_DISPLAY_VERSION:
                raise ValueError("Release manifest version mismatch")
            known_files: list[str] = []
            for raw_name in release_manifest.get("files", []):
                relative = Path(str(raw_name))
                if relative.is_absolute() or len(relative.parts) != 1 or any(part in ("", ".", "..") for part in relative.parts):
                    raise ValueError("Unsafe uninstall allow-list entry")
                known_files.append(relative.name)
            if INSTALL_MARKER_NAME not in known_files:
                known_files.append(INSTALL_MARKER_NAME)
            known_dir_files: list[str] = []
            known_dirs_set: set[str] = set()
            raw_directories = release_manifest.get("directories", [])
            if not isinstance(raw_directories, list):
                raise ValueError("Invalid uninstall directory allow-list")
            for raw_directory in raw_directories:
                value = str(raw_directory)
                relative_posix = PurePosixPath(value)
                if (not value or "\\" in value or ":" in value or "\x00" in value or
                        relative_posix.is_absolute() or not relative_posix.parts or
                        any(part in ("", ".", "..") for part in relative_posix.parts) or
                        relative_posix.as_posix() != value):
                    raise ValueError("Unsafe uninstall directory allow-list entry")
                known_dirs_set.add(relative_posix.as_posix())
            for raw_name in release_manifest.get("directory_files", []):
                value = str(raw_name)
                relative_posix = PurePosixPath(value)
                if (not value or "\\" in value or ":" in value or "\x00" in value or
                        relative_posix.is_absolute() or len(relative_posix.parts) < 2 or
                        any(part in ("", ".", "..") for part in relative_posix.parts) or
                        relative_posix.as_posix() != value or relative_posix.parts[0] not in known_dirs_set):
                    raise ValueError("Unsafe uninstall file allow-list entry")
                known_dir_files.append(relative_posix.as_posix())
            if not known_dir_files:
                raise ValueError("Missing exact directory-file uninstall allow-list")
            for relative_file in known_dir_files:
                parts = PurePosixPath(relative_file).parts
                for index in range(1, len(parts)):
                    known_dirs_set.add(PurePosixPath(*parts[:index]).as_posix())
            known_dirs = sorted(known_dirs_set, key=lambda value: (value.count("/"), len(value)), reverse=True)
        except Exception as exc:
            messagebox.showerror(APP_NAME, "Die Release-Dateiliste fehlt oder ist ungültig. Aus Sicherheitsgründen wurde nichts deinstalliert.\n" + str(exc), parent=self)
            return
        script_lines = [
            "$ErrorActionPreference = 'Stop'",
            "function Test-NoReparsePath([string]$Path) { $full = [IO.Path]::GetFullPath($Path); $drive = [IO.Path]::GetPathRoot($full); $cursor = $drive; $tail = $full.Substring($drive.Length); foreach ($part in ($tail -split '[\\/]' | Where-Object { $_ -ne '' })) { $cursor = Join-Path $cursor $part; if (Test-Path -LiteralPath $cursor) { $item = Get-Item -LiteralPath $cursor -Force; if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false } } }; return $true }",
            f"$root = {ps_quote(app_folder)}",
            f"$marker = Join-Path $root {ps_quote(Path(INSTALL_MARKER_NAME))}",
            "if (-not (Test-NoReparsePath $root) -or -not (Test-NoReparsePath $marker)) { exit 24 }",
            "if (-not (Test-Path -LiteralPath $marker)) { exit 21 }",
            "$meta = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json",
            f"if ($meta.product -ne 'Cryptora' -or $meta.token -ne {ps_quote(Path(INSTALL_MARKER_TOKEN))} ) {{ exit 22 }}",
            "Start-Sleep -Seconds 3",
        ]
        for name in known_files:
            script_lines.append(f"$candidate = Join-Path $root {ps_quote(Path(name))}; if (-not (Test-NoReparsePath $candidate)) {{ exit 24 }}; if (Test-Path -LiteralPath $candidate) {{ Remove-Item -LiteralPath $candidate -Force }}")
        # Remove only exact shipped files from source folders. Never recursively
        # delete .github/docs/tests: users may have placed their own material there.
        for relative_file in known_dir_files:
            script_lines.append(
                f"$candidate = Join-Path $root {ps_quote(Path(*PurePosixPath(relative_file).parts))}; "
                "if (-not (Test-NoReparsePath $candidate)) { exit 24 }; "
                "if (Test-Path -LiteralPath $candidate) { "
                "$entry = Get-Item -LiteralPath $candidate -Force; "
                "if ($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { exit 24 }; "
                "Remove-Item -LiteralPath $candidate -Force }"
            )
        for rel_dir in known_dirs:
            script_lines.append(
                f"$candidate = Join-Path $root {ps_quote(Path(*PurePosixPath(rel_dir).parts))}; "
                "if (-not (Test-NoReparsePath $candidate)) { exit 24 }; "
                "if (Test-Path -LiteralPath $candidate) { "
                "$entry = Get-Item -LiteralPath $candidate -Force; "
                "if ($entry.PSIsContainer -and -not ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -and "
                "-not (Get-ChildItem -LiteralPath $candidate -Force | Select-Object -First 1)) { "
                "Remove-Item -LiteralPath $candidate -Force } }"
            )
        generated_dirs = release_manifest.get("generated_directories", [])
        if not isinstance(generated_dirs, list):
            messagebox.showerror(APP_NAME, "Die generierten Programmordner sind nicht korrekt definiert. Es wurde nichts deinstalliert.", parent=self)
            return
        for rel_dir in generated_dirs:
            rel_path = PurePosixPath(str(rel_dir))
            if (not rel_path.parts or rel_path.is_absolute() or "\\" in str(rel_dir) or ":" in str(rel_dir) or
                    any(part in ("", ".", "..") for part in rel_path.parts)):
                messagebox.showerror(APP_NAME, "Ungültiger generierter Programmordner in der Release-Dateiliste. Es wurde nichts deinstalliert.", parent=self)
                return
            script_lines.append(
                f"$candidate = Join-Path $root {ps_quote(Path(*rel_path.parts))}; "
                "if (-not (Test-NoReparsePath $candidate)) { exit 24 }; "
                "if (Test-Path -LiteralPath $candidate) { $entry = Get-Item -LiteralPath $candidate -Force; "
                "if ($entry.PSIsContainer) { Remove-Item -LiteralPath $candidate -Recurse -Force } }"
            )
        script_lines.extend([
            f"if (-not (Test-NoReparsePath {ps_quote(data_dir)})) {{ exit 24 }}; if (Test-Path -LiteralPath {ps_quote(data_dir)}) {{ Remove-Item -LiteralPath {ps_quote(data_dir)} -Recurse -Force }}",
            f"if (Test-Path -LiteralPath {ps_quote(shortcut)}) {{ Remove-Item -LiteralPath {ps_quote(shortcut)} -Force }}",
            f"if (Test-Path -LiteralPath {ps_quote(start_menu_shortcut)}) {{ Remove-Item -LiteralPath {ps_quote(start_menu_shortcut)} -Force }}",
            "foreach ($parent in @((Join-Path $root 'dist'), (Join-Path $root 'build'))) { if (-not (Test-NoReparsePath $parent)) { exit 24 }; if ((Test-Path -LiteralPath $parent) -and -not (Get-ChildItem -LiteralPath $parent -Force | Select-Object -First 1)) { Remove-Item -LiteralPath $parent -Force } }",
            "if (-not (Test-NoReparsePath $root)) { exit 24 }; if ((Test-Path -LiteralPath $root) -and -not (Get-ChildItem -LiteralPath $root -Force | Select-Object -First 1)) { Remove-Item -LiteralPath $root -Force }",
            "Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue",
        ])
        script = "\n".join(script_lines)
        ps_file = Path(tempfile.gettempdir()) / f"Cryptora_Uninstall_{uuid.uuid4().hex}.ps1"
        try:
            ps_file.write_text(script, encoding="utf-8")
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps_file)],
                cwd=tempfile.gettempdir(), creationflags=creation_flags,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            self.master_key = None
            messagebox.showinfo(APP_NAME, "Deinstallation wurde gestartet. Cryptora schließt sich jetzt. Programmdateien, Desktop- und Startmenü-Verknüpfung sowie alle Cryptora-Appdaten einschließlich älterer Profile werden anschließend entfernt.", parent=self)
            self.destroy()
        except Exception as exc:
            ps_file.unlink(missing_ok=True)
            self.show_safe_error(APP_NAME, "Deinstallation", exc, parent=self, safe_message="Deinstallation konnte nicht gestartet werden. Cryptora hat keine absichtliche Löschung ausgeführt.")

    def reset_cryptora_data(self, parent: tk.Toplevel) -> None:
        if self.busy:
            return
        warning = (
            "CRYPTORA-DATEN WERDEN VOLLSTÄNDIG ZURÜCKGESETZT.\n\n"
            "Gelöscht wird ausschließlich das aktive V6.0-Profil: Tresordaten, verschlüsselte Dateien, Passwort-/Generalschlüssel-Verpackungen und Einstellungen. Ältere, nicht übernommene Profile bleiben als Rückfallebene erhalten.\n\n"
            "Cryptora selbst bleibt installiert. Die Desktop-Verknüpfung bleibt erhalten. Beim nächsten Einrichten musst du ein neues Passwort und einen neuen Generalschlüssel festlegen.\n\n"
            "Dieser Vorgang ist endgültig. Hast du ein separates Backup?"
        )
        if not messagebox.askyesno(APP_NAME, warning, icon="warning", parent=parent):
            return
        if not self._confirm_current_password("das vollständige Zurücksetzen"):
            return
        delete_word = {"de": "LÖSCHEN", "en": "DELETE", "fr": "SUPPRIMER"}.get(get_language(), "LÖSCHEN")
        phrase_prompt = tr("Zur letzten Bestätigung exakt LÖSCHEN eingeben:").replace("LÖSCHEN", delete_word)
        phrase = simpledialog.askstring(APP_NAME, phrase_prompt, parent=parent)
        if phrase != delete_word:
            messagebox.showinfo(APP_NAME, "Zurücksetzen abgebrochen. Es wurde nichts gelöscht.", parent=parent)
            return
        if not self._close_open_viewers():
            messagebox.showwarning(APP_NAME, "Ein geöffnetes Dokument konnte nicht geschlossen werden. Der Tresor bleibt erhalten.", parent=parent)
            return
        try:
            # Reset only the active V6.0 profile. Detected older profiles remain as recoverable sources.
            shutil.rmtree(self.data_root, ignore_errors=False)
            # Keep the application and its shortcut. Remove the hidden flag as well,
            # because all stored preferences (including incognito mode) were reset.
            set_desktop_shortcut_hidden(False)
            ensure_private_dirs(self.data_root)
            self.master_key = None
            self.config_data = None
            self.manifest = {"version": 1, "items": []}
            self.failed_attempts = 0
            parent.destroy()
            settings_window = parent.master
            if settings_window is not self and settings_window.winfo_exists():
                settings_window.destroy()
            self.show_start_screen()
            messagebox.showinfo(
                APP_NAME,
                "Das aktive V6.0-Profil wurde gelöscht. Ältere Profile bleiben erhalten und können beim nächsten Start optional übernommen werden. Richte jetzt einen neuen Tresor mit einem neuen Passwort und Generalschlüssel ein.",
                parent=self,
            )
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"Cryptora konnte nicht vollständig zurückgesetzt werden. Prüfe den Appdatenordner {self.data_root}.\n{exc}", parent=parent)

    def change_password_dialog(self, parent: tk.Toplevel) -> None:
        win = tk.Toplevel(parent)
        win.title("Passwort ändern")
        win.configure(bg=self.DARK["panel"])
        win.geometry("470x390")
        win.resizable(False, False)
        win.transient(parent)
        win.grab_set()
        tk.Label(win, text="Passwort ändern", bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 15)).pack(anchor="w", padx=24, pady=(22, 14))
        fields: list[tk.Entry] = []
        for title in ("Aktuelles Passwort", "Neues Passwort · mindestens 10 Zeichen", "Neues Passwort wiederholen"):
            tk.Label(win, text=title, bg=self.DARK["panel"], fg=self.DARK["muted"], font=("Segoe UI", 9)).pack(anchor="w", padx=24, pady=(7, 4))
            field = self.entry(win, show="•", width=40)
            field.pack(anchor="w", padx=24, ipady=8)
            fields.append(field)
            if title == "Neues Passwort · mindestens 10 Zeichen":
                self.add_password_strength_meter(win, field)

        def change() -> None:
            current, first, second = [x.get() for x in fields]
            try:
                checked, _legacy = open_password_wrapper_compat(current, self.config_data["password_wrapper"])
                if not hmac.compare_digest(checked, self.master_key):
                    raise CryptoraError("Aktuelles Passwort ist falsch.")
                validate_new_password(first, second)
                self.config_data["password_wrapper"] = create_wrapper(normalized_password_bytes(first), self.master_key, WRAP_PASSWORD_AAD)
                save_config(self.vault_dir, self.config_data)
                win.destroy()
                messagebox.showinfo(APP_NAME, "Passwort erfolgreich geändert.", parent=parent)
            except CryptoraError as exc:
                self.show_safe_error(APP_NAME, "Vorgang", exc, parent=win)
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Passwort speichern", exc, parent=win)

        self.button(win, "Passwort aktualisieren", change, primary=True).pack(anchor="w", padx=24, pady=18)

    def _clear_recovery_secret_if_unchanged(self) -> None:
        secret = self._clipboard_secret
        if not secret:
            return
        try:
            current = self.clipboard_get()
            if hmac.compare_digest(str(current), secret):
                self.clipboard_clear()
        except (tk.TclError, OSError):
            pass
        self._clipboard_secret = None

    def _copy_secret_to_clipboard(self, secret: str, parent: tk.Widget, clear_after_ms: int = 60_000) -> None:
        self.clipboard_clear()
        self.clipboard_append(secret)
        self._clipboard_secret = secret
        def clear_if_unchanged() -> None:
            self._clear_recovery_secret_if_unchanged()
        self.after(clear_after_ms, clear_if_unchanged)

    def rotate_recovery_key(self, parent: tk.Toplevel) -> None:
        if not messagebox.askyesno(APP_NAME, "Der bisherige Generalschlüssel wird ungültig. Einen neuen Schlüssel erstellen?", parent=parent):
            return
        raw, display = new_recovery_key()
        win = tk.Toplevel(parent)
        win.title("Neuer Generalschlüssel")
        win.configure(bg=self.DARK["panel"])
        win.geometry("530x270")
        win.resizable(False, False)
        win.transient(parent)
        win.grab_set()
        tk.Label(win, text="Neuen Generalschlüssel sichern", bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 14)).pack(anchor="w", padx=22, pady=(20, 10))
        text = tk.Text(win, height=3, wrap="word", bg=self.DARK["input"], fg=self.DARK["accent"],
                       relief="flat", font=("Consolas", 11), padx=10, pady=10)
        text.pack(fill="x", padx=22)
        text.insert("1.0", display)
        text.configure(state="disabled")
        def copy() -> None:
            self._copy_secret_to_clipboard(display, win)
            messagebox.showinfo(APP_NAME, "Neuer Generalschlüssel kopiert. Cryptora versucht, die Zwischenablage nach 60 Sekunden zu leeren. Win+V/Cloud-Synchronisation können Kopien dennoch behalten.", parent=win)
        self.button(win, "Kopieren", copy).pack(anchor="w", padx=22, pady=9)
        def commit() -> None:
            try:
                self.config_data["recovery_wrapper"] = create_wrapper(raw, self.master_key, WRAP_RECOVERY_AAD)
                save_config(self.vault_dir, self.config_data)
                self._set_capture_exclusion(False, win)
                win.destroy()
                messagebox.showinfo(APP_NAME, "Der neue Generalschlüssel ist aktiv. Der alte ist ungültig.", parent=parent)
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Vorgang", exc, parent=win)
        self.button(win, "Ich habe den neuen Schlüssel gesichert", commit, primary=True).pack(anchor="w", padx=22, pady=(3, 12))
        win.bind("<Destroy>", lambda event, w=win: self._set_capture_exclusion(False, w) if event.widget is w else None, add="+")

    def create_backup(self) -> None:
        if self.editor_closers and not self._close_open_editors():
            messagebox.showwarning(APP_NAME, "Ein geöffnetes Dokument konnte nicht gespeichert werden. Die Sicherung wurde nicht erstellt.", parent=self)
            return
        destination = filedialog.askdirectory(parent=self, title="Ort für die verschlüsselte Sicherung auswählen")
        if not destination:
            return
        parent_dir = Path(destination)
        if _is_within(parent_dir, self.vault_dir) or _is_within(self.vault_dir, parent_dir):
            messagebox.showwarning(APP_NAME, "Die Sicherung darf nicht im Cryptora-Tresor selbst oder in einem Unterordner liegen.", parent=self)
            return

        dialog = tk.Toplevel(self)
        dialog.title("Backup-Passwort festlegen")
        dialog.configure(bg=self.DARK["panel"])
        dialog.geometry("560x410")
        dialog.minsize(500, 380)
        dialog.transient(self)
        dialog.grab_set()
        tk.Label(dialog, text="Unabhängiges Backup-Passwort", bg=self.DARK["panel"], fg=self.DARK["text"],
                 font=("Segoe UI Semibold", 14)).pack(anchor="w", padx=24, pady=(22, 8))
        tk.Label(dialog, text="Dieses Passwort ist nicht dein Cryptora-Passwort. Ohne das Backup-Passwort kann die Sicherung nicht geöffnet werden. Bewahre es getrennt auf.",
                 bg=self.DARK["panel"], fg=self.DARK["muted"], wraplength=500, justify="left",
                 font=("Segoe UI", 9)).pack(anchor="w", padx=24, pady=(0, 12))
        tk.Label(dialog, text="Neues Backup-Passwort · mindestens 10 Zeichen", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 9)).pack(anchor="w", padx=24, pady=(5, 3))
        first = self.entry(dialog, show="•", width=44)
        first.pack(anchor="w", padx=24, ipady=8)
        self.add_password_strength_meter(dialog, first)
        tk.Label(dialog, text="Backup-Passwort wiederholen", bg=self.DARK["panel"], fg=self.DARK["muted"],
                 font=("Segoe UI", 9)).pack(anchor="w", padx=24, pady=(5, 3))
        second = self.entry(dialog, show="•", width=44)
        second.pack(anchor="w", padx=24, ipady=8)

        def create() -> None:
            try:
                password = first.get()
                validate_new_password(password, second.get())
                target = parent_dir / f"Cryptora_Backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.cryobak"
                details = create_encrypted_backup(self.data_root, target, password)
                dialog.destroy()
                messagebox.showinfo(
                    APP_NAME,
                    f"Separat verschlüsselte Sicherung erstellt:\n{target}\n\n"
                    f"Dateien: {details['files']} · Größe vor Verschlüsselung: {self.format_size(int(details['bytes']))}\n\n"
                    "Notiere das unabhängige Backup-Passwort sicher. Es lässt sich nicht aus deinem Tresor-Passwort ableiten.",
                    parent=self,
                )
                self.set_status("Separat verschlüsseltes Backup erstellt.")
            except Exception as exc:
                self.show_safe_error(APP_NAME, "Backup erstellen", exc, parent=dialog)

        actions = tk.Frame(dialog, bg=self.DARK["panel"])
        actions.pack(fill="x", padx=24, pady=18)
        self.button(actions, "Verschlüsselte Sicherung erstellen", create, primary=True).pack(side="left")
        self.button(actions, "Abbrechen", dialog.destroy).pack(side="right")
        second.bind("<Return>", lambda _e: create())
        first.focus_set()

    def _close_open_editors(self) -> bool:
        """Commit and close all editable document windows before vault mutations."""
        for win, closer in list(self.editor_closers.items()):
            try:
                if not closer():
                    return False
            except Exception:
                return False
        return True

    def _close_open_dialogs(self) -> None:
        """Close non-editor top-level dialogs before displaying the lock screen."""
        for child in list(self.winfo_children()):
            if isinstance(child, tk.Toplevel):
                try:
                    child.grab_release()
                except tk.TclError:
                    pass
                try:
                    child.destroy()
                except tk.TclError:
                    pass

    def _close_open_viewers(self) -> bool:
        if not self._close_open_editors():
            return False
        for win in list(self.viewer_windows):
            if win.winfo_exists():
                win.destroy()
        self.viewer_windows.clear()
        return True

    def lock_now(self, show_message: bool = False) -> bool:
        if self.busy:
            return False
        if not self._close_open_viewers():
            messagebox.showwarning(APP_NAME, "Cryptora konnte eine offene Änderung nicht speichern. Der Tresor bleibt entsperrt, bis du sie speicherst.", parent=self)
            return False
        self.master_key = None
        self.manifest = {"version": 1, "items": []}
        self.tree_nodes.clear()
        self.main_tree = None
        self.file_tree = None
        self.file_tree_nodes = {}
        self.current_folder_ref = None
        self.detail_name = None
        self.detail_info = None
        if self._search_trace_id is not None:
            try:
                self.search_var.trace_remove("write", self._search_trace_id)
            except tk.TclError:
                pass
            self._search_trace_id = None
        try:
            self.search_var.set("")
            self.status_var.set(tr("Gesperrt"))
        except Exception:
            pass
        self._close_open_dialogs()
        self.render_quick_lock_screen("Cryptora wurde wegen Inaktivität gesperrt." if show_message else None)
        return True

    def on_close(self) -> None:
        if self._screen_kind == "recovery_key" and not self._recovery_key_acknowledged:
            proceed = messagebox.askyesno(
                APP_NAME,
                "Du hast den einmalig angezeigten Generalschlüssel noch nicht bestätigt. Wenn du jetzt schließt, wird er nicht erneut angezeigt. Mit deinem Passwort kannst du später einen neuen Generalschlüssel erstellen. Trotzdem schließen?",
                icon="warning", parent=self,
            )
            if not proceed:
                return
        if self.busy:
            messagebox.showwarning(APP_NAME, "Ein Vorgang läuft noch. Bitte warte, bis Import oder Export abgeschlossen ist.", parent=self)
            return
        if not self._close_open_viewers():
            messagebox.showwarning(APP_NAME, "Offene Änderungen konnten nicht gespeichert werden. Cryptora bleibt geöffnet.", parent=self)
            return
        self._clear_recovery_secret_if_unchanged()
        self._clear_recovery_secret_if_unchanged()
        self.master_key = None
        self.destroy()


def main() -> None:
    try:
        app = CryptoraApp()
        app.mainloop()
    except Exception as exc:
        reference = write_error_log(app_data_dir(), "Programmstart", exc)
        try:
            messagebox.showerror(APP_NAME, f"Cryptora konnte nicht gestartet werden. Technische Details wurden lokal protokolliert (Fehler-ID {reference}).")
        except Exception:
            print(f"Cryptora konnte nicht gestartet werden (Fehler-ID {reference}).", file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
