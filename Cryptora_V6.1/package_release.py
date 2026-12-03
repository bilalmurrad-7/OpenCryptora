"""Build a clean Cryptora source release from an exact, Windows-safe allow-list."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
from zipfile import ZIP_DEFLATED, ZipFile

from path_safety import has_reparse_component, is_regular_directory_no_reparse, is_regular_file_no_reparse

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "release_files.json"
GENERATED_DIRS = {".venv", "venv", "build", "dist", "__pycache__"}


def load_manifest() -> dict:
    data = json.loads(MANIFEST.read_text("utf-8"))
    if data.get("product") != "Cryptora" or data.get("version") != (ROOT / "VERSION").read_text("ascii").strip():
        raise ValueError("Release manifest and VERSION are inconsistent.")
    for key in ("files", "directories", "directory_files"):
        if not isinstance(data.get(key), list):
            raise ValueError(f"Invalid {key} allow-list.")
    return data


def checked_relative(value: str) -> Path:
    """Accept only portable POSIX relative paths; reject Windows path syntax too."""
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value or ":" in value:
        raise ValueError(f"Unsafe release path: {value!r}")
    posix = PurePosixPath(value)
    windows = PureWindowsPath(value)
    if (posix.is_absolute() or windows.is_absolute() or windows.drive or windows.root or
            not posix.parts or any(part in ("", ".", "..") for part in posix.parts)):
        raise ValueError(f"Unsafe release path: {value!r}")
    if any(part.endswith((".", " ")) for part in posix.parts):
        raise ValueError(f"Unsafe Windows path component: {value!r}")
    if any(part.casefold() in GENERATED_DIRS for part in posix.parts):
        raise ValueError(f"Generated/runtime directory is never a release input: {value!r}")
    return Path(*posix.parts)


def checked_source_path(relative: str | Path, *, expect_directory: bool = False) -> Path:
    rel = checked_relative(relative.as_posix() if isinstance(relative, Path) else str(relative))
    root = ROOT.resolve(strict=True)
    path = ROOT / rel
    if has_reparse_component(path, ROOT):
        raise ValueError(f"Release path contains a symlink/reparse point: {rel}")
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Release path is missing or escapes project root: {rel}") from exc
    if expect_directory:
        if not is_regular_directory_no_reparse(path):
            raise ValueError(f"Required release directory missing or unsafe: {rel}")
    elif not is_regular_file_no_reparse(path):
        raise ValueError(f"Required release file missing or unsafe: {rel}")
    return path


def iter_release_files(manifest: dict):
    seen: set[str] = set()
    allowed_directories = {
        checked_relative(str(item)).as_posix().casefold()
        for item in manifest["directories"]
    }

    def add(value: object, *, nested: bool):
        rel = checked_relative(str(value))
        key = rel.as_posix().casefold()
        if nested:
            if len(rel.parts) < 2 or rel.parts[0].casefold() not in allowed_directories:
                raise ValueError(f"Release path is outside declared directories: {rel}")
        elif len(rel.parts) != 1:
            raise ValueError(f"Root release entry must be a single filename: {rel}")
        if key in seen:
            raise ValueError(f"Duplicate release path: {rel}")
        seen.add(key)
        path = checked_source_path(rel)
        return rel, path

    for value in manifest["files"]:
        yield add(value, nested=False)
    for value in manifest["directory_files"]:
        yield add(value, nested=True)

    for folder_value in manifest["directories"]:
        folder = checked_relative(str(folder_value))
        checked_source_path(folder, expect_directory=True)


def main() -> int:
    manifest = load_manifest()
    version = manifest["version"]
    release_dir = ROOT / "release"
    release_dir.mkdir(exist_ok=True)
    output = release_dir / f"Cryptora_v{version}.zip"
    entries = list(iter_release_files(manifest))
    with ZipFile(output, "w", ZIP_DEFLATED, compresslevel=9) as archive:
        for rel, path in entries:
            archive.write(path, Path(f"Cryptora_V{version}") / rel)
    with ZipFile(output, "r") as archive:
        bad = archive.testzip()
        if bad:
            raise RuntimeError(f"ZIP integrity check failed for {bad}")
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    checksum = output.with_suffix(output.suffix + ".sha256")
    checksum.write_text(f"{digest}  {output.name}\n", encoding="ascii")
    print(f"Created {output} ({len(entries)} files), SHA-256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
