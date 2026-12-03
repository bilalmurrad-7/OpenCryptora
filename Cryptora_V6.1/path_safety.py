"""Fail-closed helpers for filesystem entries that may redirect outside a tree.

Windows directory junctions and other reparse points are not reported as symbolic
links by pathlib on Python 3.11. Always inspect the lstat() attributes instead.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def is_link_or_reparse(path: Path | str) -> bool:
    """Return True for symlinks, Windows reparse points, or uninspectable paths."""
    candidate = Path(path)
    try:
        info = candidate.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        # A failed inspection must never be treated as a regular file/directory.
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    return bool(getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def is_regular_file_no_reparse(path: Path | str) -> bool:
    """True only when lstat sees a regular file, not a link/reparse point."""
    candidate = Path(path)
    try:
        info = candidate.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return False
    if getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return stat.S_ISREG(info.st_mode)


def is_regular_directory_no_reparse(path: Path | str) -> bool:
    """True only when lstat sees a directory, not a link/reparse point."""
    candidate = Path(path)
    try:
        info = candidate.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return False
    if getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return stat.S_ISDIR(info.st_mode)


def has_reparse_component(path: Path | str, stop_at: Path | str | None = None) -> bool:
    """Inspect path and its parents up to stop_at (inclusive), without following links."""
    candidate = Path(os.path.abspath(os.fspath(path)))
    boundary = Path(os.path.abspath(os.fspath(stop_at))) if stop_at is not None else None
    try:
        if boundary is not None:
            candidate.relative_to(boundary)
    except ValueError:
        return True

    current = candidate
    while True:
        if is_link_or_reparse(current):
            return True
        if boundary is not None and current == boundary:
            return False
        parent = current.parent
        if parent == current:
            return boundary is not None
        current = parent
