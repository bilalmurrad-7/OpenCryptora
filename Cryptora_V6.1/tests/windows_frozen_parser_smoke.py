from __future__ import annotations

import io
import sys
from pathlib import Path

from PIL import Image

import cryptora


def main() -> int:
    project = Path(__file__).resolve().parents[1]
    app = project / "dist" / "Cryptora" / "Cryptora.exe"
    parser = project / "dist" / "Cryptora" / "CryptoraParser" / "CryptoraParser.exe"
    if not app.is_file() or not parser.is_file():
        raise SystemExit(f"Missing frozen app or onedir parser: {app} / {parser}")

    image = Image.new("RGB", (24, 16), "#cc9944")
    data = io.BytesIO()
    image.save(data, format="PNG")

    # Exercise the production parent->parser path. On Windows this starts the
    # parser suspended, assigns/verifies its Job Object membership, resumes its
    # primary thread, and only then sends the untrusted file bytes over stdin.
    old_executable = sys.executable
    had_frozen = hasattr(sys, "frozen")
    old_frozen = getattr(sys, "frozen", None)
    sys.executable = str(app)
    sys.frozen = True
    try:
        result = cryptora.run_parser_worker("image_info", data.getvalue(), {}, timeout=35)
    finally:
        sys.executable = old_executable
        if had_frozen:
            sys.frozen = old_frozen
        else:
            delattr(sys, "frozen")

    if result.get("width") != 24 or result.get("height") != 16:
        raise SystemExit(f"Unexpected parser response: {result!r}")
    print("Windows frozen parser smoke passed: suspended start, Job Object membership check, resume, and image parse.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
