from __future__ import annotations

import os
import subprocess
import tempfile
import time
from pathlib import Path


def main() -> int:
    project = Path(__file__).resolve().parents[1]
    app = project / "dist" / "Cryptora" / "Cryptora.exe"
    parser = project / "dist" / "Cryptora" / "CryptoraParser" / "CryptoraParser.exe"
    if not app.is_file() or not parser.is_file():
        raise SystemExit("Cryptora.exe and the onedir CryptoraParser\\CryptoraParser.exe must exist.")
    with tempfile.TemporaryDirectory(prefix="cryptora-v6-smoke-") as local_data:
        env = os.environ.copy()
        env["LOCALAPPDATA"] = local_data
        proc = subprocess.Popen([str(app)], cwd=str(app.parent), env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            time.sleep(5)
            if proc.poll() is not None:
                stderr = proc.stderr.read() if proc.stderr else b""
                raise SystemExit(f"Cryptora.exe exited early with {proc.returncode}: {stderr[-2000:]!r}")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
    print("Windows frozen app startup smoke passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
