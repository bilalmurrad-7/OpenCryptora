"""Tk state/keyboard regression checks. Run under xvfb-run on Linux or on Windows GUI sessions."""
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
import sys

# Direct script execution places tests/ first on sys.path; add project root explicitly.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cryptora import CryptoraApp, messagebox


class FakeWidget:
    def __init__(self, toplevel, widget_class="TButton"):
        self._top = toplevel
        self._class = widget_class
    def winfo_toplevel(self):
        return self._top
    def winfo_class(self):
        return self._class


def main():
    app = CryptoraApp()
    app.withdraw()
    app.update_idletasks()
    try:
        # Setup, recovery-key and password-reset forms must retain normal TAB navigation.
        app.master_key = b"K" * 32
        app._screen_kind = "recovery_key"
        assert app._on_tab_hotkey(SimpleNamespace(widget=FakeWidget(app))) is None
        app._screen_kind = "reset_password"
        assert app._on_tab_hotkey(SimpleNamespace(widget=FakeWidget(app, "Entry"))) is None

        # Any input field and modal dialog keeps normal TAB focus traversal.
        app._screen_kind = "main"
        assert app._on_tab_hotkey(SimpleNamespace(widget=FakeWidget(app, "Entry"))) is None
        other_window = object()
        assert app._on_tab_hotkey(SimpleNamespace(widget=FakeWidget(other_window, "TButton"))) is None

        # A TAB from the main surface locks; a second TAB on the quick-lock surface closes.
        locked = {"called": 0}
        def fake_lock(show_message=False):
            locked["called"] += 1
            app.master_key = None
            app._screen_kind = "quick_lock"
            return True
        app.lock_now = fake_lock
        app._last_tab_press = None
        assert app._on_tab_hotkey(SimpleNamespace(widget=FakeWidget(app, "TButton"))) == "break"
        assert locked["called"] == 1
        assert app._screen_kind == "quick_lock"
        assert app._on_tab_hotkey(SimpleNamespace(widget=FakeWidget(app, "Entry"))) is None
        closed = {"called": 0}
        app.on_close = lambda: closed.__setitem__("called", closed["called"] + 1)
        app._last_tab_press = 0.0
        with patch("cryptora.time.monotonic", return_value=0.2):
            assert app._on_tab_hotkey(SimpleNamespace(widget=FakeWidget(app, "TButton"))) == "break"
        assert closed["called"] == 1

        # An Auto-Lock save failure must not create repeated warning windows every five seconds.
        app.master_key = b"K" * 32
        app._screen_kind = "main"
        app.config_data = {"preferences": {"auto_lock_minutes": 1}}
        app.last_activity = 0.0
        app._auto_lock_warning_shown = False
        failed = {"called": 0}
        def failed_lock(show_message=False):
            failed["called"] += 1
            return False
        app.lock_now = failed_lock
        with patch("cryptora.time.monotonic", return_value=120.0), patch.object(app, "after"):
            app._check_auto_lock()
            app._check_auto_lock()
        assert failed["called"] == 1
        assert app._auto_lock_warning_shown

        # Closing the first-recovery-key screen requires explicit acknowledgement.
        app._screen_kind = "recovery_key"
        app._recovery_key_acknowledged = False
        app.on_close = CryptoraApp.on_close.__get__(app, CryptoraApp)
        with patch.object(messagebox, "askyesno", return_value=False):
            app.on_close()
        assert app.winfo_exists()
    finally:
        app.destroy()
    print("GUI smoke 0.5.6 passed: TAB screen gating, form navigation, quick lock, double TAB and one-shot Auto-Lock warning.")


if __name__ == "__main__":
    main()
