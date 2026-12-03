"""GUI regression checks for cached image zoom and smooth GIF playback."""
from __future__ import annotations

import io
import os
import tempfile
import threading
import time
from unittest.mock import patch
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PIL import Image

import cryptora


def make_gif() -> bytes:
    frames = [Image.new("RGB", (96, 72), color) for color in ("red", "green", "blue", "yellow")]
    output = io.BytesIO()
    frames[0].save(output, format="GIF", save_all=True, append_images=frames[1:],
                    duration=[40, 50, 60, 70], loop=0, disposal=2)
    return output.getvalue()


def make_truncated_gif() -> bytes:
    frames = []
    for index, color in enumerate(("red", "green", "blue", "yellow", "purple")):
        frame = Image.new("RGB", (160, 120), color)
        ImageDraw = __import__("PIL.ImageDraw", fromlist=["Draw"]).Draw
        ImageDraw(frame).text((12, 12), f"Frame {index + 1}", fill="white")
        frames.append(frame)
    output = io.BytesIO()
    frames[0].save(output, format="GIF", save_all=True, append_images=frames[1:],
                    duration=[70, 80, 90, 100, 110], loop=0, disposal=2, optimize=False)
    return output.getvalue()[:-30]


def make_png() -> bytes:
    output = io.BytesIO()
    Image.new("RGB", (240, 160), "purple").save(output, format="PNG")
    return output.getvalue()


def pump_until(app, predicate, timeout: float = 6.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.update()
        if predicate():
            return
        time.sleep(0.008)
    raise AssertionError("GUI operation did not complete before timeout")


def viewer_window(app, name: str):
    for win in list(app.viewer_windows):
        if win.winfo_exists() and name in win.title():
            return win
    raise AssertionError(f"viewer window not found: {name}")


def main() -> None:
    os.environ["LOCALAPPDATA"] = tempfile.mkdtemp(prefix="cryptora-0510-image-gui-")
    app = cryptora.CryptoraApp()
    app.deiconify()
    original_worker = cryptora.run_parser_worker
    worker_calls: list[str] = []
    calls_lock = threading.Lock()

    def counted_worker(kind, data, args=None, timeout=45):
        with calls_lock:
            worker_calls.append(kind)
        return original_worker(kind, data, args, timeout)

    try:
        with patch.object(cryptora, "run_parser_worker", side_effect=counted_worker):
            app.open_image_viewer(make_gif(), "smooth-test.gif")
            gif_win = viewer_window(app, "smooth-test.gif")
            gif_state = gif_win._cryptora_image_state
            canvas = gif_win._cryptora_image_canvas
            pump_until(app, lambda: not gif_state["loading"] and gif_state["photos"]
                       and all(photo is not None for photo in gif_state["photos"]))

            assert gif_state["animated"] is True
            assert gif_state["frame_count"] == 4
            assert tuple(map(str, gif_win.resizable())) == ("1", "1"), gif_win.resizable()
            controlbar = gif_win._cryptora_controlbar
            assert controlbar.winfo_ismapped(), "GIF controls must remain visible"
            initial_width, initial_height = gif_win._cryptora_initial_size
            assert initial_width <= gif_win.winfo_screenwidth() - 40
            assert initial_height <= gif_win.winfo_screenheight() - 40
            # A CMD-like smaller window must still keep the complete control strip in view.
            gif_win.geometry("650x430+20+20")
            gif_win.update_idletasks(); gif_win.update()
            assert controlbar.winfo_ismapped()
            bottom = controlbar.winfo_rooty() + controlbar.winfo_height()
            window_bottom = gif_win.winfo_rooty() + gif_win.winfo_height()
            assert bottom <= window_bottom + 4, (bottom, window_bottom)
            assert gif_state["durations"] == [40, 50, 60, 70]
            assert canvas.cget("cursor") == "arrow"
            assert canvas.bind("<MouseWheel>")
            assert gif_win._cryptora_frame_label.cget("text").startswith("FRAME ")
            assert gif_state["playing"] is True
            speed_combo = gif_win._cryptora_speed_combo
            speed_combo.current(5)
            speed_combo.event_generate("<<ComboboxSelected>>")
            gif_win.update()
            assert gif_state["speed"] == 2.0, gif_state["speed"]
            speed_combo.current(2)
            speed_combo.event_generate("<<ComboboxSelected>>")
            gif_win.update()
            assert gif_state["speed"] == 1.0, gif_state["speed"]

            # The counter must move through sequential frames during playback.
            start_index = gif_state["index"]
            pump_until(app, lambda: gif_state["index"] != start_index, timeout=2.0)

            # Top-right zoom percentage and toolbar zoom buttons are gone.
            toolbar = gif_win.winfo_children()[0]
            toolbar_texts = []
            for child in toolbar.winfo_children():
                try:
                    toolbar_texts.append(str(child.cget("text")))
                except Exception:
                    pass
            assert not any("%" in value for value in toolbar_texts), toolbar_texts
            assert not any(value in {"+", "−", "100%", "An Fenster anpassen"} for value in toolbar_texts)

            # Wheel zoom is anchored at the pointer, leaves the cursor unchanged,
            # and only uses the one initial isolated parser call.
            before_zoom = gif_state["zoom"]
            canvas.event_generate("<MouseWheel>", x=max(2, canvas.winfo_width() // 2),
                                  y=max(2, canvas.winfo_height() // 2), delta=120)
            pump_until(app, lambda: not gif_state["loading"] and gif_state["zoom"] > before_zoom)
            assert canvas.cget("cursor") == "arrow"
            assert worker_calls.count("image_bundle") == 1, worker_calls
            assert gif_state["playing"] is True, "GIF playback should resume after zoom rendering"

            gif_win.destroy()
            app.update()

            # Still image zoom also comes from the one cached decoded frame.
            calls_before = len(worker_calls)
            app.open_image_viewer(make_png(), "still-test.png")
            still_win = viewer_window(app, "still-test.png")
            still_state = still_win._cryptora_image_state
            still_canvas = still_win._cryptora_image_canvas
            pump_until(app, lambda: not still_state["loading"] and len(still_state["photos"]) == 1
                       and still_state["photos"][0] is not None)
            assert still_state["animated"] is False
            assert still_win._cryptora_frame_label.cget("text").startswith("STANDBILD")
            assert not still_win._cryptora_controlbar.winfo_ismapped(), "still image should not reserve space for GIF controls"
            still_zoom = still_state["zoom"]
            still_canvas.event_generate("<MouseWheel>", x=max(2, still_canvas.winfo_width() // 2),
                                        y=max(2, still_canvas.winfo_height() // 2), delta=120)
            pump_until(app, lambda: not still_state["loading"] and still_state["zoom"] > still_zoom)
            assert still_canvas.cget("cursor") == "arrow"
            assert still_canvas.bind("<MouseWheel>")
            assert len(worker_calls) == calls_before + 1, worker_calls
            still_win.destroy()
            app.update()

            # A damaged later frame should keep the already decoded part of the GIF.
            app.open_image_viewer(make_truncated_gif(), "partial-test.gif")
            partial_win = viewer_window(app, "partial-test.gif")
            partial_state = partial_win._cryptora_image_state
            pump_until(app, lambda: not partial_state["loading"] and partial_state["photos"]
                       and all(photo is not None for photo in partial_state["photos"]))
            assert partial_state["partial"] is True
            assert partial_state["frame_count"] < 5
            assert "TEILWEISE" in partial_win._cryptora_frame_label.cget("text")
            partial_win.destroy()
            app.update()

    finally:
        app.destroy()
    print("GUI image viewer smoke 0.5.10 passed: arrow cursor, wheel zoom, no zoom toolbar, single parser pass, sequential GIF frame counter/playback, cached still-image zoom.")


if __name__ == "__main__":
    main()
