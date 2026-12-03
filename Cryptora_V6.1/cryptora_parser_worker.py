"""Isolated parser worker for untrusted imported documents.

This process receives only decrypted file bytes and a bounded operation request.
It never receives the Cryptora master key, password wrapper, manifest or vault path.
Communication is JSON over stdin/stdout; untrusted pickle is never used.
"""
from __future__ import annotations

import base64
import io
import json
import os
import sys
import zipfile
import warnings
from typing import Any

MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_OUTPUT_BYTES = 96 * 1024 * 1024
MAX_ZIP_UNCOMPRESSED = 128 * 1024 * 1024


class WorkerError(Exception):
    pass


def _read_stdin(limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(0, min(1024 * 1024, limit + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            raise WorkerError("request-too-large")
    return b"".join(chunks)


def _write_stdout(payload: bytes) -> None:
    if len(payload) > MAX_OUTPUT_BYTES:
        raise WorkerError("response-too-large")
    view = memoryview(payload)
    while view:
        written = os.write(1, view[:1024 * 1024])
        view = view[written:]


def _decode_request(raw: bytes) -> tuple[str, bytes, dict[str, Any]]:
    try:
        request = json.loads(raw.decode("utf-8"))
        kind = str(request["kind"])
        encoded = str(request.get("data", ""))
        data = base64.b64decode(encoded, validate=True) if encoded else b""
        args = request.get("args") if isinstance(request.get("args"), dict) else {}
    except Exception as exc:
        raise WorkerError("invalid-request") from exc
    if len(data) > MAX_INPUT_BYTES:
        raise WorkerError("file-too-large")
    return kind, data, args


def _validate_zip(data: bytes, max_total: int) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > 20_000:
                raise WorkerError("archive-too-many-entries")
            total = 0
            for info in infos:
                if info.file_size < 0 or info.compress_size < 0:
                    raise WorkerError("archive-invalid-size")
                total += info.file_size
                if total > max_total:
                    raise WorkerError("archive-uncompressed-too-large")
                if info.file_size > 32 * 1024 * 1024:
                    raise WorkerError("archive-entry-too-large")
                if info.compress_size > 0 and info.file_size > 8 * 1024 * 1024 and info.file_size / info.compress_size > 500:
                    raise WorkerError("archive-ratio-too-high")
    except zipfile.BadZipFile as exc:
        raise WorkerError("archive-invalid") from exc


def _png_bytes(image: Any, max_width: int, max_height: int, *, fast: bool = False, allow_upscale: bool = False) -> bytes:
    from PIL import Image
    if image.width <= 0 or image.height <= 0 or image.width * image.height > 40_000_000:
        raise WorkerError("image-dimensions-invalid")
    image = image.convert("RGBA")
    original_width, original_height = image.size
    scale = min(max_width / max(1, original_width), max_height / max(1, original_height))
    if scale < 1.0 or allow_upscale:
        target = (max(1, int(original_width * scale)), max(1, int(original_height * scale)))
        if target != image.size:
            image = image.resize(target, Image.Resampling.LANCZOS)
    output = io.BytesIO()
    image.save(output, format="PNG", optimize=not fast, compress_level=1 if fast else 6)
    result = output.getvalue()
    if len(result) > 16 * 1024 * 1024:
        raise WorkerError("rendered-image-too-large")
    return result


def _image_frame_duration(source: Any) -> int:
    """Return a bounded GIF delay; malformed optional timing metadata falls back smoothly."""
    try:
        return min(2000, max(20, int(source.info.get("duration", 100) or 100)))
    except (OSError, EOFError, SyntaxError, ValueError, TypeError):
        return 100


def _handle_image(kind: str, data: bytes, args: dict[str, Any]) -> dict[str, Any]:
    from PIL import Image
    if len(data) > MAX_INPUT_BYTES:
        raise WorkerError("image-too-large")
    try:
        opened = Image.open(io.BytesIO(data))
    except (OSError, ValueError, SyntaxError) as exc:
        raise WorkerError("image-open-failed") from exc

    with opened as source:
        width, height = source.size
        if width <= 0 or height <= 0 or width * height > 40_000_000:
            raise WorkerError("image-dimensions-invalid")
        image_format = str(source.format or "").upper()
        count_known = True
        try:
            frame_count = int(getattr(source, "n_frames", 1))
        except (OSError, EOFError, SyntaxError, ValueError):
            # Some partially damaged GIFs throw while Pillow scans the frame table.
            # Read sequentially from frame zero and preserve every frame that is valid.
            frame_count = 60
            count_known = False
        if count_known and (frame_count < 1 or frame_count > 300):
            raise WorkerError("animation-frame-limit")
        if not count_known:
            frame_count = 60  # A bounded fallback avoids unbounded damaged animations.

        try:
            source_animated = bool(getattr(source, "is_animated", False))
        except (OSError, EOFError, SyntaxError, ValueError):
            source_animated = image_format == "GIF"
        animated_flag = frame_count > 1 and (source_animated or image_format == "GIF")
        if kind == "image_info":
            durations: list[int] = []
            partial = not count_known
            for index in range(frame_count):
                try:
                    source.seek(index)
                    durations.append(_image_frame_duration(source))
                except EOFError:
                    break
                except (OSError, SyntaxError, ValueError):
                    if durations:
                        partial = True
                        break
                    raise WorkerError("image-frame-unreadable")
            if not durations:
                raise WorkerError("image-frame-unreadable")
            return {"width": width, "height": height, "frames": len(durations),
                    "format": image_format, "durations": durations,
                    "animated": bool(animated_flag and len(durations) > 1), "partial": partial}

        if kind == "image_frame":
            index = int(args.get("index", 0))
            if index < 0 or index >= frame_count:
                raise WorkerError("frame-out-of-range")
            max_width = max(1, min(8000, int(args.get("max_width", 1200))))
            max_height = max(1, min(8000, int(args.get("max_height", 900))))
            try:
                source.seek(index)
                frame = source.copy()
                frame.load()
                result = _png_bytes(frame, max_width, max_height, allow_upscale=True)
            except (OSError, EOFError, SyntaxError, ValueError) as exc:
                raise WorkerError("image-frame-unreadable") from exc
            return {"png": base64.b64encode(result).decode("ascii")}

        if kind in ("image_frames", "image_bundle"):
            # Decode each frame once. A damaged later GIF frame no longer prevents
            # the already-decoded leading frames from being previewed.
            max_width = max(1, min(4000, int(args.get("max_width", 1600))))
            max_height = max(1, min(4000, int(args.get("max_height", 1200))))
            pixel_budget = max(1_000_000, min(24_000_000, int(args.get("max_total_pixels", 24_000_000))))
            png_budget = 60 * 1024 * 1024
            budget_frame_count = max(1, frame_count)
            per_frame_budget = max(1, pixel_budget // budget_frame_count)
            scale = min(
                1.0,
                max_width / max(1, width),
                max_height / max(1, height),
                (per_frame_budget / max(1, width * height)) ** 0.5,
            )
            target_width = max(1, int(width * scale))
            target_height = max(1, int(height * scale))
            encoded_frames: list[str] = []
            output_durations: list[int] = []
            total_png_bytes = 0
            total_pixels = 0
            partial = not count_known
            reached_end = False
            for index in range(frame_count):
                try:
                    source.seek(index)
                except EOFError:
                    reached_end = True
                    break
                except (OSError, SyntaxError, ValueError) as exc:
                    if encoded_frames:
                        partial = True
                        break
                    raise WorkerError("image-frame-unreadable") from exc
                try:
                    frame = source.copy()
                    frame.load()
                    png = _png_bytes(frame, target_width, target_height, fast=True, allow_upscale=True)
                except (OSError, EOFError, SyntaxError, ValueError) as exc:
                    if encoded_frames:
                        partial = True
                        break
                    raise WorkerError("image-frame-unreadable") from exc
                total_png_bytes += len(png)
                total_pixels += max(1, target_width * target_height)
                if total_png_bytes > png_budget or total_pixels > pixel_budget + frame_count:
                    if encoded_frames:
                        partial = True
                        break
                    raise WorkerError("image-cache-limit")
                encoded_frames.append(base64.b64encode(png).decode("ascii"))
                output_durations.append(_image_frame_duration(source))

            if not encoded_frames:
                raise WorkerError("image-frame-unreadable")
            if not count_known and not reached_end and len(encoded_frames) >= frame_count:
                partial = True
            decoded_count = len(encoded_frames)
            if not count_known and reached_end:
                partial = False
            if count_known and decoded_count < frame_count:
                partial = True
            result = {
                "frames": encoded_frames,
                "durations": output_durations,
                "width": target_width,
                "height": target_height,
                "scaled": scale < 0.999,
                "partial": partial,
                "source_frame_count": decoded_count if not count_known else frame_count,
            }
            if kind == "image_bundle":
                result.update({
                    "original_width": width,
                    "original_height": height,
                    "format": image_format,
                    "animated": bool(animated_flag and decoded_count > 1),
                })
            return result
    raise WorkerError("unknown-image-operation")


def _handle_pdf(kind: str, data: bytes, args: dict[str, Any]) -> dict[str, Any]:
    import pypdfium2 as pdfium
    if len(data) > MAX_INPUT_BYTES:
        raise WorkerError("pdf-too-large")
    pdf = pdfium.PdfDocument(data)
    try:
        count = len(pdf)
        if count < 1 or count > 500:
            raise WorkerError("pdf-page-limit")
        if kind == "pdf_info":
            return {"pages": count}
        if kind == "pdf_page":
            index = int(args.get("index", 0))
            if index < 0 or index >= count:
                raise WorkerError("page-out-of-range")
            page = pdf[index]
            width, height = page.get_size()
            if width <= 0 or height <= 0:
                raise WorkerError("pdf-invalid-page")
            scale = min(1.15, 2600 / max(width, height), (40_000_000 / (width * height)) ** 0.5)
            image = page.render(scale=scale).to_pil()
            image.thumbnail((1000, 700))
            output = io.BytesIO()
            image.save(output, format="PNG", optimize=True)
            result = output.getvalue()
            if len(result) > 16 * 1024 * 1024:
                raise WorkerError("pdf-render-too-large")
            return {"png": base64.b64encode(result).decode("ascii"), "pages": count}
    finally:
        try:
            pdf.close()
        except Exception:
            pass
    raise WorkerError("unknown-pdf-operation")


def _handle_docx(kind: str, data: bytes, args: dict[str, Any]) -> dict[str, Any]:
    from docx import Document
    if len(data) > 32 * 1024 * 1024:
        raise WorkerError("docx-too-large")
    _validate_zip(data, 128 * 1024 * 1024)
    doc = Document(io.BytesIO(data))
    if kind == "docx_preview":
        paragraphs: list[str] = []
        table_text: list[str] = []
        total = 0
        for paragraph in doc.paragraphs[:10_000]:
            if paragraph.text.strip() and total < 1_000_000:
                piece = paragraph.text[:max(0, 1_000_000 - total)]
                paragraphs.append(piece)
                total += len(piece)
        for table in doc.tables[:30]:
            for row in table.rows[:200]:
                if total >= 1_000_000:
                    break
                piece = " | ".join(cell.text.replace("\n", " / ") for cell in row.cells)
                piece = piece[:max(0, 1_000_000 - total)]
                table_text.append(piece)
                total += len(piece)
        text = "\n".join(paragraphs + (["", "— Tabellen —"] + table_text if table_text else []))
        if total >= 1_000_000:
            text += "\n\n[Dokumentvorschau nach 1.000.000 Zeichen gekürzt.]"
        return {"text": text}
    if kind == "docx_append":
        extra = str(args.get("text", ""))
        if len(extra) > 1_000_000:
            raise WorkerError("docx-text-too-large")
        for line in extra.splitlines():
            doc.add_paragraph(line)
        output = io.BytesIO()
        doc.save(output)
        content = output.getvalue()
        if len(content) > 32 * 1024 * 1024:
            raise WorkerError("docx-output-too-large")
        return {"output": base64.b64encode(content).decode("ascii")}
    raise WorkerError("unknown-docx-operation")


def _handle_xlsx(kind: str, data: bytes, args: dict[str, Any]) -> dict[str, Any]:
    import openpyxl
    if len(data) > 32 * 1024 * 1024:
        raise WorkerError("xlsx-too-large")
    _validate_zip(data, 64 * 1024 * 1024)
    if kind == "xlsx_preview":
        wb = openpyxl.load_workbook(io.BytesIO(data), data_only=False, read_only=True)
        try:
            names = list(wb.sheetnames)
            if not names or len(names) > 50:
                raise WorkerError("xlsx-sheet-limit")
            return {"sheetnames": names}
        finally:
            wb.close()
    wb = openpyxl.load_workbook(io.BytesIO(data), data_only=False, read_only=(kind == "xlsx_sheet"))
    try:
        names = list(wb.sheetnames)
        if len(names) > 50:
            raise WorkerError("xlsx-sheet-limit")
        if kind == "xlsx_apply":
            estimated_cells = 0
            for ws in wb.worksheets:
                rows = int(ws.max_row or 1)
                cols = int(ws.max_column or 1)
                if rows > 1_000_000 or cols > 16_384:
                    raise WorkerError("xlsx-dimension-limit")
                estimated_cells += rows * cols
                if estimated_cells > 5_000_000:
                    raise WorkerError("xlsx-cell-limit")
        if kind == "xlsx_sheet":
            name = str(args.get("sheet", names[0]))
            if name not in wb.sheetnames:
                raise WorkerError("xlsx-sheet-not-found")
            ws = wb[name]
            max_row = min(max(1, int(ws.max_row or 1)), 100)
            max_col = min(max(1, int(ws.max_column or 1)), 20)
            rows = []
            for row in ws.iter_rows(min_row=1, max_row=max_row, min_col=1, max_col=max_col, values_only=True):
                rows.append(["" if value is None else str(value)[:100] for value in row] + [""] * (20 - len(row)))
            return {"rows": rows, "sheetnames": names}
        if kind == "xlsx_apply":
            edits = args.get("edits", [])
            if not isinstance(edits, list) or len(edits) > 5000:
                raise WorkerError("xlsx-edit-limit")
            for edit in edits:
                if not isinstance(edit, dict):
                    continue
                sheet = str(edit.get("sheet", ""))
                cell = str(edit.get("cell", ""))
                if sheet not in wb.sheetnames or len(cell) > 16:
                    raise WorkerError("xlsx-edit-invalid")
                wb[sheet][cell] = edit.get("value")
            output = io.BytesIO()
            wb.save(output)
            content = output.getvalue()
            if len(content) > 32 * 1024 * 1024:
                raise WorkerError("xlsx-output-too-large")
            return {"output": base64.b64encode(content).decode("ascii")}
    finally:
        wb.close()
    raise WorkerError("unknown-xlsx-operation")


def _handle_pptx(kind: str, data: bytes, args: dict[str, Any]) -> dict[str, Any]:
    from pptx import Presentation
    from pptx.enum.shapes import MSO_SHAPE_TYPE
    from PIL import Image
    if kind != "pptx_extract" or len(data) > MAX_INPUT_BYTES:
        raise WorkerError("pptx-too-large-or-invalid-operation")
    _validate_zip(data, 128 * 1024 * 1024)
    presentation = Presentation(io.BytesIO(data))
    if len(presentation.slides) > 300:
        raise WorkerError("pptx-slide-limit")
    slides = []
    total_image_bytes = 0
    image_count = 0
    total_text_chars = 0
    for index, slide in enumerate(presentation.slides, start=1):
        images = []
        texts = []
        for shape in slide.shapes:
            try:
                if shape.shape_type == MSO_SHAPE_TYPE.PICTURE and image_count < 100:
                    blob = shape.image.blob
                    if len(blob) > 20 * 1024 * 1024 or total_image_bytes + len(blob) > 64 * 1024 * 1024:
                        continue
                    with warnings.catch_warnings():
                        warnings.simplefilter("error", Image.DecompressionBombWarning)
                        with Image.open(io.BytesIO(blob)) as img:
                            png = _png_bytes(img, 900, 520)
                    if total_image_bytes + len(png) > 64 * 1024 * 1024:
                        continue
                    images.append(base64.b64encode(png).decode("ascii"))
                    total_image_bytes += len(png)
                    image_count += 1
                elif getattr(shape, "has_text_frame", False) and shape.text.strip() and total_text_chars < 1_000_000:
                    piece = shape.text.strip()[:max(0, 1_000_000 - total_text_chars)]
                    texts.append(piece)
                    total_text_chars += len(piece)
            except Exception:
                continue
        slides.append({"number": index, "images": images, "text": "\n\n".join(texts)})
    return {"slides": slides}


def dispatch(request: dict[str, Any]) -> dict[str, Any]:
    kind, data, args = _decode_request(json.dumps(request).encode("utf-8"))
    if kind.startswith("image_"):
        return _handle_image(kind, data, args)
    if kind.startswith("pdf_"):
        return _handle_pdf(kind, data, args)
    if kind.startswith("docx_"):
        return _handle_docx(kind, data, args)
    if kind.startswith("xlsx_"):
        return _handle_xlsx(kind, data, args)
    if kind == "pptx_extract":
        return _handle_pptx(kind, data, args)
    raise WorkerError("unknown-operation")


def main() -> None:
    operation = ""
    try:
        raw = _read_stdin(96 * 1024 * 1024)
        request = json.loads(raw.decode("utf-8"))
        operation = str(request.get("kind", ""))
        response = {"ok": True, "result": dispatch(request)}
    except WorkerError as exc:
        response = {"ok": False, "error": str(exc)[:64] or "parser-failed"}
    except OSError:
        response = {"ok": False, "error": "image-frame-unreadable" if operation.startswith("image_") else "parser-io-error"}
    except Exception:
        # Do not echo parser exception text or user-controlled paths to the UI/parent.
        response = {"ok": False, "error": "parser-failed"}
    encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    _write_stdout(encoded)


if __name__ == "__main__":
    main()
