"""Signature artwork: drawn strokes, typed names, images, SVG and PDF files.

Every source is reduced to a :class:`Drawing`, which can be stored as JSON and placed in
any signature later. Runs inside the parser sandbox because the inputs are untrusted.
"""

from __future__ import annotations

import base64
import io
import warnings
from typing import Any

import pikepdf
import pypdfium2 as pdfium
from PIL import Image, ImageOps, UnidentifiedImageError

from ..errors import AppError
from .model import Drawing, ImageMark, Mark, PathMark, PdfMark
from .svg import read_svg
from .text import SCRIPT_FONTS, shape, text_mark, unsupported_characters

MAX_IMAGE_PIXELS = 40_000_000
MAX_IMAGE_SIDE = 2400
MAX_PDF_BYTES = 10 * 1024 * 1024
INK = (0.075, 0.153, 0.463)


def from_image(data: bytes) -> Drawing:
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            opened = Image.open(io.BytesIO(data), formats=("PNG", "JPEG", "WEBP"))
            img: Image.Image = ImageOps.exif_transpose(opened)
            has_alpha = "A" in img.getbands() or "transparency" in img.info
            img = img.convert("RGBA" if has_alpha else "RGB")
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise AppError("image_too_large") from exc
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError) as exc:
        raise AppError("image_invalid") from exc
    if max(img.size) > MAX_IMAGE_SIDE:
        img.thumbnail((MAX_IMAGE_SIDE, MAX_IMAGE_SIDE), Image.Resampling.LANCZOS)
    # Re-encoding from raw pixels drops EXIF, GPS and any trailing data.
    clean = Image.frombytes(img.mode, img.size, img.tobytes())
    out = io.BytesIO()
    clean.save(out, "PNG", optimize=True)
    w, h = clean.size
    return Drawing(w, h, [ImageMark(out.getvalue(), (w, 0, 0, h, 0, 0))])


def from_pdf(data: bytes) -> Drawing:
    if len(data) > MAX_PDF_BYTES:
        raise AppError("pdf_art_too_large")
    try:
        with pikepdf.open(io.BytesIO(data)) as src, pikepdf.new() as dst:
            if not src.pages:
                raise AppError("pdf_art_invalid")
            page = src.pages[0]
            # as_form_xobject keeps only the page content: no links, scripts or actions.
            form = dst.copy_foreign(page.as_form_xobject())
            box = [float(v) for v in form.BBox]
            matrix = [float(v) for v in form.get("/Matrix", [1, 0, 0, 1, 0, 0])]
            corners = [
                (
                    matrix[0] * x + matrix[2] * y + matrix[4],
                    matrix[1] * x + matrix[3] * y + matrix[5],
                )
                for x in (box[0], box[2])
                for y in (box[1], box[3])
            ]
            x0, y0 = min(c[0] for c in corners), min(c[1] for c in corners)
            w, h = max(c[0] for c in corners) - x0, max(c[1] for c in corners) - y0
            if not (0 < w < 14400 and 0 < h < 14400):
                raise AppError("pdf_art_invalid")
            new_page = dst.add_blank_page(page_size=(w, h))
            new_page.obj.Resources = pikepdf.Dictionary(XObject=pikepdf.Dictionary(Art=form))
            new_page.obj.Contents = dst.make_stream(
                f"q 1 0 0 1 {-x0:.4f} {-y0:.4f} cm /Art Do Q".encode()
            )
            out = io.BytesIO()
            dst.save(out)
    except pikepdf.PasswordError as exc:
        raise AppError("pdf_art_locked") from exc
    except (pikepdf.PdfError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        raise AppError("pdf_art_invalid") from exc
    pdf = out.getvalue()
    document = pdfium.PdfDocument(pdf)
    scale = min(4.0, 1200 / max(w, h))
    bitmap = document[0].render(scale=scale, fill_color=(255, 255, 255, 0), rev_byteorder=False)
    preview = io.BytesIO()
    bitmap.to_pil().convert("RGBA").save(preview, "PNG")
    document.close()
    return Drawing(w, h, [PdfMark(pdf, preview.getvalue(), w, h, (1, 0, 0, 1, 0, 0))])


def from_text(text: str, font: str) -> Drawing:
    text = " ".join(text.split())
    if not text or len(text) > 120:
        raise AppError("typed_text_length")
    if font not in SCRIPT_FONTS:
        raise AppError("typed_font_unknown")
    missing = unsupported_characters(text, font)
    if missing:
        raise AppError("typed_text_characters", characters=missing)
    line = shape(text, font)
    size, pad = 48.0, 2.0
    xs = [v for seg in line.segments for v in seg[1::2]]
    ys = [v for seg in line.segments for v in seg[2::2]]
    if not xs:
        raise AppError("typed_text_length")
    # Measure the ink, not the nominal line box: swashes and Thai marks reach outside it.
    x0, y0 = min(xs) * size, min(ys) * size
    w, h = max(xs) * size - x0 + 2 * pad, max(ys) * size - y0 + 2 * pad
    return Drawing(w, h, [text_mark(line, size, pad - x0, pad - y0, INK)])


def read_art(kind: str, data: bytes, font: str = "") -> tuple[Drawing, list[str]]:
    if kind == "svg":
        return read_svg(data)
    if kind == "image":
        return from_image(data), []
    if kind == "pdf":
        return from_pdf(data), []
    if kind == "text":
        return from_text(data.decode("utf-8", "replace"), font), []
    raise AppError("art_kind_unknown")


_KINDS: dict[str, type[Mark]] = {"path": PathMark, "image": ImageMark, "pdf": PdfMark}


def to_json(drawing: Drawing) -> dict[str, Any]:
    marks = []
    for mark in drawing.marks:
        kind = next(k for k, v in _KINDS.items() if isinstance(mark, v))
        fields = {
            k: {"b64": base64.b64encode(v).decode()} if isinstance(v, bytes) else v
            for k, v in mark.__dict__.items()
        }
        marks.append({"kind": kind, **fields})
    return {"width": drawing.width, "height": drawing.height, "marks": marks}


def from_json(data: dict[str, Any]) -> Drawing:
    marks: list[Mark] = []
    for raw in data["marks"]:
        fields: dict[str, Any] = {
            k: base64.b64decode(v["b64"]) if isinstance(v, dict) else v
            for k, v in raw.items()
            if k != "kind"
        }
        for key in ("matrix", "fill", "stroke"):
            if isinstance(fields.get(key), list):
                fields[key] = tuple(fields[key])
        marks.append(_KINDS[raw["kind"]](**fields))
    return Drawing(data["width"], data["height"], marks)
