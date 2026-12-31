"""Prove that a document was not altered: exact bytes first, then rendered pages."""

from __future__ import annotations

import hashlib
import itertools
from typing import Any

import pypdfium2 as pdfium

from ..errors import AppError

MAX_COMPARED_PAGES = 80


def is_exact_prefix(original: str, result: str) -> bool:
    """An incremental update keeps every original byte and only appends."""
    with open(original, "rb") as a, open(result, "rb") as b:
        while chunk := a.read(1 << 20):
            if b.read(len(chunk)) != chunk:
                return False
    return True


def _selection(count: int) -> list[int]:
    if count <= MAX_COMPARED_PAGES:
        return list(range(count))
    step = (count - 1) / (MAX_COMPARED_PAGES - 1)
    return sorted({round(i * step) for i in range(MAX_COMPARED_PAGES)})


def _digest(page: pdfium.PdfPage) -> tuple[str, tuple[float, float]]:
    size = page.get_size()
    scale = min(1.5, 1600 / max(size))
    bitmap = page.render(scale=scale, may_draw_forms=False, draw_annots=False)
    digest = hashlib.sha256(bytes(bitmap.buffer)).hexdigest()
    bitmap.close()
    return digest, size


def compare_pages(
    original: str, result: str, original_password: str | None, result_password: str | None
) -> dict[str, Any]:
    """Render page content without annotations and compare it pixel for pixel."""
    try:
        a = pdfium.PdfDocument(original, password=original_password or None)
    except pdfium.PdfiumError as exc:
        # Too broken to be drawn, so there is nothing to compare a result with.
        raise AppError("pdf_damaged") from exc
    b = pdfium.PdfDocument(result, password=result_password or None)
    try:
        if len(a) != len(b):
            return {"same": False, "pages": len(a), "compared": 0, "different": []}
        chosen = _selection(len(a))
        different = []
        for index in chosen:
            pa, pb = a[index], b[index]
            if _digest(pa) != _digest(pb):
                different.append(index + 1)
            pa.close()
            pb.close()
        return {
            "same": not different,
            "pages": len(a),
            "compared": len(chosen),
            "different": list(itertools.islice(different, 20)),
        }
    finally:
        a.close()
        b.close()
