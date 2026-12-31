"""Describe an uploaded PDF and decide which actions it allows."""

from __future__ import annotations

import re
from typing import Any

import pikepdf
from pyhanko.sign.fields import enumerate_sig_fields
from pyhanko.sign.validation import read_certification_data

from ..errors import AppError
from .opening import is_final, open_pike, open_reader, signatures_of

MAX_PAGES = 5000


def _pages(pdf: pikepdf.Pdf) -> list[dict[str, Any]]:
    pages = []
    for page in pdf.pages:
        box = [float(v) for v in page.cropbox]
        pages.append(
            {
                "box": [
                    min(box[0], box[2]),
                    min(box[1], box[3]),
                    max(box[0], box[2]),
                    max(box[1], box[3]),
                ],
                "rotate": int(page.obj.get("/Rotate", page.rotation) or 0) % 360,
            }
        )
    return pages


def pdfa_claim(pdf: pikepdf.Pdf) -> str:
    try:
        raw = pdf.Root.Metadata.read_bytes()[:2_000_000]
    except (AttributeError, KeyError, pikepdf.PdfError):
        return ""
    part = re.search(rb"pdfaid:part[^0-9]{1,6}([1-4])", raw)
    level = re.search(rb"pdfaid:conformance[^A-Za-z]{1,6}([ABUFEabufe])\b", raw)
    if not part:
        return ""
    return part[1].decode() + (level[1].decode().lower() if level else "")


def _widget(field: Any) -> dict[str, Any]:
    """Page index and rectangle of a signature field, when it is visible."""
    field = field.get_object()
    widget = field
    if "/Rect" not in field and "/Kids" in field and len(field["/Kids"]) == 1:
        widget = field["/Kids"][0]
    rect = [float(v) for v in widget.get("/Rect", [0, 0, 0, 0])]
    x0, x1 = sorted((rect[0], rect[2]))
    y0, y1 = sorted((rect[1], rect[3]))
    return {
        "rect": [x0, y0, x1, y1],
        "visible": x1 - x0 > 1 and y1 - y0 > 1,
        "page_ref": widget.raw_get("/P").idnum if "/P" in widget else None,
    }


def inspect(path: str, password: str | None) -> dict[str, Any]:
    with open_pike(path, password) as pdf:
        if len(pdf.pages) > MAX_PAGES:
            raise AppError("too_many_pages", limit=MAX_PAGES)
        if not pdf.pages:
            raise AppError("pdf_damaged")
        pages = _pages(pdf)
        page_ids = {p.obj.objgen[0]: i for i, p in enumerate(pdf.pages)}
        locked = pdf.is_encrypted
        owner = not locked or pdf.owner_password_matched
        allow = pdf.allow
        may_sign = owner or allow.modify_form or allow.modify_annotation
        claim = pdfa_claim(pdf)
        acro = pdf.Root.get("/AcroForm")
        dynamic_form = bool(acro is not None and "/XFA" in acro)

    needs_repair = False
    signatures: list[dict[str, Any]] = []
    empty_fields: list[dict[str, Any]] = []
    permission: int | None = None
    final = False
    try:
        with open_reader(path, password) as reader:
            present = signatures_of(reader)
            final = any(is_final(found) for found in present)
            signatures += [
                {"field": found.name, "kind": "timestamp" if found.timestamp else "signature"}
                for found in present
            ]
            for name, value, ref in enumerate_sig_fields(reader):
                if value is not None:
                    continue
                info = _widget(ref)
                page = page_ids.get(info.pop("page_ref"))
                empty_fields.append({"name": name, "page": page, **info})
            data = read_certification_data(reader)
            permission = data.permission.value if data else None
    except AppError as exc:
        if exc.code != "pdf_damaged":
            raise
        needs_repair = True

    signed = bool(signatures)
    return {
        "pages": pages,
        "locked": locked,
        "owner": owner,
        "pdfa": claim,
        "dynamic_form": dynamic_form,
        "needs_repair": needs_repair,
        "signatures": signatures,
        "empty_fields": empty_fields,
        "certified": permission,
        "can": {
            # Reasons are codes; the client explains them.
            "sign": _first(
                needs_repair and "needs_repair",
                final and "certified_final",  # no password helps against this one
                not may_sign and "owner_password",
            ),
            "certify": _first(
                needs_repair and "needs_repair",
                not may_sign and "owner_password",
                signed and "already_signed",
            ),
            "timestamp": _first(needs_repair and "needs_repair"),
            "lock": _first(signed and "already_signed", not owner and "owner_password"),
            "pdfa": _first(signed and "already_signed", locked and "locked"),
        },
    }


def _first(*reasons: Any) -> str:
    return next((r for r in reasons if r), "")
