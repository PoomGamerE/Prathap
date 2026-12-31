"""Opening PDFs for incremental updates, with one place for the error handling."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pikepdf
from pyhanko.pdf_utils.crypt import AuthStatus, PubKeySecurityHandler
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.misc import PdfError, PdfReadError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.fields import MDPPerm, enumerate_sig_fields
from pyhanko.sign.validation.errors import SignatureValidationError
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
from pyhanko_certvalidator.errors import PathError, ValidationError

from ..errors import AppError


@contextmanager
def open_reader(path: str, password: str | None) -> Iterator[PdfFileReader]:
    with open(path, "rb") as handle:
        yield reader_for(handle, password)


def reader_for(handle: Any, password: str | None) -> PdfFileReader:
    """Read strictly if possible; tolerate the small mistakes many PDF producers make."""
    last: Exception | None = None
    for strict in (True, False):
        handle.seek(0)
        try:
            reader = PdfFileReader(handle, strict=strict)
            _unlock(reader, password)
            _ = reader.root["/Pages"]
            if reader.xrefs.hybrid_xrefs_present:
                # Microsoft Word writes these. pyHanko signs and checks them only when told
                # to be lenient, because readers older than PDF 1.5 skip part of the file.
                # The file itself has passed the strict parser by now.
                reader.strict = False
            return reader
        except AppError:
            raise
        except (PdfError, ValueError, KeyError, TypeError, IndexError, RecursionError) as exc:
            last = exc
    raise AppError("pdf_damaged") from last


def _unlock(reader: PdfFileReader, password: str | None) -> None:
    if not reader.encrypted:
        return
    if isinstance(reader.security_handler, PubKeySecurityHandler):
        raise AppError("pdf_certificate_encrypted")
    for attempt in [password] if password else [""]:
        result = reader.decrypt(attempt)
        if result.status != AuthStatus.FAILED:
            return
    raise AppError("password_wrong" if password else "password_needed")


#: Everything pyHanko and asn1crypto raise for a malformed signature.
BROKEN = (
    PdfError,
    SignatureValidationError,
    PathError,
    ValidationError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    NotImplementedError,
    IndexError,
)


@dataclass
class Found:
    """A filled signature field. ``signature`` is None if it cannot be read."""

    name: str
    timestamp: bool
    signature: EmbeddedPdfSignature | None


def signatures_of(reader: PdfFileReader) -> list[Found]:
    """List every filled signature field, including damaged and unsupported ones.

    pyHanko's own list skips unknown formats and stops at the first damaged signature. A
    document must never look unsigned because of that: rewriting it would destroy them.
    """
    found = []
    for name, value, field in enumerate_sig_fields(reader, filled_status=True):
        try:
            timestamp = value.get_object().get("/Type") == "/DocTimeStamp"
        except BROKEN:
            timestamp = False
        try:
            signature = EmbeddedPdfSignature(reader, field, name)
        except BROKEN:
            signature = None
        found.append(Found(name, timestamp, signature))
    return sorted(found, key=lambda f: f.signature.signed_revision if f.signature else 1 << 30)


def is_final(found: Found) -> bool:
    """Whether this signature locked the document against every later change."""
    if found.timestamp or not found.signature:
        return False
    try:
        return found.signature.docmdp_level == MDPPerm.NO_CHANGES
    except BROKEN:
        return False


def writer_for(handle: Any, password: str | None) -> IncrementalPdfFileWriter:
    reader = reader_for(handle, password)
    try:
        return IncrementalPdfFileWriter.from_reader(reader)
    except (PdfReadError, PdfError, ValueError) as exc:
        raise AppError("pdf_damaged") from exc


@contextmanager
def open_pike(path: str | Path, password: str | None) -> Iterator[pikepdf.Pdf]:
    try:
        pdf = pikepdf.open(path, password=password or "")
    except pikepdf.PasswordError as exc:
        raise AppError("password_wrong" if password else "password_needed") from exc
    except (pikepdf.PdfError, RuntimeError, ValueError) as exc:
        raise AppError("pdf_damaged") from exc
    with pdf:
        yield pdf
