"""Changes that must happen before the first signature: locking, PDF/A, repair.

These rewrite the file container, so they are refused once a document carries a signature.
Page content is copied as it is; the caller compares every page afterwards.
"""

from __future__ import annotations

from typing import Any

import pikepdf
from pikepdf import pdfa

from ..errors import AppError
from .opening import open_pike, open_reader, signatures_of

FLAVOURS = ("2b", "3b")


def _refuse_if_signed(path: str, password: str | None) -> None:
    try:
        with open_reader(path, password) as reader:
            if signatures_of(reader):
                raise AppError("already_signed")
    except AppError as exc:
        if exc.code != "pdf_damaged":
            raise
        with open_pike(path, password) as pdf:
            for obj in pdf.objects:
                if isinstance(obj, pikepdf.Dictionary) and "/ByteRange" in obj:
                    raise AppError("already_signed") from exc


#: What the lock lets people do without the owner password, in the steps Acrobat offers.
CHANGES = ("none", "pages", "forms", "comments", "any")
PRINTING = ("none", "low", "high")


def lock(path: str, output: str, password: str | None, options: dict[str, Any]) -> dict[str, Any]:
    """Encrypt with AES-256 (PDF 2.0, revision 6)."""
    _refuse_if_signed(path, password)
    user, owner = options.get("open_password") or "", options.get("owner_password") or ""
    if not user and not owner:
        raise AppError("lock_password_missing")
    if user and owner and user == owner:
        raise AppError("lock_passwords_equal")
    changes, printing = options.get("changes", "none"), options.get("print", "high")
    if changes not in CHANGES or printing not in PRINTING:
        raise ValueError("unknown permission")
    permissions = pikepdf.Permissions(
        accessibility=True,
        extract=bool(options.get("copy", True)),
        print_lowres=printing != "none",
        print_highres=printing == "high",
        modify_annotation=changes in ("comments", "any"),
        modify_form=changes in ("forms", "comments", "any"),
        modify_assembly=changes in ("pages", "any"),
        modify_other=changes == "any",
    )
    with open_pike(path, password) as pdf:
        if pdf.is_encrypted and not pdf.owner_password_matched:
            raise AppError("owner_password")
        pdf.save(
            output,
            # Without a separate owner password the reader's password would also lift every
            # restriction, so a random one is used and nobody has to remember it.
            encryption=pikepdf.Encryption(
                owner=owner or _random_owner(), user=user, R=6, allow=permissions
            ),
            compress_streams=False,
            object_stream_mode=pikepdf.ObjectStreamMode.preserve,
        )
    return {"open_password": bool(user), "algorithm": "AES-256"}


def _random_owner() -> str:
    import secrets

    return secrets.token_urlsafe(32)


def repair(path: str, output: str, password: str | None) -> dict[str, Any]:
    _refuse_if_signed(path, password)
    with open_pike(path, password) as pdf:
        pdf.save(
            output,
            compress_streams=False,
            encryption=bool(pdf.is_encrypted),
            object_stream_mode=pikepdf.ObjectStreamMode.preserve,
        )
    return {}


def to_pdfa(path: str, output: str, flavour: str) -> dict[str, Any]:
    """Apply structural PDF/A repairs. Page content, fonts and colours stay as they are.

    The result is only a candidate. :mod:`prathap.worker.vera` decides whether it conforms,
    and a document that would need new fonts or colours is refused rather than redrawn.
    """
    if flavour not in FLAVOURS:
        raise AppError("pdfa_flavour")
    _refuse_if_signed(path, None)
    with open_pike(path, None) as pdf:
        if pdf.is_encrypted:
            raise AppError("pdfa_locked")
        if "/DocChecksum" in pdf.trailer:
            # LibreOffice's private checksum of its own export; stale once anything changes.
            del pdf.trailer["/DocChecksum"]
        changes = pdfa.prepare(pdf, flavour).messages()
        pdf.save(output, **pdfa.resolve_save_kwargs(flavour))
    return {
        "flavour": flavour,
        "changes": [{"level": level, "text": text} for level, text in changes],
    }
