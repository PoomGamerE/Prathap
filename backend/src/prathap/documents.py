"""Uploaded and signed files. They live in memory-backed storage for a short time."""

from __future__ import annotations

import hashlib
import re
import secrets
import shutil
import time
import unicodedata
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import AppError


def clean_name(name: str) -> str:
    """A display name that is safe in headers and on every file system."""
    name = unicodedata.normalize("NFC", name).replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r'[\x00-\x1f\x7f<>:"|?*\u202a-\u202e\u2066-\u2069]', "", name).strip(" .")
    stem = name[:-4] if name.lower().endswith(".pdf") else name
    return (stem[:120].strip() or "document") + ".pdf"


@dataclass
class Document:
    id: str
    name: str
    folder: Path
    session: str
    expires: float
    size: int = 0
    sha256: str = ""
    parent: str | None = None
    facts: dict[str, Any] = field(default_factory=dict)

    @property
    def path(self) -> Path:
        return self.folder / "document.pdf"

    def summary(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "size": self.size,
            "sha256": self.sha256,
            "expires": self.expires,
            "parent": self.parent,
        }


class DocumentStore:
    def __init__(self, root: Path, *, max_bytes: int, retention_s: float):
        self.root, self.max_bytes, self.retention_s = root, max_bytes, retention_s
        self._documents: dict[str, Document] = {}
        root.mkdir(parents=True, exist_ok=True)
        for leftover in root.iterdir():  # nothing survives a restart
            if leftover.is_dir() and leftover.name.startswith("doc-"):
                shutil.rmtree(leftover, ignore_errors=True)

    def create(self, name: str, session: str, parent: str | None = None) -> Document:
        doc_id = secrets.token_urlsafe(18)
        folder = self.root / f"doc-{doc_id}"
        folder.mkdir(mode=0o700)
        document = Document(
            doc_id, clean_name(name), folder, session, time.time() + self.retention_s, parent=parent
        )
        self._documents[doc_id] = document
        return document

    async def receive(self, name: str, session: str, chunks: AsyncIterator[bytes]) -> Document:
        document = self.create(name, session)
        try:
            total, head = 0, b""
            with document.path.open("wb") as handle:
                async for chunk in chunks:
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise AppError(
                            "file_too_large", status=413, limit_mb=self.max_bytes // (1 << 20)
                        )
                    if len(head) < 1024:
                        head += chunk[:1024]
                    handle.write(chunk)
            if b"%PDF-" not in head[:1024]:
                raise AppError("not_a_pdf")
        except OSError as exc:
            self.discard(document.id)
            raise AppError("storage_full", status=507) from exc
        except BaseException:
            self.discard(document.id)
            raise
        self.seal(document)
        return document

    def seal(self, document: Document) -> None:
        """Record size and digest once the file is complete."""
        digest = hashlib.sha256()
        with document.path.open("rb") as handle:
            while chunk := handle.read(1 << 20):
                digest.update(chunk)
        document.sha256 = digest.hexdigest()
        document.size = document.path.stat().st_size

    def get(self, doc_id: str, session: str) -> Document:
        document = self._documents.get(doc_id)
        if document is None or document.session != session or document.expires < time.time():
            raise AppError("document_gone", status=404)
        return document

    def touch(self, document: Document) -> None:
        document.expires = time.time() + self.retention_s

    def discard(self, doc_id: str) -> None:
        document = self._documents.pop(doc_id, None)
        if document:
            shutil.rmtree(document.folder, ignore_errors=True)

    def discard_session(self, session: str) -> None:
        for doc_id in [d.id for d in self._documents.values() if d.session == session]:
            self.discard(doc_id)

    def sweep(self) -> int:
        now = time.time()
        old = [d.id for d in self._documents.values() if d.expires < now]
        for doc_id in old:
            self.discard(doc_id)
        return len(old)
