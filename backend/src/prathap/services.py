"""What the app does, independent of HTTP: the steps behind each button."""

from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import re
import secrets
import shutil
import time
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo

from cryptography import x509
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import certs
from .appearance.assets import from_json
from .appearance.layout import Details, compose
from .appearance.render import to_svg
from .auth import Accounts
from .config import Config
from .db import Database
from .devices import Devices
from .documents import Document, DocumentStore
from .errors import AppError
from .jobs import Job, Jobs
from .runner import Runner
from .vault import Vault

log = logging.getLogger(__name__)

DEFAULT_TSAS = (
    ("DigiCert", "http://timestamp.digicert.com"),
    ("Sectigo", "http://timestamp.sectigo.com"),
    ("GlobalSign", "http://timestamp.globalsign.com/tsa/r6advanced1"),
    ("FreeTSA", "https://freetsa.org/tsr"),
)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_max_length=4000)


class KeyChoice(Strict):
    id: str = ""
    passphrase: str = Field("", max_length=1024)
    p12: str = Field("", max_length=1_400_000)  # one-time use, never stored


class FieldChoice(Strict):
    existing: str = ""
    page: int = Field(0, ge=0, le=5000)
    rect: tuple[float, float, float, float] | None = None

    @field_validator("rect")
    @classmethod
    def _sensible(cls, rect: tuple[float, ...] | None) -> tuple[float, ...] | None:
        if rect is None:
            return None
        x0, x1 = sorted((rect[0], rect[2]))
        y0, y1 = sorted((rect[1], rect[3]))
        if any(abs(v) > 20000 for v in rect) or not (8 <= x1 - x0 <= 5000 and 8 <= y1 - y0 <= 5000):
            raise ValueError("rectangle out of range")
        return (x0, y0, x1, y1)


class AppearanceChoice(Strict):
    layout: Literal["side", "below", "graphic", "text"] = "side"
    art: str = ""
    language: Literal["th", "en"] = "th"
    name: bool = True
    date: bool = True
    reason: bool = True
    location: bool = True
    issuer: bool = False
    border: bool = False
    display_name: str = Field("", max_length=200)


class LockChoice(Strict):
    open_password: str = Field("", max_length=127)
    owner_password: str = Field("", max_length=127)
    allow_print: Literal["none", "low", "high"] = "high"
    allow_copy: bool = True
    allow_changes: Literal["none", "pages", "forms", "comments", "any"] = "none"


class SignOptions(Strict):
    mode: Literal["sign", "certify"] = "sign"
    permission: Literal[1, 2, 3] = 2
    final: bool = False  # lock the document after signing: nobody can change it or sign again
    key: KeyChoice
    level: Literal["b", "t", "lt", "lta"] = "lta"
    digest: Literal["sha256", "sha384", "sha512"] = "sha256"
    format: Literal["pades", "cms"] = "pades"
    reason: str = Field("", max_length=300)
    location: str = Field("", max_length=300)
    contact: str = Field("", max_length=300)
    field: FieldChoice | None = None
    appearance: AppearanceChoice | None = None
    tsa: str = ""
    lock: LockChoice | None = None
    pdfa: Literal["", "2b", "3b"] = ""
    password: str = Field("", max_length=1024)
    timezone: str = Field("UTC", max_length=64)

    @field_validator("timezone")
    @classmethod
    def _known_zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (KeyError, ValueError, OSError):
            return "UTC"
        return value


class TimestampOptions(Strict):
    tsa: str = ""
    digest: Literal["sha256", "sha384", "sha512"] = "sha256"
    ltv: bool = True
    password: str = Field("", max_length=1024)
    timezone: str = Field("UTC", max_length=64)


_THAI_MONTHS = (
    "ม.ค.",
    "ก.พ.",
    "มี.ค.",
    "เม.ย.",
    "พ.ค.",
    "มิ.ย.",
    "ก.ค.",
    "ส.ค.",
    "ก.ย.",
    "ต.ค.",
    "พ.ย.",
    "ธ.ค.",
)
_LABELS = {
    "th": {
        "by": "ลงนามโดย",
        "certified": "รับรองโดย",
        "reason": "เหตุผล",
        "location": "สถานที่",
        "issuer": "ออกโดย",
    },
    "en": {
        "by": "Signed by",
        "certified": "Certified by",
        "reason": "Reason",
        "location": "Location",
        "issuer": "Issued by",
    },
}


def visible_date(moment: dt.datetime, language: str) -> str:
    offset = moment.strftime("%z")
    zone = f"UTC{offset[:3]}:{offset[3:]}"
    if language == "th":
        return (
            f"{moment.day} {_THAI_MONTHS[moment.month - 1]} {moment.year + 543} "
            f"{moment:%H:%M} น. ({zone})"
        )
    return f"{moment:%d %b %Y %H:%M} ({zone})"


class Services:
    def __init__(self, config: Config):
        self.config = config
        config.data_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(config.data_dir / "prathap.db")
        self.vault = Vault.open(config.data_dir / "keys" / "server.key")
        self.accounts = Accounts(self.db, self.vault, config.setup_token)
        self.documents = DocumentStore(
            config.work_dir,
            max_bytes=config.max_upload_mb << 20,
            retention_s=config.retention_minutes * 60,
        )
        self.jobs = Jobs()
        self.devices = Devices(self.db)
        self.runner = Runner(
            concurrency=config.concurrency,
            memory_mb=config.worker_memory_mb,
            require_sandbox=config.require_sandbox,
        )
        self._drafts: dict[str, tuple[str, float, dict[str, Any]]] = {}
        if not self.db.get("seeded"):
            for position, (label, url) in enumerate(DEFAULT_TSAS):
                self.db.run(
                    "INSERT INTO tsa VALUES (?, ?, ?, '', NULL, ?)",
                    secrets.token_urlsafe(9),
                    label,
                    url,
                    position,
                )
            self.db.put("seeded", True)

    def sweep(self) -> None:
        self.documents.sweep()
        self.jobs.sweep()
        old = time.time() - self.config.retention_minutes * 60
        for key in [k for k, (_, at, _) in self._drafts.items() if at < old]:
            del self._drafts[key]

    def end_session(self, token_hash: str) -> None:
        self.accounts.logout(token_hash)
        self.documents.discard_session(token_hash)
        for key in [k for k, (owner, _, _) in self._drafts.items() if owner == token_hash]:
            del self._drafts[key]

    # --- trust -------------------------------------------------------------------------

    def _trusted_roots(self) -> list[str]:
        return [
            base64.b64encode(r["der"]).decode() for r in self.db.all("SELECT der FROM trust_root")
        ]

    def _own_leaves(self) -> list[str]:
        return [r["chain"].split(",")[0] for r in self.db.all("SELECT chain FROM credential")]

    # --- timestamp servers -------------------------------------------------------------

    def tsa_request(self, tsa_id: str) -> dict[str, str]:
        row = (
            self.db.one("SELECT * FROM tsa WHERE id = ?", tsa_id)
            if tsa_id
            else self.db.one("SELECT * FROM tsa ORDER BY position LIMIT 1")
        )
        if row is None:
            raise AppError("tsa_missing")
        password = (
            self.vault.open_sealed(row["sealed"], f"tsa:{row['id']}").decode()
            if row["sealed"]
            else ""
        )
        return {"url": row["url"], "username": row["username"], "password": password}

    async def probe_tsa(self, tsa_id: str) -> dict[str, Any]:
        return await self.runner.run(
            "probe_tsa",
            tsa=self.tsa_request(tsa_id),
            roots=self._trusted_roots(),
            allowed_hosts=self.config.allowed_hosts,
            timeout_s=60,
        )

    # --- credentials -------------------------------------------------------------------

    def list_credentials(self) -> list[dict[str, Any]]:
        out = []
        for row in self.db.all("SELECT * FROM credential ORDER BY created"):
            chain = _decode_chain(row["chain"])
            out.append(
                {
                    "id": row["id"],
                    "label": row["label"],
                    "kind": row["kind"],
                    "slot": row["slot"],
                    "online": self.devices.online(row["device_id"]) if row["device_id"] else None,
                    "certificate": certs.describe(chain[0]),
                    "chain": [certs.describe(c) for c in chain],
                    "chain_complete": certs.is_self_signed(chain[-1]),
                }
            )
        return out

    async def import_p12(self, data: str, password: str, passphrase: str, label: str) -> str:
        opened = await self.runner.run("read_p12", data=data, password=password, timeout_s=30)
        leaf = x509.load_der_x509_certificate(base64.b64decode(opened["chain"][0]))
        mark = certs.fingerprint(leaf)
        for row in self.db.all("SELECT chain FROM credential WHERE kind <> 'device'"):
            if certs.fingerprint(_decode_chain(row["chain"])[0]) == mark:
                raise AppError("credential_exists", status=409)
        return self._store_key(
            base64.b64decode(opened["pkcs8"]),
            opened["chain"],
            passphrase,
            label or certs.common_name(leaf.subject),
            "p12",
        )

    def create_self_signed(self, passphrase: str, label: str, **subject: Any) -> str:
        key, cert = certs.self_signed(**subject)
        chain = [base64.b64encode(certs.der(cert)).decode()]
        return self._store_key(key, chain, passphrase, label or subject["name"], "self_signed")

    def _store_key(
        self, pkcs8: bytes, chain: list[str], passphrase: str, label: str, kind: str
    ) -> str:
        cred_id = secrets.token_urlsafe(12)
        sealed = self.vault.seal_with_passphrase(pkcs8, passphrase, f"credential:{cred_id}")
        self.db.run(
            "INSERT INTO credential VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)",
            cred_id,
            label[:100],
            kind,
            ",".join(chain),
            sealed,
            time.time(),
        )
        return cred_id

    def credential(self, cred_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM credential WHERE id = ?", cred_id)
        if row is None:
            raise AppError("credential_missing", status=404)
        return row

    def extend_chain(self, cred_id: str, data: bytes) -> None:
        row = self.credential(cred_id)
        chain = _decode_chain(row["chain"])
        longer = certs.order_chain(chain[0], [*chain[1:], *certs.load_certificates(data)])
        if len(longer) <= len(chain):
            raise AppError("chain_unrelated")
        self.db.run("UPDATE credential SET chain = ? WHERE id = ?", _encode_chain(longer), cred_id)

    def unlock(self, row: dict[str, Any], passphrase: str) -> bytes:
        key = f"unlock:{row['id']}"
        self.accounts.throttle.check(key)
        try:
            pkcs8 = self.vault.open_with_passphrase(
                row["sealed"], passphrase, f"credential:{row['id']}"
            )
        except AppError:
            self.accounts.throttle.fail(key)
            raise
        self.accounts.throttle.clear(key)
        return pkcs8

    async def _key_for(self, choice: KeyChoice) -> tuple[dict[str, Any], dict[str, Any] | None]:
        if choice.p12:
            opened = await self.runner.run(
                "read_p12", data=choice.p12, password=choice.passphrase, timeout_s=30
            )
            return {
                "type": "pkcs8",
                "pkcs8": opened["pkcs8"],
                "certificate": opened["chain"][0],
                "chain": opened["chain"][1:],
            }, None
        row = self.credential(choice.id)
        first, *rest = row["chain"].split(",")
        base = {"certificate": first, "chain": rest}
        if row["kind"] == "device":
            if not self.devices.online(row["device_id"]):
                raise AppError("helper_offline")
            return {"type": "remote", **base}, row
        pkcs8 = self.unlock(row, choice.passphrase)
        return {"type": "pkcs8", "pkcs8": base64.b64encode(pkcs8).decode(), **base}, row

    # --- artwork -----------------------------------------------------------------------

    async def read_art(self, session: str, kind: str, data: bytes, font: str) -> dict[str, Any]:
        result = await self.runner.run(
            "read_art", kind=kind, font=font, timeout_s=30, data=base64.b64encode(data).decode()
        )
        if len(self._drafts) >= 50:
            del self._drafts[min(self._drafts, key=lambda k: self._drafts[k][1])]
        art_id = secrets.token_urlsafe(12)
        self._drafts[art_id] = (session, time.time(), result["art"])
        return {"id": art_id, "dropped": result["dropped"], **_art_view(result["art"])}

    def art(self, art_id: str, session: str) -> dict[str, Any] | None:
        if not art_id:
            return None
        draft = self._drafts.get(art_id)
        if draft and draft[0] == session:
            return draft[2]
        row = self.db.one("SELECT * FROM artwork WHERE id = ?", art_id)
        if row is None:
            raise AppError("art_missing", status=404)
        return json.loads(self.vault.open_sealed(row["sealed"], f"artwork:{art_id}"))

    def save_art(self, art_id: str, session: str, label: str, kind: str) -> str:
        art = self.art(art_id, session)
        if art is None:
            raise AppError("art_missing", status=404)
        if len(self.db.all("SELECT id FROM artwork")) >= 30:
            raise AppError("art_limit", limit=30)
        new_id = secrets.token_urlsafe(12)
        self.db.run(
            "INSERT INTO artwork VALUES (?, ?, ?, ?, ?)",
            new_id,
            label[:100],
            kind[:12],
            self.vault.seal(json.dumps(art).encode(), f"artwork:{new_id}"),
            time.time(),
        )
        return new_id

    def list_art(self) -> list[dict[str, Any]]:
        return [
            {
                "id": r["id"],
                "label": r["label"],
                "kind": r["kind"],
                **_art_view(json.loads(self.vault.open_sealed(r["sealed"], f"artwork:{r['id']}"))),
            }
            for r in self.db.all("SELECT * FROM artwork ORDER BY created DESC")
        ]

    def details(
        self,
        choice: AppearanceChoice,
        options: SignOptions | None,
        *,
        certificate: x509.Certificate | None,
        reason: str,
        location: str,
        timezone: str,
        certify: bool,
    ) -> Details:
        words = _LABELS[choice.language]
        name = choice.display_name.strip() or (
            certs.common_name(certificate.subject) if certificate else ""
        )
        title = f"{words['certified' if certify else 'by']} {name}" if choice.name and name else ""
        lines = []
        if choice.date:
            lines.append(visible_date(dt.datetime.now(ZoneInfo(timezone)), choice.language))
        if choice.reason and reason:
            lines.append(f"{words['reason']}: {reason}")
        if choice.location and location:
            lines.append(f"{words['location']}: {location}")
        if choice.issuer and certificate:
            lines.append(f"{words['issuer']} {certs.common_name(certificate.issuer)}")
        return Details(title, lines)

    def preview(
        self,
        session: str,
        choice: AppearanceChoice,
        *,
        width: float,
        height: float,
        key_id: str,
        reason: str,
        location: str,
        timezone: str,
        certify: bool,
    ) -> str:
        certificate = _decode_chain(self.credential(key_id)["chain"])[0] if key_id else None
        art = self.art(choice.art, session)
        details = self.details(
            choice,
            None,
            certificate=certificate,
            reason=reason,
            location=location,
            timezone=timezone,
            certify=certify,
        )
        return to_svg(
            compose(
                width,
                height,
                layout=choice.layout,
                art=from_json(art) if art else None,
                details=details,
                border=choice.border,
            )
        )

    # --- documents ---------------------------------------------------------------------

    async def inspect(self, document: Document, password: str) -> dict[str, Any]:
        document.facts = await self.runner.run(
            "inspect",
            work_dir=document.folder,
            input=str(document.path),
            password=password or None,
            timeout_s=60,
        )
        return document.facts

    async def verify(self, document: Document, password: str) -> dict[str, Any]:
        own = self._own_leaves()
        return await self.runner.run(
            "verify",
            work_dir=document.folder,
            input=str(document.path),
            password=password or None,
            roots=[*self._trusted_roots(), *own],
            own=own,
            timeout_s=90,
        )

    async def check_pdfa(self, folder: Path, path: Path, flavour: str) -> dict[str, Any]:
        if not self.config.can_check_pdfa:
            raise AppError("pdfa_checker_missing")
        return await self.runner.run(
            "check_pdfa",
            work_dir=folder,
            input=str(path),
            flavour=flavour,
            java=self.config.java_home,
            verapdf=self.config.verapdf_dir,
            timeout_s=110,
        )

    async def repair(self, document: Document, password: str, job: Job) -> dict[str, Any]:
        result = self._derive(document, "repaired")
        try:
            job.stage = "repairing"
            await self.runner.run(
                "repair",
                work_dir=result.folder,
                input=str(result.folder / "input.pdf"),
                output=str(result.path),
                password=password or None,
            )
            pages = await self._compare(result, password, password)
            return await self._finish(result, password, {"pages": pages, "bytes_kept": False})
        except BaseException:
            self.documents.discard(result.id)
            raise

    def _derive(self, document: Document, suffix: str) -> Document:
        """A new document whose folder holds a private copy of the source."""
        stem = re.sub(r"-(signed|certified|timestamped|repaired)$", "", document.name[:-4])
        result = self.documents.create(f"{stem}-{suffix}.pdf", document.session, document.id)
        shutil.copyfile(document.path, result.folder / "input.pdf")
        self.documents.touch(document)
        return result

    async def _compare(
        self, result: Document, before: str, after: str, path: Path | None = None
    ) -> dict[str, Any]:
        outcome = await self.runner.run(
            "compare",
            work_dir=result.folder,
            original=str(result.folder / "input.pdf"),
            input=str(path or result.path),
            original_password=before or None,
            password=after or None,
            timeout_s=110,
        )
        if not outcome["same"]:
            raise AppError("render_changed", pages=outcome["different"])
        return outcome

    async def _finish(
        self, result: Document, password: str, report: dict[str, Any]
    ) -> dict[str, Any]:
        for path in result.folder.iterdir():
            if path != result.path:
                if path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    path.unlink()
        self.documents.seal(result)
        facts = await self.inspect(result, password)
        return {"document": result.summary(), "facts": facts, "report": report}

    async def sign(self, document: Document, options: SignOptions, job: Job) -> dict[str, Any]:
        self._check_combination(document, options)
        key, credential = await self._key_for(options.key)
        certificate = x509.load_der_x509_certificate(base64.b64decode(key["certificate"]))
        appearance = None
        if options.field and (options.field.rect or options.field.existing) and options.appearance:
            details = self.details(
                options.appearance,
                options,
                certificate=certificate,
                reason=options.reason,
                location=options.location,
                timezone=options.timezone,
                certify=options.mode == "certify",
            )
            appearance = {
                "layout": options.appearance.layout,
                "border": options.appearance.border,
                "art": self.art(options.appearance.art, document.session),
                "title": details.title,
                "lines": details.lines,
            }
        result = self._derive(document, "certified" if options.mode == "certify" else "signed")
        try:
            return await self._sign(document, options, job, key, credential, appearance, result)
        except BaseException:
            self.documents.discard(result.id)
            raise

    def _check_combination(self, document: Document, options: SignOptions) -> None:
        facts = document.facts
        if not facts:
            raise AppError("password_needed" if options.password == "" else "document_gone")
        blocked = facts["can"][options.mode]
        if blocked:
            raise AppError(blocked)
        if options.lock and options.pdfa:
            raise AppError("pdfa_and_lock")
        if options.lock and facts["pdfa"]:
            raise AppError("pdfa_and_lock")
        for wanted, name in ((options.lock, "lock"), (options.pdfa, "pdfa")):
            if wanted and facts["can"][name]:
                raise AppError(facts["can"][name])
        if options.pdfa and not self.config.can_check_pdfa:
            raise AppError("pdfa_checker_missing")
        if options.format == "cms" and options.level in ("lt", "lta"):
            raise AppError("ltv_needs_pades")
        if options.field and options.field.rect and options.field.page >= len(facts["pages"]):
            raise AppError("page_missing")

    async def _sign(
        self,
        document: Document,
        options: SignOptions,
        job: Job,
        key: dict[str, Any],
        credential: dict[str, Any] | None,
        appearance: dict[str, Any] | None,
        result: Document,
    ) -> dict[str, Any]:
        folder = result.folder
        current, password = folder / "input.pdf", options.password
        report: dict[str, Any] = {"changes": [], "warnings": [], "pdfa": None}
        if options.pdfa:
            job.stage = "converting"
            step = folder / "pdfa.pdf"
            made = await self.runner.run(
                "to_pdfa",
                work_dir=folder,
                input=str(current),
                output=str(step),
                flavour=options.pdfa,
            )
            verdict = await self.check_pdfa(folder, step, options.pdfa)
            if not verdict["conforms"]:
                raise AppError(
                    "pdfa_impossible", flavour=options.pdfa, findings=verdict["findings"][:10]
                )
            report["changes"] = made["changes"]
            current = step
        if options.lock:
            job.stage = "locking"
            step = folder / "locked.pdf"
            lock = options.lock
            await self.runner.run(
                "lock",
                work_dir=folder,
                input=str(current),
                output=str(step),
                password=password or None,
                options={
                    "open_password": lock.open_password,
                    "owner_password": lock.owner_password,
                    "print": lock.allow_print,
                    "copy": lock.allow_copy,
                    "changes": lock.allow_changes,
                },
            )
            # Whoever locks the file is its owner, so the steps after this one work as the owner.
            current, password = step, lock.owner_password or lock.open_password
        if current.name != "input.pdf":
            job.stage = "comparing"
            await self._compare(result, options.password, password, current)

        field = None
        if options.field and options.field.existing:
            known = {f["name"]: f for f in document.facts["empty_fields"]}
            if options.field.existing not in known:
                raise AppError("field_missing")
            spot = known[options.field.existing]
            field = {"existing": spot["name"], "page": spot["page"] or 0, "rect": spot["rect"]}
            if not spot["visible"]:
                appearance = None
        elif options.field and options.field.rect and appearance:
            field = {"page": options.field.page, "rect": list(options.field.rect)}

        async def on_event(event: dict[str, Any]) -> dict[str, Any] | None:
            if event["event"] == "stage":
                job.stage = event["stage"]
                return None
            job.stage, job.code = "waiting_for_key", event["code"]
            assert credential is not None
            reply = await self.devices.sign(
                credential["device_id"],
                {
                    "document": document.name,
                    "code": event["code"],
                    "data": event["data"],
                    "digest": event["digest"],
                    "certificate": event["certificate"],
                    "action": options.mode,
                    "reason": options.reason,
                },
            )
            job.stage = "signing"
            return reply

        job.stage = "signing"
        outcome = await self.runner.run(
            "sign",
            work_dir=folder,
            on_event=on_event,
            timeout_s=300,
            input=str(current),
            output=str(result.path),
            password=password or None,
            sha256=document.sha256,
            key=key,
            mode=options.mode,
            permission=1 if options.final else options.permission,
            final=options.final,
            level=options.level,
            digest=options.digest,
            format=options.format,
            reason=options.reason,
            location=options.location,
            contact=options.contact,
            field=field,
            appearance=appearance if field else None,
            tsa=self.tsa_request(options.tsa) if options.level != "b" else None,
            roots=self._trusted_roots(),
            allowed_hosts=self.config.allowed_hosts,
            timezone=options.timezone,
        )
        report["warnings"] += outcome["warnings"]

        job.stage = "checking"
        # The signature must be a pure addition to the file it was given.
        final = await self.runner.run(
            "compare",
            work_dir=folder,
            original=str(current),
            input=str(result.path),
            original_password=password or None,
            password=password or None,
            timeout_s=110,
        )
        if not final["same"] or not final["bytes_kept"]:
            raise AppError("render_changed", pages=final["different"])
        report["pages"] = final
        report["bytes_kept"] = final["bytes_kept"] and current.name == "input.pdf"
        checked = await self.verify(result, password)
        mine = next((s for s in checked["signatures"] if s["field"] == outcome["field"]), None)
        if mine is None or mine["verdict"] in ("broken", "altered"):
            raise AppError("self_check_failed")
        report["signatures"] = checked["signatures"]
        claim = options.pdfa or document.facts["pdfa"]
        if claim and self.config.can_check_pdfa and not options.lock:
            verdict = await self.check_pdfa(folder, result.path, claim)
            report["pdfa"] = verdict
            if options.pdfa and not verdict["conforms"]:
                raise AppError("pdfa_impossible", flavour=claim, findings=verdict["findings"][:10])
        return await self._finish(result, password, report)

    async def timestamp(
        self, document: Document, options: TimestampOptions, job: Job
    ) -> dict[str, Any]:
        if not document.facts:
            raise AppError("password_needed")
        if document.facts["can"]["timestamp"]:
            raise AppError(document.facts["can"]["timestamp"])
        result = self._derive(document, "timestamped")

        async def on_event(event: dict[str, Any]) -> None:
            job.stage = event["stage"]

        try:
            job.stage = "timestamping"
            outcome = await self.runner.run(
                "timestamp",
                work_dir=result.folder,
                on_event=on_event,
                timeout_s=180,
                input=str(result.folder / "input.pdf"),
                output=str(result.path),
                password=options.password or None,
                tsa=self.tsa_request(options.tsa),
                digest=options.digest,
                ltv=options.ltv,
                roots=self._trusted_roots(),
                allowed_hosts=self.config.allowed_hosts,
                timezone=options.timezone,
            )
            job.stage = "checking"
            pages = await self._compare(result, options.password, options.password)
            checked = await self.verify(result, options.password)
            report = {
                "pages": pages,
                "bytes_kept": pages["bytes_kept"],
                "changes": [],
                "warnings": outcome["warnings"],
                "signatures": checked["signatures"],
                "pdfa": None,
            }
            claim = document.facts["pdfa"]
            if claim and self.config.can_check_pdfa:
                report["pdfa"] = await self.check_pdfa(result.folder, result.path, claim)
            return await self._finish(result, options.password, report)
        except BaseException:
            self.documents.discard(result.id)
            raise


def _decode_chain(value: str) -> list[x509.Certificate]:
    return [x509.load_der_x509_certificate(base64.b64decode(v)) for v in value.split(",")]


def _encode_chain(chain: list[x509.Certificate]) -> str:
    return ",".join(base64.b64encode(certs.der(c)).decode() for c in chain)


def _art_view(art: dict[str, Any]) -> dict[str, Any]:
    drawing = from_json(art)
    return {"width": drawing.width, "height": drawing.height, "svg": to_svg(drawing)}
