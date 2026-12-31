"""HTTP interface: routing, sessions, request limits and security headers."""

# No postponed annotations here: FastAPI resolves the local Owner and Device aliases directly.

import asyncio
import base64
import contextlib
import io
import ipaddress
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import quote, urlsplit

import segno
from fastapi import Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__, certs
from .appearance.text import SCRIPT_FONTS
from .config import Config
from .errors import AppError
from .services import AppearanceChoice, Services, SignOptions, Strict, TimestampOptions

log = logging.getLogger(__name__)
JSON_LIMIT = 2 * 1024 * 1024
ART_LIMIT = 15 * 1024 * 1024

CSP = "; ".join(
    [
        "default-src 'none'",
        "script-src 'self' 'wasm-unsafe-eval'",  # pdf.js decodes some images with WebAssembly
        "style-src 'self'",
        "img-src 'self' blob: data:",
        "font-src 'self'",
        "connect-src 'self'",
        "worker-src 'self'",
        "manifest-src 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    ]
)
HEADERS = {
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}


class SecurityHeaders:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                present = {k.lower() for k, _ in message["headers"]}
                message["headers"] = [
                    *message["headers"],
                    *(
                        (k.encode(), v.encode())
                        for k, v in HEADERS.items()
                        if k.encode() not in present
                    ),
                ]
                if scope["path"].startswith("/api/") and b"cache-control" not in present:
                    message["headers"].append((b"cache-control", b"no-store"))
            await send(message)

        await self.app(scope, receive, with_headers)


class BodyLimit:
    """Reject oversized bodies early. The upload route counts its own, larger limit."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] == "/api/documents":
            await self.app(scope, receive, send)
            return
        limit = ART_LIMIT if scope["path"] == "/api/art" else JSON_LIMIT
        declared = dict(scope["headers"]).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > limit:
            error = AppError("request_too_large", status=413)
            await JSONResponse(error.as_dict(), error.status)(scope, receive, send)
            return
        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > limit:
                raise AppError("request_too_large", status=413)
            return message

        await self.app(scope, counted, send)


def client_address(request: Request) -> str:
    """The address as reported by our own proxy; IPv6 is grouped by /64."""
    host = request.client.host if request.client else "unknown"
    with contextlib.suppress(ValueError):
        ip = ipaddress.ip_address(host)
        if ip.version == 6:
            return str(ipaddress.ip_network(f"{ip}/64", strict=False).network_address)
    return host


class Setup(Strict):
    token: str
    password: str
    timezone: str = "UTC"
    language: Literal["th", "en"] = "th"


class Login(Strict):
    password: str
    code: str = ""


class PasswordChange(Strict):
    current: str
    new: str


class Confirm(Strict):
    password: str = ""
    code: str = ""


class Preferences(Strict):
    language: Literal["th", "en"] | None = None
    timezone: str | None = Field(None, max_length=64)
    level: Literal["b", "t", "lt", "lta"] | None = None


class P12Import(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data: str = Field(max_length=1_400_000)
    password: str = Field("", max_length=1024)
    passphrase: str = Field(max_length=1024)
    label: str = Field("", max_length=100)


class SelfSigned(Strict):
    name: str = Field(min_length=1, max_length=64)
    organization: str = Field("", max_length=64)
    email: str = Field("", max_length=120, pattern=r"^$|^[^@\s]+@[^@\s]+$")
    country: str = Field("", pattern=r"^([A-Za-z]{2})?$")
    kind: Literal["rsa3072", "rsa4096", "p256", "p384"] = "rsa3072"
    years: int = Field(5, ge=1, le=10)
    passphrase: str = Field(max_length=1024)
    label: str = Field("", max_length=100)


class Passphrase(Strict):
    passphrase: str


class ChainUpload(Strict):
    data: str = Field(max_length=200_000)

    model_config = ConfigDict(extra="forbid")


class ArtSave(Strict):
    id: str
    label: str = Field(max_length=100)
    kind: str = Field(max_length=12)


class Preview(Strict):
    appearance: AppearanceChoice
    width: float = Field(gt=4, le=5000)
    height: float = Field(gt=4, le=5000)
    key: str = ""
    reason: str = Field("", max_length=300)
    location: str = Field("", max_length=300)
    timezone: str = "UTC"
    certify: bool = False


class DocumentPassword(Strict):
    password: str = Field("", max_length=1024)


class TsaEntry(Strict):
    label: str = Field(min_length=1, max_length=60)
    url: str = Field(max_length=500)
    username: str = Field("", max_length=200)
    password: str = Field("", max_length=500)


class RootEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data: str = Field(max_length=200_000)


class Pair(Strict):
    code: str = Field(max_length=32)
    name: str = Field(max_length=80)


class DeviceCertificate(BaseModel):
    slot: str = Field(max_length=4)
    certificate: str = Field(max_length=20_000)


class DeviceCertificates(BaseModel):
    items: list[DeviceCertificate] = Field(max_length=30)


class DeviceAnswer(Strict):
    signature: str = Field("", max_length=2000)
    error: Literal[
        "", "helper_declined", "helper_pin", "helper_no_key", "helper_failed", "helper_refused"
    ] = ""


def _decode(data: str) -> bytes:
    try:
        return base64.b64decode(data, validate=True)
    except ValueError as exc:
        raise AppError("request_invalid") from exc


def create_app(config: Config | None = None) -> FastAPI:
    config = config or Config.from_env()
    services = Services(config)
    accounts, documents = services.accounts, services.documents
    cookie = "__Host-prathap" if config.secure_cookies else "prathap"

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if not accounts.exists:
            log.warning(
                "First start. Open the site and enter this setup code: %s", accounts.setup_token
            )

        async def sweeper() -> None:
            while True:
                await asyncio.sleep(30)
                try:
                    services.sweep()
                except Exception:
                    log.exception("cleanup failed")

        task = asyncio.create_task(sweeper())
        yield
        task.cancel()
        await services.jobs.close()
        services.db.close()

    app = FastAPI(
        title="Prathap",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.services = services

    # --- errors ------------------------------------------------------------------------

    @app.exception_handler(AppError)
    async def app_error(_: Request, exc: AppError) -> JSONResponse:
        headers = (
            {"retry-after": str(exc.params["seconds"])}
            if exc.status == 429 and "seconds" in exc.params
            else None
        )
        return JSONResponse(exc.as_dict(), exc.status, headers)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Field names only: echoing values could reflect a password.
        fields = sorted({".".join(str(p) for p in e["loc"][1:]) for e in exc.errors()})
        return JSONResponse({"code": "request_invalid", "params": {"fields": fields}}, 422)

    # --- guards ------------------------------------------------------------------------

    def same_origin(request: Request) -> None:
        """Cookies are SameSite=Strict; this second check covers old browsers."""
        if request.method in ("GET", "HEAD"):
            return
        if request.headers.get("x-prathap") != "1":
            raise AppError("cross_site", status=403)
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host"):
            raise AppError("cross_site", status=403)

    def owner(request: Request) -> str:
        same_origin(request)
        session = accounts.session(request.cookies.get(cookie))
        if session is None:
            raise AppError("login_needed", status=401)
        return session["token_hash"]

    def device(request: Request) -> str:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer":
            raise AppError("device_unknown", status=401)
        return services.devices.authenticate(token)

    Owner = Annotated[str, Depends(owner)]
    Device = Annotated[str, Depends(device)]
    guard = Depends(same_origin)

    def set_cookie(response: Response, token: str) -> None:
        response.set_cookie(
            cookie,
            token,
            max_age=12 * 3600,
            path="/",
            httponly=True,
            secure=config.secure_cookies,
            samesite="strict",
        )

    # --- start-up and account ----------------------------------------------------------

    @app.get("/healthz")
    async def health() -> dict[str, str]:
        services.db.one("SELECT 1")
        return {"status": "ok"}

    @app.get("/api/start")
    async def start(request: Request) -> dict[str, Any]:
        session = accounts.session(request.cookies.get(cookie))
        base: dict[str, Any] = {
            "setup_needed": not accounts.exists,
            "signed_in": session is not None,
            "language": services.db.get("language", "th"),
        }
        if session:
            base |= {
                "version": __version__,
                "totp": accounts.totp_enabled,
                "level": services.db.get("level", "lta"),
                "timezone": services.db.get("timezone", "UTC"),
                "max_upload_mb": config.max_upload_mb,
                "retention_minutes": config.retention_minutes,
                "fonts": SCRIPT_FONTS,
                "pdfa": config.can_check_pdfa,
                "helper": _helper_files(config.helper_dir),
            }
        return base

    @app.post("/api/setup", dependencies=[guard])
    async def setup(body: Setup, request: Request, response: Response) -> dict[str, bool]:
        address = client_address(request)
        accounts.create(body.token, body.password, address)
        services.db.put("timezone", body.timezone)
        services.db.put("language", body.language)
        services.db.audit("setup", address)
        agent = request.headers.get("user-agent", "")
        set_cookie(
            response, await asyncio.to_thread(accounts.login, body.password, "", address, agent)
        )
        return {"ok": True}

    @app.post("/api/login", dependencies=[guard])
    async def login(body: Login, request: Request, response: Response) -> dict[str, bool]:
        address = client_address(request)
        try:
            token = await asyncio.to_thread(
                accounts.login,
                body.password,
                body.code,
                address,
                request.headers.get("user-agent", ""),
            )
        except AppError as exc:
            if exc.code != "totp_needed":
                services.db.audit("login_failed", address, reason=exc.code)
            raise
        services.db.audit("login", address)
        set_cookie(response, token)
        return {"ok": True}

    @app.post("/api/logout")
    async def logout(session: Owner, response: Response) -> dict[str, bool]:
        services.end_session(session)
        response.delete_cookie(
            cookie, path="/", secure=config.secure_cookies, httponly=True, samesite="strict"
        )
        return {"ok": True}

    @app.post("/api/account/password")
    async def change_password(body: PasswordChange, session: Owner, request: Request) -> dict:
        address = client_address(request)
        await asyncio.to_thread(accounts.confirm_password, body.current, address)
        await asyncio.to_thread(accounts.set_password, body.new)
        accounts.logout_others(session)
        services.db.audit("password_changed", address)
        return {"ok": True}

    @app.post("/api/account/logout-others")
    async def logout_others(session: Owner) -> dict[str, bool]:
        accounts.logout_others(session)
        return {"ok": True}

    @app.post("/api/account/totp/begin")
    async def totp_begin(body: Confirm, session: Owner, request: Request) -> dict[str, str]:
        await asyncio.to_thread(accounts.confirm_password, body.password, client_address(request))
        uri = accounts.begin_totp()
        out = io.BytesIO()
        segno.make(uri, error="m").save(out, kind="svg", scale=5, border=2)
        secret = uri.split("secret=")[1].split("&")[0]
        return {"svg": out.getvalue().decode(), "secret": secret}

    @app.post("/api/account/totp/confirm")
    async def totp_confirm(body: Confirm, session: Owner, request: Request) -> dict[str, Any]:
        recovery = accounts.confirm_totp(body.code)
        services.db.audit("totp_enabled", client_address(request))
        return {"recovery": recovery}

    @app.post("/api/account/totp/disable")
    async def totp_disable(body: Confirm, session: Owner, request: Request) -> dict[str, bool]:
        address = client_address(request)
        await asyncio.to_thread(accounts.confirm_password, body.password, address)
        accounts.disable_totp()
        services.db.audit("totp_disabled", address)
        return {"ok": True}

    @app.patch("/api/preferences")
    async def preferences(body: Preferences, session: Owner) -> dict[str, bool]:
        for key, value in body.model_dump(exclude_none=True).items():
            services.db.put(key, value)
        return {"ok": True}

    @app.get("/api/audit")
    async def audit(session: Owner) -> list[dict[str, Any]]:
        import json

        rows = services.db.all("SELECT * FROM audit ORDER BY id DESC LIMIT 200")
        return [{**r, "detail": json.loads(r["detail"])} for r in rows]

    # --- certificates ------------------------------------------------------------------

    @app.get("/api/credentials")
    async def credentials(session: Owner) -> list[dict[str, Any]]:
        return services.list_credentials()

    @app.post("/api/credentials/p12")
    async def import_p12(body: P12Import, session: Owner, request: Request) -> dict[str, str]:
        cred_id = await services.import_p12(body.data, body.password, body.passphrase, body.label)
        services.db.audit("credential_added", client_address(request), kind="p12")
        return {"id": cred_id}

    @app.post("/api/credentials/self-signed")
    async def self_signed(body: SelfSigned, session: Owner, request: Request) -> dict[str, str]:
        fields = body.model_dump()
        cred_id = await asyncio.to_thread(
            services.create_self_signed, fields.pop("passphrase"), fields.pop("label"), **fields
        )
        services.db.audit("credential_added", client_address(request), kind="self_signed")
        return {"id": cred_id}

    @app.get("/api/credentials/{cred_id}/certificate")
    async def public_certificate(cred_id: str, session: Owner) -> Response:
        row = services.credential(cred_id)
        body = base64.b64decode(row["chain"].split(",")[0])
        return _download(body, f"{row['label']}.cer", "application/pkix-cert")

    @app.post("/api/credentials/{cred_id}/export")
    async def export(cred_id: str, body: Passphrase, session: Owner, request: Request) -> Response:
        row = services.credential(cred_id)
        if row["sealed"] is None:
            raise AppError("credential_not_exportable")
        key = await asyncio.to_thread(services.unlock, row, body.passphrase)
        chain = [certs.load_certificates(base64.b64decode(c))[0] for c in row["chain"].split(",")]
        data = await asyncio.to_thread(
            certs.export_pkcs12, key, chain[0], chain[1:], body.passphrase, row["label"]
        )
        services.db.audit("credential_exported", client_address(request))
        return _download(data, f"{row['label']}.p12", "application/x-pkcs12")

    @app.post("/api/credentials/{cred_id}/chain")
    async def extend_chain(cred_id: str, body: ChainUpload, session: Owner) -> dict[str, bool]:
        services.extend_chain(cred_id, _decode(body.data))
        return {"ok": True}

    @app.delete("/api/credentials/{cred_id}")
    async def delete_credential(cred_id: str, session: Owner, request: Request) -> dict[str, bool]:
        row = services.credential(cred_id)
        if row["kind"] == "device":
            raise AppError("credential_on_device")
        services.db.run("DELETE FROM credential WHERE id = ?", cred_id)
        services.db.audit("credential_deleted", client_address(request))
        return {"ok": True}

    # --- signature artwork -------------------------------------------------------------

    @app.post("/api/art")
    async def upload_art(
        request: Request,
        session: Owner,
        kind: Literal["svg", "image", "pdf", "text"],
        font: str = "",
    ) -> dict[str, Any]:
        return await services.read_art(session, kind, await request.body(), font)

    @app.get("/api/artwork")
    async def list_art(session: Owner) -> list[dict[str, Any]]:
        return services.list_art()

    @app.post("/api/artwork")
    async def save_art(body: ArtSave, session: Owner) -> dict[str, str]:
        return {"id": services.save_art(body.id, session, body.label, body.kind)}

    @app.delete("/api/artwork/{art_id}")
    async def delete_art(art_id: str, session: Owner) -> dict[str, bool]:
        services.db.run("DELETE FROM artwork WHERE id = ?", art_id)
        return {"ok": True}

    @app.post("/api/appearance/preview")
    async def preview(body: Preview, session: Owner) -> Response:
        svg = await asyncio.to_thread(
            services.preview,
            session,
            body.appearance,
            width=body.width,
            height=body.height,
            key_id=body.key,
            reason=body.reason,
            location=body.location,
            timezone=body.timezone,
            certify=body.certify,
        )
        return Response(
            svg,
            media_type="image/svg+xml",
            headers={"content-security-policy": "default-src 'none'; img-src data:"},
        )

    # --- documents ---------------------------------------------------------------------

    @app.post("/api/documents")
    async def upload(request: Request, session: Owner, name: str = "document.pdf") -> dict:
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > documents.max_bytes:
            raise AppError("file_too_large", status=413, limit_mb=config.max_upload_mb)
        document = await documents.receive(name, session, request.stream())
        return await _describe(document.id, session, "")

    async def _describe(doc_id: str, session: str, password: str) -> dict[str, Any]:
        document = documents.get(doc_id, session)
        try:
            facts = await services.inspect(document, password)
        except AppError as exc:
            if exc.code == "password_needed":
                return {"document": document.summary(), "facts": None, "password": "needed"}
            if exc.code != "password_wrong":
                documents.discard(doc_id)
            raise
        return {"document": document.summary(), "facts": facts, "password": "ok"}

    @app.post("/api/documents/{doc_id}/open")
    async def open_document(doc_id: str, body: DocumentPassword, session: Owner) -> dict:
        return await _describe(doc_id, session, body.password)

    @app.get("/api/documents/{doc_id}/file")
    async def file(doc_id: str, session: Owner, download: bool = False) -> FileResponse:
        document = documents.get(doc_id, session)
        documents.touch(document)
        return FileResponse(
            document.path,
            media_type="application/pdf",
            headers={
                "content-disposition": _disposition(document.name, inline=not download),
                "content-security-policy": "sandbox; default-src 'none'",
                "cache-control": "private, no-store",
            },
        )

    @app.delete("/api/documents/{doc_id}")
    async def discard(doc_id: str, session: Owner) -> dict[str, bool]:
        documents.get(doc_id, session)
        documents.discard(doc_id)
        return {"ok": True}

    @app.post("/api/documents/{doc_id}/verify")
    async def verify(doc_id: str, body: DocumentPassword, session: Owner) -> dict[str, Any]:
        return await services.verify(documents.get(doc_id, session), body.password)

    @app.post("/api/documents/{doc_id}/pdfa/{flavour}")
    async def check_pdfa(doc_id: str, flavour: str, session: Owner) -> dict[str, Any]:
        document = documents.get(doc_id, session)
        return await services.check_pdfa(document.folder, document.path, flavour)

    @app.post("/api/documents/{doc_id}/sign")
    async def sign(doc_id: str, body: SignOptions, session: Owner, request: Request) -> dict:
        document, address = documents.get(doc_id, session), client_address(request)

        async def work(job: Any) -> dict[str, Any]:
            result = await services.sign(document, body, job)
            services.db.audit(
                "certified" if body.mode == "certify" else "signed",
                address,
                document=document.name,
                before=document.sha256,
                after=result["document"]["sha256"],
                level=body.level,
            )
            return result

        return services.jobs.start(session, work).view()

    @app.post("/api/documents/{doc_id}/timestamp")
    async def timestamp(
        doc_id: str, body: TimestampOptions, session: Owner, request: Request
    ) -> dict[str, Any]:
        document, address = documents.get(doc_id, session), client_address(request)

        async def work(job: Any) -> dict[str, Any]:
            result = await services.timestamp(document, body, job)
            services.db.audit(
                "timestamped",
                address,
                document=document.name,
                before=document.sha256,
                after=result["document"]["sha256"],
            )
            return result

        return services.jobs.start(session, work).view()

    @app.post("/api/documents/{doc_id}/repair")
    async def repair(doc_id: str, body: DocumentPassword, session: Owner) -> dict[str, Any]:
        document = documents.get(doc_id, session)
        return services.jobs.start(
            session, lambda job: services.repair(document, body.password, job)
        ).view()

    @app.get("/api/jobs/{job_id}")
    async def job(job_id: str, session: Owner) -> dict[str, Any]:
        return services.jobs.get(job_id, session).view()

    @app.delete("/api/jobs/{job_id}")
    async def cancel(job_id: str, session: Owner) -> dict[str, bool]:
        services.jobs.cancel(services.jobs.get(job_id, session))
        return {"ok": True}

    # --- timestamp servers and trusted roots -------------------------------------------

    @app.get("/api/tsa")
    async def list_tsa(session: Owner) -> list[dict[str, Any]]:
        return [
            {"id": r["id"], "label": r["label"], "url": r["url"], "username": r["username"]}
            for r in services.db.all("SELECT * FROM tsa ORDER BY position")
        ]

    @app.post("/api/tsa")
    async def add_tsa(body: TsaEntry, session: Owner) -> dict[str, str]:
        import secrets

        parts = urlsplit(body.url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
            raise AppError("tsa_url")
        if body.username and parts.scheme != "https":
            raise AppError("tsa_needs_https")
        tsa_id = secrets.token_urlsafe(9)
        sealed = (
            services.vault.seal(body.password.encode(), f"tsa:{tsa_id}") if body.password else None
        )
        last = services.db.one("SELECT coalesce(max(position), 0) AS p FROM tsa")
        services.db.run(
            "INSERT INTO tsa VALUES (?, ?, ?, ?, ?, ?)",
            tsa_id,
            body.label,
            body.url,
            body.username,
            sealed,
            (last or {"p": 0})["p"] + 1,
        )
        return {"id": tsa_id}

    @app.post("/api/tsa/{tsa_id}/default")
    async def default_tsa(tsa_id: str, session: Owner) -> dict[str, bool]:
        services.db.run(
            "UPDATE tsa SET position = (SELECT min(position) FROM tsa) - 1 WHERE id = ?", tsa_id
        )
        return {"ok": True}

    @app.delete("/api/tsa/{tsa_id}")
    async def delete_tsa(tsa_id: str, session: Owner) -> dict[str, bool]:
        services.db.run("DELETE FROM tsa WHERE id = ?", tsa_id)
        return {"ok": True}

    @app.post("/api/tsa/{tsa_id}/test")
    async def test_tsa(tsa_id: str, session: Owner) -> dict[str, Any]:
        return await services.probe_tsa(tsa_id)

    @app.get("/api/roots")
    async def list_roots(session: Owner) -> list[dict[str, Any]]:
        return [
            certs.describe(certs.load_certificates(r["der"])[0])
            for r in services.db.all("SELECT der FROM trust_root ORDER BY created")
        ]

    @app.post("/api/roots")
    async def add_root(body: RootEntry, session: Owner, request: Request) -> dict[str, int]:
        import time

        found = certs.load_certificates(_decode(body.data))
        for cert in found[:20]:
            services.db.run(
                "INSERT OR IGNORE INTO trust_root VALUES (?, ?, ?)",
                certs.fingerprint(cert),
                certs.der(cert),
                time.time(),
            )
        services.db.audit(
            "root_added",
            client_address(request),
            names=[certs.common_name(c.subject) for c in found[:20]],
        )
        return {"added": len(found[:20])}

    @app.delete("/api/roots/{sha256}")
    async def delete_root(sha256: str, session: Owner, request: Request) -> dict[str, bool]:
        services.db.run("DELETE FROM trust_root WHERE sha256 = ?", sha256)
        services.db.audit("root_removed", client_address(request))
        return {"ok": True}

    # --- security keys: the owner's side ------------------------------------------------

    @app.get("/api/devices")
    async def list_devices(session: Owner) -> list[dict[str, Any]]:
        return services.devices.overview()

    @app.post("/api/devices/code")
    async def pairing_code(session: Owner) -> dict[str, Any]:
        return services.devices.new_code()

    @app.delete("/api/devices/{device_id}")
    async def delete_device(device_id: str, session: Owner, request: Request) -> dict[str, bool]:
        services.devices.remove(device_id)
        services.db.audit("device_removed", client_address(request))
        return {"ok": True}

    @app.get("/api/devices/program/{name}")
    async def helper_program(name: str, session: Owner) -> FileResponse:
        if config.helper_dir is None or name not in _helper_files(config.helper_dir):
            raise AppError("helper_missing", status=404)
        return FileResponse(
            config.helper_dir / name,
            media_type="application/octet-stream",
            headers={"content-disposition": _disposition(name)},
        )

    # --- security keys: the helper's side -----------------------------------------------

    @app.post("/api/helper/pair")
    async def pair(body: Pair, request: Request) -> dict[str, str]:
        address = client_address(request)
        made = services.devices.pair(body.code, body.name, address)
        services.db.audit("device_paired", address, name=body.name[:80])
        return made

    @app.put("/api/helper/certificates")
    async def publish(body: DeviceCertificates, device_id: Device) -> dict[str, int]:
        items = [i.model_dump() for i in body.items]
        return {"count": services.devices.publish(device_id, items)}

    @app.get("/api/helper/next")
    async def next_request(device_id: Device) -> dict[str, Any]:
        return {"request": await services.devices.next(device_id)}

    @app.post("/api/helper/requests/{request_id}")
    async def answer(request_id: str, body: DeviceAnswer, device_id: Device) -> dict[str, bool]:
        if bool(body.signature) == bool(body.error):
            raise AppError("request_invalid")
        reply = {"signature": body.signature} if body.signature else {"error": body.error}
        services.devices.answer(device_id, request_id, reply)
        return {"ok": True}

    # --- the web client ----------------------------------------------------------------

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def unknown(path: str) -> Response:
        raise AppError("not_found", status=404)

    if config.static_dir:
        _serve_client(app, config.static_dir)

    app.add_middleware(BodyLimit)
    app.add_middleware(SecurityHeaders)
    return app


def _helper_files(folder: Path | None) -> list[str]:
    if folder is None or not folder.is_dir():
        return []
    return sorted(p.name for p in folder.iterdir() if p.is_file())


def _disposition(name: str, *, inline: bool = False) -> str:
    ascii_name = name.encode("ascii", "replace").decode().replace("?", "_").replace('"', "_")
    kind = "inline" if inline else "attachment"
    return f"{kind}; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name, safe='')}"


def _download(body: bytes, name: str, media_type: str) -> Response:
    safe = "".join(c for c in name if c.isprintable() and c not in '/\\:*?"<>|')
    return Response(
        body, media_type=media_type, headers={"content-disposition": _disposition(safe)}
    )


def _serve_client(app: FastAPI, folder: Path) -> None:
    root = folder.resolve()
    index = root / "index.html"

    @app.get("/{path:path}", include_in_schema=False)
    async def client(path: str) -> FileResponse:
        target = (root / path).resolve()
        if path and target.is_relative_to(root) and target.is_file():
            hashed = path.startswith("assets/")
            return FileResponse(
                target,
                headers={
                    "cache-control": "public, max-age=31536000, immutable" if hashed else "no-cache"
                },
            )
        if path.startswith("assets/"):
            raise AppError("not_found", status=404)
        return FileResponse(index, headers={"cache-control": "no-cache"})
