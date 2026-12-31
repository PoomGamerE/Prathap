"""Signing, certifying and timestamping. Always an incremental update."""

from __future__ import annotations

import base64
import datetime as dt
import os
import time
from typing import Any

import aiohttp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.misc import PdfError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers, timestamps
from pyhanko.sign.fields import (
    FieldMDPAction,
    FieldMDPSpec,
    MDPPerm,
    SigFieldSpec,
    SigSeedSubFilter,
    enumerate_sig_fields,
)
from pyhanko.sign.general import SigningError
from pyhanko.sign.signers.pdf_cms import Signer
from pyhanko.sign.timestamps.common_utils import TimestampRequestError
from pyhanko.sign.validation.dss import async_add_validation_info
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
from pyhanko_certvalidator.errors import PathError, ValidationError
from pyhanko_certvalidator.registry import SimpleCertificateStore

from .. import certs
from ..appearance.assets import from_json
from ..appearance.layout import Details, compose
from ..appearance.render import DrawingStampStyle
from ..errors import AppError
from ..net import guarded_session
from . import trust
from .channel import Channel
from .opening import is_final, signatures_of, writer_for

DIGESTS = ("sha256", "sha384", "sha512")
LEVELS = ("b", "t", "lt", "lta")


class RemoteSigner(Signer):
    """Asks for each signature over the channel; the private key is somewhere else."""

    def __init__(
        self,
        leaf: x509.Certificate,
        chain: list[x509.Certificate],
        channel: Channel,
        context: dict[str, Any],
    ):
        store = SimpleCertificateStore()
        store.register_multiple(certs.to_asn1(c) for c in chain)
        super().__init__(signing_cert=certs.to_asn1(leaf), cert_registry=store)
        self.leaf, self.channel, self.context = leaf, channel, context

    async def async_sign_raw(
        self, data: bytes, digest_algorithm: str, dry_run: bool = False
    ) -> bytes:
        public = self.leaf.public_key()
        if dry_run:
            if isinstance(public, rsa.RSAPublicKey):
                return bytes(public.key_size // 8)
            return bytes(150)
        reply = await self.channel.ask(
            "sign_request",
            data=base64.b64encode(data).decode(),
            digest=digest_algorithm,
            certificate=certs.fingerprint(self.leaf),
            **self.context,
        )
        if "signature" not in reply:
            raise AppError(str(reply.get("error", "helper_failed")))
        signature = base64.b64decode(reply["signature"])
        self._check(public, signature, data, digest_algorithm)
        return signature

    @staticmethod
    def _check(public: Any, signature: bytes, data: bytes, digest: str) -> None:
        algorithm = {
            "sha256": hashes.SHA256(),
            "sha384": hashes.SHA384(),
            "sha512": hashes.SHA512(),
        }[digest]
        try:
            if isinstance(public, rsa.RSAPublicKey):
                public.verify(signature, data, padding.PKCS1v15(), algorithm)
            elif isinstance(public, ec.EllipticCurvePublicKey):
                public.verify(signature, data, ec.ECDSA(algorithm))
            elif isinstance(public, ed25519.Ed25519PublicKey):
                public.verify(signature, data)
            else:
                raise AppError("helper_bad_signature")
        except InvalidSignature as exc:
            raise AppError("helper_bad_signature") from exc


def set_timezone(name: str) -> None:
    """/M and the visible date use the user's own time zone."""
    os.environ["TZ"] = name
    time.tzset()


def _timestamper(
    spec: dict[str, Any], session: aiohttp.ClientSession
) -> timestamps.HTTPTimeStamper:
    auth = None
    if spec.get("username"):
        auth = aiohttp.BasicAuth(spec["username"], spec.get("password") or "")
    return timestamps.HTTPTimeStamper(spec["url"], timeout=25, auth=auth, session=session)


def _signer(
    key: dict[str, Any], chain: list[x509.Certificate], channel: Channel, context: dict[str, Any]
) -> Signer:
    leaf = chain[0]
    if key["type"] == "remote":
        return RemoteSigner(leaf, chain, channel, context)
    from asn1crypto import keys

    store = SimpleCertificateStore()
    store.register_multiple(certs.to_asn1(c) for c in chain)
    return signers.SimpleSigner(
        signing_cert=certs.to_asn1(leaf),
        signing_key=keys.PrivateKeyInfo.load(base64.b64decode(key["pkcs8"])),
        cert_registry=store,
    )


def _check_dates(leaf: x509.Certificate) -> None:
    now = dt.datetime.now(dt.UTC)
    if now > leaf.not_valid_after_utc:
        raise AppError("signer_expired", date=leaf.not_valid_after_utc.isoformat())
    if now < leaf.not_valid_before_utc:
        raise AppError("signer_not_yet_valid", date=leaf.not_valid_before_utc.isoformat())


def _digest_for(leaf: x509.Certificate, requested: str) -> str:
    if isinstance(leaf.public_key(), ed25519.Ed25519PublicKey):
        return "sha512"  # fixed by RFC 8419
    if requested not in DIGESTS:
        raise AppError("digest_unsupported")
    return requested


def _page_rotation(reader: PdfFileReader, index: int) -> int:
    page, _ = reader.find_page_for_modification(index)
    node: Any = page.get_object()
    for _ in range(60):
        if "/Rotate" in node:
            return int(node["/Rotate"]) % 360
        if "/Parent" not in node:
            break
        node = node["/Parent"]
    return 0


def _used_names(reader: PdfFileReader) -> set[str]:
    return {name for name, _, _ in enumerate_sig_fields(reader)}


def _lock_all() -> dict[str, Any]:
    """What Acrobat calls "lock document after signing"."""
    return {
        "field_mdp_spec": FieldMDPSpec(FieldMDPAction.ALL),
        "doc_mdp_update_value": MDPPerm.NO_CHANGES,
    }


def _lock_field(writer: IncrementalPdfFileWriter, name: str, signed: bool) -> None:
    """Give a field that is already in the document the same lock a new one would get."""
    reference = next(ref for found, _, ref in enumerate_sig_fields(writer) if found == name)
    field = reference.get_object()
    present = field.get("/Lock", {})
    if present.get("/P") == 1 and present.get("/Action") == "/All":
        return
    if signed:
        # Changing a field that earlier signatures cover would make them look tampered with.
        raise AppError("final_needs_new_field")
    lock = SigFieldSpec(name, **_lock_all()).format_lock_dictionary()
    assert lock is not None
    field[pdf_name("/Lock")] = writer.add_object(lock)
    writer.update_container(field)


def _style(request: dict[str, Any], rect: list[float], rotation: int) -> DrawingStampStyle:
    spec = request["appearance"]
    width, height = rect[2] - rect[0], rect[3] - rect[1]
    if rotation in (90, 270):
        width, height = height, width
    art = from_json(spec["art"]) if spec.get("art") else None
    drawing = compose(
        width,
        height,
        layout=spec.get("layout", "side"),
        art=art,
        details=Details(spec.get("title", ""), list(spec.get("lines", []))),
        border=bool(spec.get("border")),
    )
    if not drawing.marks:
        raise AppError("appearance_empty")
    return DrawingStampStyle(drawing, rotation)


async def sign(request: dict[str, Any], channel: Channel) -> dict[str, Any]:
    set_timezone(request.get("timezone") or "UTC")
    level = request.get("level", "b")
    if level not in LEVELS:
        raise AppError("level_unsupported")
    certify = request["mode"] == "certify"
    key = request["key"]
    chain = trust.decode_certs([key["certificate"], *key.get("chain", [])])
    chain = certs.order_chain(chain[0], chain[1:])
    leaf = chain[0]
    _check_dates(leaf)
    certs.check_key_supported(leaf.public_key())
    digest = _digest_for(leaf, request.get("digest", "sha256"))
    pades = request.get("format", "pades") == "pades"
    if not pades and level in ("lt", "lta"):
        raise AppError("ltv_needs_pades")
    warnings: list[str] = []
    allowed = request.get("allowed_hosts", [])

    async with guarded_session(allowed) as web, guarded_session(allowed, any_port=True) as tsa_web:
        context = None
        if level in ("lt", "lta"):
            channel.stage("revocation")
            chain = await trust.complete_chain(chain, web)
            if not trust.reaches_root(chain):
                warnings.append("chain_incomplete")
            anchors = [*trust.decode_certs(request.get("roots", [])), *trust.anchor_of(chain)]
            context = trust.gathering_context(trust.roots(anchors), chain, web)
        stamper = (
            _timestamper(trust.tsa_spec(request.get("tsa")), tsa_web) if level != "b" else None
        )

        with open(request["input"], "rb") as source, open(request["output"], "w+b") as target:
            writer = writer_for(source, request.get("password"))
            reader = writer.prev
            assert isinstance(reader, PdfFileReader)
            used = _used_names(reader)
            earlier = signatures_of(reader)
            if any(is_final(found) for found in earlier):
                raise AppError("certified_final")
            # A certification locks through its own permission; other signatures need a field lock.
            final = bool(request.get("final")) and not certify
            extra: dict[str, Any] = _lock_all() if final else {}
            field = request.get("field") or {}
            style = None
            new_field = None
            existing = field.get("existing")
            if existing:
                if existing not in used:
                    raise AppError("field_missing")
                name = existing
                if final:
                    _lock_field(writer, name, bool(earlier))
                if request.get("appearance"):
                    style = _style(request, field["rect"], _page_rotation(reader, field["page"]))
            else:
                name = request.get("field_name") or _next_name(used, "Signature")
                if name in used:
                    raise AppError("field_name_used")
                if field.get("rect"):
                    # Integers keep /Rect exact; half a point is invisible.
                    rect = [round(v, 2) for v in field["rect"]]
                    rotation = _page_rotation(reader, field["page"])
                    style = _style(request, rect, rotation)
                    new_field = SigFieldSpec(
                        name,
                        on_page=field["page"],
                        box=tuple(rect),
                        readable_field_name=request.get("readable_name"),
                        **extra,
                    )
                else:
                    new_field = SigFieldSpec(
                        name, readable_field_name=request.get("readable_name"), **extra
                    )

            meta = signers.PdfSignatureMetadata(
                field_name=name,
                md_algorithm=digest,
                reason=request.get("reason") or None,
                location=request.get("location") or None,
                contact_info=request.get("contact") or None,
                name=request.get("name") or None,
                certify=certify,
                docmdp_permissions=MDPPerm(1 if final else int(request.get("permission", 2))),
                subfilter=SigSeedSubFilter.PADES
                if pades
                else SigSeedSubFilter.ADOBE_PKCS7_DETACHED,
                embed_validation_info=context is not None,
                use_pades_lta=level == "lta",
                timestamp_field_name=_next_name(used | {name}, "Timestamp"),
                validation_context=context,
                signer_key_usage=set(),
            )
            document_digest = _short_code(request["sha256"])
            signer = _signer(key, chain, channel, {"code": document_digest})
            from pyhanko.stamp.noop import NoOpStampStyle

            channel.stage("signing" if key["type"] != "remote" else "waiting_for_key")
            pdf_signer = signers.PdfSigner(
                meta,
                signer=signer,
                timestamper=stamper,
                stamp_style=style or NoOpStampStyle(),
                new_field_spec=new_field,
            )
            try:
                await pdf_signer.async_sign_pdf(
                    writer, output=target, existing_fields_only=bool(existing)
                )
            except AppError:
                raise
            except TimestampRequestError as exc:
                raise AppError("tsa_unreachable") from exc
            except SigningError as exc:
                if "certificate could not be validated" in str(exc):
                    raise trust.explain(exc, "signer") from exc
                if "Author signature forbids" in str(exc):
                    raise AppError("certified_final") from exc
                if "must be the first signature" in str(exc):
                    raise AppError("already_signed") from exc
                raise AppError("signing_failed", detail=str(exc)[:200]) from exc
            except (PathError, ValidationError) as exc:
                raise trust.explain(exc, "tsa") from exc
            except PdfError as exc:
                raise AppError("signing_failed", detail=str(exc)[:200]) from exc
    return {"field": name, "warnings": warnings}


def _next_name(used: set[str], stem: str) -> str:
    index = 1
    while f"{stem}{index}" in used:
        index += 1
    return f"{stem}{index}"


def _short_code(sha256: str) -> str:
    """Eight characters the user can compare between the page and the helper."""
    return f"{sha256[:4]}-{sha256[4:8]}".upper()


async def timestamp(request: dict[str, Any], channel: Channel) -> dict[str, Any]:
    """Add a document timestamp; optionally renew the evidence for earlier signatures."""
    set_timezone(request.get("timezone") or "UTC")
    digest = request.get("digest", "sha256")
    if digest not in DIGESTS:
        raise AppError("digest_unsupported")
    ltv = bool(request.get("ltv"))
    allowed = request.get("allowed_hosts", [])
    warnings: list[str] = []
    async with guarded_session(allowed) as web, guarded_session(allowed, any_port=True) as tsa_web:
        stamper = _timestamper(trust.tsa_spec(request.get("tsa")), tsa_web)
        extra = trust.decode_certs(request.get("roots", []))
        with open(request["output"], "w+b") as target:
            with open(request["input"], "rb") as source:
                while chunk := source.read(1 << 20):
                    target.write(chunk)
            context = None
            if ltv:
                channel.stage("revocation")
                warnings = await _refresh_evidence(target, request, extra, web)
                context = trust.gathering_context(trust.roots(extra), [], web)
            channel.stage("timestamping")
            writer = writer_for(target, request.get("password"))
            try:
                assert isinstance(writer.prev, PdfFileReader)
                name = _next_name(_used_names(writer.prev), "Timestamp")
                await signers.PdfTimeStamper(stamper, field_name=name).async_timestamp_pdf(
                    writer, digest, validation_context=context, in_place=True
                )
            except TimestampRequestError as exc:
                raise AppError("tsa_unreachable") from exc
            except (PathError, ValidationError) as exc:
                raise trust.explain(exc, "tsa") from exc
            except (PdfError, SigningError) as exc:
                raise AppError("signing_failed", detail=str(exc)[:200]) from exc
    return {"field": name, "warnings": warnings}


async def _refresh_evidence(
    target: Any,
    request: dict[str, Any],
    extra: list[x509.Certificate],
    web: aiohttp.ClientSession,
) -> list[str]:
    warnings: list[str] = []
    count = len(_signatures(target, request.get("password")))
    for index in range(count):
        embedded = _signatures(target, request.get("password"))[index]
        others = [_from_asn1(c) for c in embedded.other_embedded_certs]
        chain = certs.order_chain(_from_asn1(embedded.signer_cert), others)
        chain = await trust.complete_chain(chain, web)
        anchors = [*extra]
        if embedded.sig_object_type == "/Sig":
            anchors += trust.anchor_of(chain)
        context = trust.gathering_context(trust.roots(anchors), [*chain, *others], web)
        try:
            await async_add_validation_info(embedded, context, in_place=True)
        except (PathError, ValidationError, SigningError, PdfError, ValueError):
            warnings.append(f"evidence_missing:{embedded.field_name}")
    return warnings


def _signatures(target: Any, password: str | None) -> list[EmbeddedPdfSignature]:
    writer = writer_for(target, password)
    assert isinstance(writer.prev, PdfFileReader)
    return [f.signature for f in signatures_of(writer.prev) if f.signature]


def _from_asn1(cert: asn1_x509.Certificate) -> x509.Certificate:
    return x509.load_der_x509_certificate(cert.dump())


async def probe_tsa(request: dict[str, Any]) -> dict[str, Any]:
    """Request one timestamp and report who signed it and whether we trust that."""
    allowed = request.get("allowed_hosts", [])
    async with guarded_session(allowed) as web, guarded_session(allowed, any_port=True) as tsa_web:
        stamper = _timestamper(trust.tsa_spec(request.get("tsa")), tsa_web)
        started = time.monotonic()
        try:
            token = await stamper.async_dummy_response("sha256")
        except TimestampRequestError as exc:
            raise AppError("tsa_unreachable") from exc
        except (TimeoutError, OSError, ValueError) as exc:
            raise AppError("tsa_unreachable") from exc
        elapsed = time.monotonic() - started
        signed = token["content"]
        found = [_from_asn1(c.chosen) for c in signed["certificates"] if c.name == "certificate"]
        info = signed["encap_content_info"]["content"].parsed
        serial = signed["signer_infos"][0]["sid"].chosen["serial_number"].native
        leaf = next((c for c in found if c.serial_number == serial), None)
        if leaf is None:
            raise AppError("tsa_no_certificate")
        chain = await trust.complete_chain(certs.order_chain(leaf, found), web)
        extra = trust.decode_certs(request.get("roots", []))
        context = trust.gathering_context(trust.roots(extra), chain, web)
        status = "trusted"
        try:
            async for _ in stamper.validation_paths(context):
                pass
        except (PathError, ValidationError) as exc:
            status = trust.explain(exc, "tsa").code
        return {
            "time": info["gen_time"].native.isoformat(),
            "elapsed_ms": round(elapsed * 1000),
            "status": status,
            "chain": [certs.describe(c) for c in chain],
            "root": base64.b64encode(certs.der(chain[-1])).decode(),
        }


__all__ = ["probe_tsa", "sign", "timestamp"]
