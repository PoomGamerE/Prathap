"""Validation contexts: whom we trust, and how we gather revocation data."""

from __future__ import annotations

import base64
from collections.abc import Iterable
from typing import Any

import aiohttp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.x509.oid import AuthorityInformationAccessOID
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.errors import (
    ExpiredError,
    InsufficientRevinfoError,
    NotYetValidError,
    PathBuildingError,
    RevokedError,
)
from pyhanko_certvalidator.fetchers.aiohttp_fetchers import AIOHttpFetcherBackend
from pyhanko_certvalidator.fetchers.api import FetchLimits

from .. import certs
from ..errors import AppError

LIMITS = FetchLimits(max_requests=60, max_cert_requests=20, max_aia_urls_per_object=3)


def decode_certs(items: Iterable[str]) -> list[x509.Certificate]:
    return [x509.load_der_x509_certificate(base64.b64decode(i)) for i in items]


def roots(extra: Iterable[x509.Certificate]) -> list[asn1_x509.Certificate]:
    return [*certs.public_roots(), *(certs.to_asn1(c) for c in extra)]


async def complete_chain(
    chain: list[x509.Certificate], session: aiohttp.ClientSession
) -> list[x509.Certificate]:
    """Follow issuer links in the certificates when a chain stops short of its root."""
    known = {c.subject.rfc4514_string() for c in chain}
    for _ in range(5):
        top = chain[-1]
        if certs.is_self_signed(top) or _issued_by_public_root(top):
            return chain
        issuer = await _fetch_issuer(top, session)
        if issuer is None or issuer.subject.rfc4514_string() in known:
            return chain
        known.add(issuer.subject.rfc4514_string())
        chain = [*chain, issuer]
    return chain


def reaches_root(chain: list[x509.Certificate]) -> bool:
    return certs.is_self_signed(chain[-1]) or _issued_by_public_root(chain[-1])


def anchor_of(chain: list[x509.Certificate]) -> list[x509.Certificate]:
    """The end of a signer's own chain, used only to collect its evidence.

    Embedding evidence does not make a certificate trusted. Whoever opens the document still
    decides that from their own list of roots.
    """
    top = chain[-1]
    if _issued_by_public_root(top) or certs.is_public_root(top):
        return []
    return [top]


def _issued_by_public_root(cert: x509.Certificate) -> bool:
    """True if a known public root issued this certificate (checked by signature)."""
    issuer = certs.to_asn1(cert).issuer
    return any(
        root.subject == issuer
        and len(certs.order_chain(cert, [x509.load_der_x509_certificate(root.dump())])) > 1
        for root in certs.public_roots()
    )


async def _fetch_issuer(
    cert: x509.Certificate, session: aiohttp.ClientSession
) -> x509.Certificate | None:
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except (x509.ExtensionNotFound, ValueError):
        return None
    for item in list(aia)[:4]:
        location = item.access_location
        if item.access_method != AuthorityInformationAccessOID.CA_ISSUERS or not isinstance(
            location, x509.UniformResourceIdentifier
        ):
            continue
        if not location.value.lower().startswith(("http://", "https://")):
            continue
        try:
            async with session.get(location.value) as response:
                if response.status != 200:
                    continue
                candidates = certs.load_certificates(await response.read())
        except (aiohttp.ClientError, OSError, AppError, TimeoutError):
            continue
        ordered = certs.order_chain(cert, candidates)
        if len(ordered) > 1:
            return ordered[1]
    return None


def gathering_context(
    trust: Iterable[asn1_x509.Certificate],
    others: Iterable[x509.Certificate],
    session: aiohttp.ClientSession,
) -> ValidationContext:
    """Context for LTV: every certificate that declares revocation data must supply it."""
    return ValidationContext(
        trust_roots=list(trust),
        other_certs=[certs.to_asn1(c) for c in others],
        allow_fetching=True,
        revocation_mode="hard-fail",
        fetcher_backend=AIOHttpFetcherBackend(session, per_request_timeout=20, limits=LIMITS),
    )


def explain(exc: BaseException, who: str) -> AppError:
    """Map a path validation failure to a code. ``who`` is ``signer`` or ``tsa``."""
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, RevokedError):
            return AppError(f"{who}_revoked")
        if isinstance(seen, ExpiredError):
            return AppError(f"{who}_expired")
        if isinstance(seen, NotYetValidError):
            return AppError(f"{who}_not_yet_valid")
        if isinstance(seen, InsufficientRevinfoError):
            return AppError(f"{who}_revocation_unavailable")
        if isinstance(seen, PathBuildingError):
            return AppError(f"{who}_untrusted")
        seen = seen.__cause__ or seen.__context__
    return AppError(f"{who}_invalid")


def tsa_spec(spec: dict[str, Any] | None) -> dict[str, Any]:
    if not spec or not spec.get("url"):
        raise AppError("tsa_missing")
    return spec
