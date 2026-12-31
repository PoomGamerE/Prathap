"""Reading, describing and creating certificates."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Sequence
from functools import lru_cache
from typing import Any, cast

import certifi
from asn1crypto import pem as asn1_pem
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from .errors import AppError

PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey
_WEB_ONLY = {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH}
_CURVES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def common_name(name: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME, NameOID.EMAIL_ADDRESS):
        values = name.get_attributes_for_oid(oid)
        if values:
            return str(values[0].value)
    return name.rfc4514_string()


def is_self_signed(cert: x509.Certificate) -> bool:
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def key_label(public_key: Any) -> str:
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"RSA {public_key.key_size}"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return f"EC {_CURVES.get(public_key.curve.name, public_key.curve.name)}"
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    return type(public_key).__name__.replace("PublicKey", "").strip("_")


def check_key_supported(public_key: Any) -> None:
    if isinstance(public_key, rsa.RSAPublicKey) and public_key.key_size >= 2048:
        return
    if isinstance(public_key, ec.EllipticCurvePublicKey) and public_key.curve.name in _CURVES:
        return
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return
    raise AppError("key_type_unsupported", key=key_label(public_key))


def _extension(cert: x509.Certificate, kind: type) -> Any | None:
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except (x509.ExtensionNotFound, ValueError):
        return None


def web_only(cert: x509.Certificate) -> bool:
    """True for TLS certificates, which say nothing about who signs documents."""
    eku = _extension(cert, x509.ExtendedKeyUsage)
    return eku is not None and len(list(eku)) > 0 and set(eku) <= _WEB_ONLY


def revocation_urls(cert: x509.Certificate) -> list[str]:
    urls: list[str] = []
    aia = _extension(cert, x509.AuthorityInformationAccess)
    for item in aia or []:
        if item.access_method == AuthorityInformationAccessOID.OCSP and isinstance(
            item.access_location, x509.UniformResourceIdentifier
        ):
            urls.append(item.access_location.value)
    for point in _extension(cert, x509.CRLDistributionPoints) or []:
        for name in point.full_name or []:
            if isinstance(name, x509.UniformResourceIdentifier):
                urls.append(name.value)
    return urls


def describe(cert: x509.Certificate) -> dict[str, Any]:
    usage = _extension(cert, x509.KeyUsage)
    constraints = _extension(cert, x509.BasicConstraints)
    now = dt.datetime.now(dt.UTC)
    org = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    if now < cert.not_valid_before_utc:
        validity = "not_yet"
    elif now > cert.not_valid_after_utc:
        validity = "expired"
    elif cert.not_valid_after_utc - now < dt.timedelta(days=30):
        validity = "expiring"
    else:
        validity = "ok"
    return {
        "subject": common_name(cert.subject),
        "organization": str(org[0].value) if org else "",
        "issuer": common_name(cert.issuer),
        "serial": f"{cert.serial_number:x}",
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "validity": validity,
        "key": key_label(cert.public_key()),
        "sha256": fingerprint(cert),
        "self_signed": is_self_signed(cert),
        "is_ca": bool(constraints and constraints.ca),
        "can_sign_documents": not web_only(cert)
        and (usage is None or usage.digital_signature or usage.content_commitment),
        "revocation": bool(revocation_urls(cert)),
    }


def load_certificates(data: bytes) -> list[x509.Certificate]:
    """Read PEM (one or many), DER, or a PKCS#7 bundle."""
    try:
        if asn1_pem.detect(data):
            if b"BEGIN PKCS7" in data:
                from cryptography.hazmat.primitives.serialization import pkcs7

                return pkcs7.load_pem_pkcs7_certificates(data)
            return x509.load_pem_x509_certificates(data)
        try:
            return [x509.load_der_x509_certificate(data)]
        except ValueError:
            from cryptography.hazmat.primitives.serialization import pkcs7

            return pkcs7.load_der_pkcs7_certificates(data)
    except (ValueError, TypeError) as exc:
        raise AppError("certificate_invalid") from exc


def order_chain(
    leaf: x509.Certificate, others: Iterable[x509.Certificate]
) -> list[x509.Certificate]:
    """Return leaf, issuer, issuer's issuer, ... as far as the given certificates reach."""
    pool = {fingerprint(c): c for c in others}
    chain = [leaf]
    while not is_self_signed(chain[-1]) and len(chain) < 10:
        for candidate in pool.values():
            if candidate in chain:
                continue
            try:
                chain[-1].verify_directly_issued_by(candidate)
            except (InvalidSignature, ValueError, TypeError):
                continue
            chain.append(candidate)
            break
        else:
            break
    return chain


def read_pkcs12(
    data: bytes, password: str
) -> tuple[bytes, x509.Certificate, list[x509.Certificate]]:
    """Return (PKCS#8 key, signer certificate, other certificates).

    Files from older Windows and Java tools use RC2 or 3DES; newer ones use AES. An empty
    password is tried both as "no password" and as an empty string, since tools differ.
    """
    attempts = [password.encode()] if password else [None, b""]
    bundle = None
    for attempt in attempts:
        try:
            bundle = pkcs12.load_pkcs12(data, attempt)
            break
        except ValueError:
            continue
        except Exception as exc:  # UnsupportedAlgorithm and parser failures
            raise AppError("p12_unsupported") from exc
    if bundle is None:
        # A wrong password and a damaged file are only told apart by the outer structure.
        raise AppError("p12_password" if _looks_like_pkcs12(data) else "p12_invalid")
    if bundle.key is None or bundle.cert is None:
        raise AppError("p12_no_key")
    leaf = bundle.cert.certificate
    check_key_supported(leaf.public_key())
    key = bundle.key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return key, leaf, [c.certificate for c in bundle.additional_certs]


def _looks_like_pkcs12(data: bytes) -> bool:
    from asn1crypto import pkcs12 as asn1_pkcs12

    try:
        pfx = asn1_pkcs12.Pfx.load(data, strict=True)
        return pfx["version"].native == "v3" and bool(pfx["auth_safe"]["content_type"].native)
    except (ValueError, TypeError, KeyError):
        return False


def new_key(kind: str) -> PrivateKey:
    if kind == "rsa3072":
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)
    if kind == "rsa4096":
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    raise AppError("key_type_unsupported", key=kind)


def self_signed(
    *, name: str, organization: str, email: str, country: str, kind: str, years: int
) -> tuple[bytes, x509.Certificate]:
    key = new_key(kind)
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, name)]
    if organization:
        attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
    if country:
        attributes.append(x509.NameAttribute(NameOID.COUNTRY_NAME, country.upper()))
    subject = x509.Name(attributes)
    now = dt.datetime.now(dt.UTC)
    public = key.public_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=round(365.25 * years)))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        # id-kp-documentSigning (RFC 9336)
        .add_extension(
            x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.3.6.1.5.5.7.3.36")]), critical=False
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), critical=False)
    )
    if email:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False
        )
    cert = builder.sign(key, hashes.SHA384() if kind == "p384" else hashes.SHA256())
    pkcs8 = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return pkcs8, cert


def export_pkcs12(
    key: bytes, leaf: x509.Certificate, chain: Sequence[x509.Certificate], password: str, name: str
) -> bytes:
    private = cast(PrivateKey, serialization.load_der_private_key(key, None))
    return pkcs12.serialize_key_and_certificates(
        name.encode(),
        private,
        leaf,
        list(chain) or None,  # type: ignore[arg-type]
        serialization.BestAvailableEncryption(password.encode()),
    )


def to_asn1(cert: x509.Certificate) -> asn1_x509.Certificate:
    return asn1_x509.Certificate.load(der(cert))


@lru_cache(maxsize=1)
def public_roots() -> tuple[asn1_x509.Certificate, ...]:
    """Mozilla's root list. Used to recognise timestamp authorities and public CAs."""
    with open(certifi.where(), "rb") as handle:
        return tuple(
            asn1_x509.Certificate.load(body)
            for _, _, body in asn1_pem.unarmor(handle.read(), multiple=True)
        )


def is_public_root(cert: x509.Certificate) -> bool:
    body = der(cert)
    return any(root.dump() == body for root in public_roots())
