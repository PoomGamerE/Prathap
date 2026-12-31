from __future__ import annotations

import base64
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from prathap import certs
from prathap.errors import AppError


def _openssl_p12(pki, folder, *options) -> bytes:
    key, cert, chain = folder / "k.pem", folder / "c.pem", folder / "ca.pem"
    key.write_bytes(
        pki.signer_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert.write_bytes(pki.signer.public_bytes(serialization.Encoding.PEM))
    # Issuers in the wrong order, as some tools write them.
    chain.write_bytes(
        b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (pki.root, pki.inter))
    )
    subprocess.run(
        [
            "openssl",
            "pkcs12",
            "-export",
            "-inkey",
            key,
            "-in",
            cert,
            "-certfile",
            chain,
            "-out",
            folder / "o.p12",
            *options,
        ],
        check=True,
        capture_output=True,
    )
    return (folder / "o.p12").read_bytes()


@pytest.mark.parametrize(
    ("options", "password"),
    [
        (["-passout", "pass:รหัสผ่าน-ทดสอบ"], "รหัสผ่าน-ทดสอบ"),
        (["-legacy", "-passout", "pass:old-style"], "old-style"),
        (["-legacy", "-descert", "-passout", "pass:old-style"], "old-style"),
        (
            [
                "-certpbe",
                "AES-256-CBC",
                "-keypbe",
                "AES-256-CBC",
                "-macalg",
                "sha512",
                "-passout",
                "pass:new",
            ],
            "new",
        ),
        (["-passout", "pass:"], ""),
    ],
    ids=["current-defaults", "rc2-and-3des", "3des", "aes-sha512", "no-password"],
)
def test_pkcs12_variants(pki, tmp_path, options, password):
    data = _openssl_p12(pki, tmp_path, *options)
    _, leaf, others = certs.read_pkcs12(data, password)
    chain = certs.order_chain(leaf, others)
    assert [certs.common_name(c.subject) for c in chain] == [
        "Somchai Test",
        "Test Issuing CA",
        "Test Root CA",
    ]


@pytest.mark.parametrize(
    ("data", "password", "code"),
    [
        ("good", "wrong", "p12_password"),
        ("good", "", "p12_password"),
        ("junk", "x", "p12_invalid"),
        ("cut", "test-pass", "p12_"),
    ],
)
def test_pkcs12_failures(pki, data, password, code):
    good = pki.p12()
    body = {"good": good, "junk": b"hello", "cut": good[: len(good) // 2]}[data]
    with pytest.raises(AppError, match=code):
        certs.read_pkcs12(body, password)


def test_pkcs12_without_a_key(pki):
    from cryptography.hazmat.primitives.serialization import pkcs12

    data = pkcs12.serialize_java_truststore(
        [pkcs12.PKCS12Certificate(pki.root, b"root")], serialization.NoEncryption()
    )
    with pytest.raises(AppError, match="p12_no_key"):
        certs.read_pkcs12(data, "")


def test_description(pki):
    info = certs.describe(pki.expired)
    assert (info["subject"], info["issuer"], info["validity"]) == (
        "Expired Test",
        "Test Issuing CA",
        "expired",
    )
    assert info["revocation"] and info["can_sign_documents"] and not info["is_ca"]
    assert certs.describe(pki.root)["is_ca"]


@pytest.mark.parametrize("kind", ["rsa3072", "p256", "p384"])
def test_self_signed(kind):
    key, cert = certs.self_signed(
        name="ทดสอบ", organization="องค์กร", email="a@example.com", country="th", kind=kind, years=5
    )
    assert certs.is_self_signed(cert)
    assert certs.describe(cert)["subject"] == "ทดสอบ"
    data = certs.export_pkcs12(key, cert, [], "secret-pass", "x")
    assert certs.fingerprint(certs.read_pkcs12(data, "secret-pass")[1]) == certs.fingerprint(cert)


def test_certificate_files(pki):
    root = pki.root.public_bytes(serialization.Encoding.DER)
    pem = pki.root.public_bytes(serialization.Encoding.PEM)
    assert len(certs.load_certificates(root)) == 1
    assert len(certs.load_certificates(pem * 2)) == 2
    with pytest.raises(AppError, match="certificate_invalid"):
        certs.load_certificates(b"nope")


def test_public_roots_are_recognised():
    root = x509.load_der_x509_certificate(certs.public_roots()[0].dump())
    assert certs.is_public_root(root)
    assert base64.b64encode(certs.der(root))
