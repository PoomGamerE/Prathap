"""A throwaway certificate authority, revocation responder and timestamp server.

Timestamps are issued by OpenSSL, so the signing code is exercised against a second
implementation of RFC 3161 rather than against itself.
"""

from __future__ import annotations

import base64
import datetime as dt
import http.server
import subprocess
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID as AIA
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NOW = dt.datetime.now(dt.UTC).replace(microsecond=0)
DAY = dt.timedelta(days=1)


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "TH"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Prathap Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


class TestPki:
    __test__ = False

    def __init__(self, folder: Path, host: str = "127.0.0.1", port: int = 0):
        self.folder = folder
        self.revoked: set[int] = set()
        self.requests: list[str] = []
        self.down: set[str] = set()
        handler = self._handler()
        self.server = http.server.ThreadingHTTPServer((host, port), handler)
        self.base = f"http://{host}:{self.server.server_port}"
        self._certs: dict[str, tuple] = {}
        self.root_key, self.root = self._issue("Test Root CA", None, ca=True)
        self.inter_key, self.inter = self._issue("Test Issuing CA", "root", ca=True)
        self.signer_key, self.signer = self._issue("Somchai Test", "inter", key="rsa")
        self.ec_key, self.ec = self._issue("Malee Test", "inter", key="ec")
        self.expired_key, self.expired = self._issue(
            "Expired Test", "inter", start=NOW - 400 * DAY, end=NOW - 30 * DAY
        )
        self.tsa_key, self.tsa = self._issue(
            "Test TSA", "inter", eku=[ExtendedKeyUsageOID.TIME_STAMPING], key="rsa"
        )
        self._write_tsa()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()

    @property
    def tsa_url(self) -> str:
        return f"{self.base}/tsa"

    def _issue(self, cn, issuer, *, ca=False, key="rsa", start=None, end=None, eku=None):
        private = (
            rsa.generate_private_key(public_exponent=65537, key_size=2048)
            if key == "rsa"
            else ec.generate_private_key(ec.SECP256R1())
        )
        parents = {
            None: lambda: (_name(cn), private),
            "root": lambda: (self.root.subject, self.root_key),
            "inter": lambda: (self.inter.subject, self.inter_key),
        }
        issuer_name, issuer_key = parents[issuer]()
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(cn))
            .issuer_name(issuer_name)
            .public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start or NOW - 500 * DAY)
            .not_valid_after(end or NOW + 700 * DAY)
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=not ca,
                    content_commitment=not ca,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=ca,
                    crl_sign=ca,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(private.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                critical=False,
            )
        )
        if eku:
            builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=True)
        if issuer:
            uri = x509.UniformResourceIdentifier
            builder = builder.add_extension(
                x509.CRLDistributionPoints(
                    [x509.DistributionPoint([uri(f"{self.base}/{issuer}.crl")], None, None, None)]
                ),
                critical=False,
            ).add_extension(
                x509.AuthorityInformationAccess(
                    [
                        x509.AccessDescription(AIA.CA_ISSUERS, uri(f"{self.base}/{issuer}.cer")),
                        *(
                            [x509.AccessDescription(AIA.OCSP, uri(f"{self.base}/ocsp"))]
                            if issuer == "inter"
                            else []
                        ),
                    ]
                ),
                critical=False,
            )
        cert = builder.sign(issuer_key, hashes.SHA256())
        return private, cert

    def self_signed(self) -> tuple[str, x509.Certificate]:
        """One self-made certificate, created by the app itself: (key as base64, cert)."""
        if "self" not in self._certs:
            from prathap.certs import self_signed

            key, cert = self_signed(
                name="Self Made", organization="", email="", country="", kind="p256", years=5
            )
            self._certs["self"] = (base64.b64encode(key).decode(), cert)
        return self._certs["self"]

    def p12(
        self, which: str = "signer", password: str = "test-pass", *, chain=True, algorithm=None
    ) -> bytes:
        key, cert = getattr(self, f"{which}_key"), getattr(self, which)
        return pkcs12.serialize_key_and_certificates(
            which.encode(),
            key,
            cert,
            [self.inter, self.root] if chain else None,
            algorithm or serialization.BestAvailableEncryption(password.encode()),
        )

    def _write_tsa(self) -> None:
        d = self.folder
        d.mkdir(parents=True, exist_ok=True)
        (d / "tsa.pem").write_bytes(_pem(self.tsa))
        (d / "chain.pem").write_bytes(_pem(self.inter) + _pem(self.root))
        (d / "tsa.key").write_bytes(
            self.tsa_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (d / "serial").write_text("01\n")
        (d / "tsa.cnf").write_text(
            f"""[tsa]
default_tsa = t
[t]
serial = {d}/serial
crypto_device = builtin
signer_cert = {d}/tsa.pem
certs = {d}/chain.pem
signer_key = {d}/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
"""
        )

    def crl(self, issuer: str) -> bytes:
        cert, key = (self.root, self.root_key) if issuer == "root" else (self.inter, self.inter_key)
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(cert.subject)
            .last_update(NOW - dt.timedelta(hours=1))
            .next_update(NOW + 7 * DAY)
            .add_extension(x509.CRLNumber(1), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                critical=False,
            )
        )
        for serial in self.revoked:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(NOW - DAY)
                .build()
            )
        return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def ocsp(self, body: bytes) -> bytes:
        request = ocsp.load_der_ocsp_request(body)
        cert = next(
            c
            for c in (self.signer, self.ec, self.expired, self.tsa)
            if c.serial_number == request.serial_number
        )
        revoked = cert.serial_number in self.revoked
        now = dt.datetime.now(dt.UTC)
        builder = (
            ocsp.OCSPResponseBuilder()
            .add_response(
                cert=cert,
                issuer=self.inter,
                algorithm=hashes.SHA1(),  # noqa: S303
                cert_status=ocsp.OCSPCertStatus.REVOKED if revoked else ocsp.OCSPCertStatus.GOOD,
                this_update=now - dt.timedelta(minutes=5),
                next_update=now + DAY,
                revocation_time=NOW - DAY if revoked else None,
                revocation_reason=None,
            )
            .responder_id(ocsp.OCSPResponderEncoding.HASH, self.inter)
        )
        try:
            nonce = request.extensions.get_extension_for_class(x509.OCSPNonce)
            builder = builder.add_extension(nonce.value, critical=False)
        except x509.ExtensionNotFound:
            pass
        return builder.sign(self.inter_key, hashes.SHA256()).public_bytes(
            serialization.Encoding.DER
        )

    def _timestamp(self, body: bytes) -> bytes:
        query, reply = self.folder / "q.tsq", self.folder / "r.tsr"
        query.write_bytes(body)
        subprocess.run(
            [
                "openssl",
                "ts",
                "-reply",
                "-config",
                self.folder / "tsa.cnf",
                "-queryfile",
                query,
                "-out",
                reply,
            ],
            check=True,
            capture_output=True,
        )
        return reply.read_bytes()

    def _handler(self):
        pki = self
        lock = threading.Lock()

        class Handler(http.server.BaseHTTPRequestHandler):
            def _reply(self, body: bytes, kind: str) -> None:
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _handle(self, body: bytes) -> None:
                pki.requests.append(self.path)
                if self.path in pki.down:
                    self.send_error(503)
                elif self.path.endswith(".crl"):
                    self._reply(pki.crl(self.path[1:-4]), "application/pkix-crl")
                elif self.path.endswith(".cer"):
                    cert = pki.root if self.path == "/root.cer" else pki.inter
                    der = cert.public_bytes(serialization.Encoding.DER)
                    self._reply(der, "application/pkix-cert")
                elif self.path == "/ocsp":
                    self._reply(pki.ocsp(body), "application/ocsp-response")
                elif self.path == "/tsa":
                    with lock:
                        self._reply(pki._timestamp(body), "application/timestamp-reply")
                else:
                    self.send_error(404)

            def do_GET(self):
                self._handle(b"")

            def do_POST(self):
                self._handle(self.rfile.read(int(self.headers.get("Content-Length", 0))))

            def log_message(self, *args):
                pass

        return Handler
