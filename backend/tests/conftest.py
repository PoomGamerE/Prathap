from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from reportlab.lib.colors import HexColor
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

from prathap.appearance.assets import read_art, to_json
from prathap.worker import sign, verify

from .pki import TestPki

ZONE = "Asia/Bangkok"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def der(cert) -> str:
    return b64(cert.public_bytes(serialization.Encoding.DER))


class Silent:
    """Stands in for the channel to the web process."""

    def __init__(self):
        self.stages = []

    def stage(self, name):
        self.stages.append(name)


def _font_file(folder: Path) -> Path:
    from fontTools.ttLib import TTFont as Tools

    from prathap import appearance

    source = Path(appearance.__file__).parents[1] / "fonts" / "ibm-plex-sans-thai-thai-400.woff2"
    target = folder / "plex.ttf"
    font = Tools(source)
    font.flavor = None
    font.save(target)
    return target


@pytest.fixture(scope="session")
def fonts(tmp_path_factory) -> str:
    pdfmetrics.registerFont(TTFont("PlexThai", _font_file(tmp_path_factory.mktemp("font"))))
    return "PlexThai"


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    made = TestPki(tmp_path_factory.mktemp("pki"))
    yield made
    made.close()


@pytest.fixture(autouse=True)
def _clean_pki(request):
    yield
    if "pki" in request.fixturenames:
        made = request.getfixturevalue("pki")
        made.revoked.clear()
        made.down.clear()
        made.requests.clear()


def draw_pages(pdf: canvas.Canvas, font: str, pages: int = 2) -> None:
    for number in range(pages):
        pdf.setFont(font, 18)
        pdf.setFillColor(HexColor("#1b1c1e"))
        pdf.drawString(72, 740, f"เอกสารทดสอบ หน้า {chr(0x0E51 + number)}")
        pdf.setFillColor(HexColor("#b3261e"))
        pdf.rect(72, 600, 200, 80, fill=1)
        pdf.showPage()


@pytest.fixture
def plain(tmp_path, fonts) -> Path:
    path = tmp_path / "plain.pdf"
    pdf = canvas.Canvas(str(path), pagesize=(595.28, 841.89), initialFontName=fonts)
    draw_pages(pdf, fonts)
    pdf.save()
    return path


@pytest.fixture
def make_request(pki, tmp_path):
    """Build a worker request for ``sign`` with sensible defaults."""

    def build(source: Path, which: str = "signer", **changes):
        key = getattr(pki, f"{which}_key")
        request = {
            "input": str(source),
            "output": str(tmp_path / "out.pdf"),
            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "mode": "sign",
            "level": "b",
            "digest": "sha256",
            "key": {
                "type": "pkcs8",
                "pkcs8": b64(
                    key.private_bytes(
                        serialization.Encoding.DER,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )
                ),
                "certificate": der(getattr(pki, which)),
                "chain": [der(pki.inter), der(pki.root)],
            },
            "tsa": {"url": pki.tsa_url},
            "roots": [der(pki.root)],
            "allowed_hosts": ["127.0.0.1"],
            "timezone": ZONE,
            "reason": "อนุมัติ",
        }
        request.update(changes)
        return request

    return build


@pytest.fixture
def visible() -> dict:
    art, _ = read_art("text", "สมชาย ทดสอบ".encode(), "charm")
    return {
        "field": {"page": 0, "rect": [300, 100, 520, 170]},
        "appearance": {
            "layout": "side",
            "art": to_json(art),
            "title": "ลงนามโดย สมชาย ทดสอบ",
            "lines": ["31 ธ.ค. 2569 11:40 น."],
            "border": True,
        },
    }


def run_sign(request: dict) -> Path:
    asyncio.run(sign.sign(request, Silent()))
    return Path(request["output"])


def run_timestamp(request: dict) -> Path:
    asyncio.run(sign.timestamp(request, Silent()))
    return Path(request["output"])


def run_verify(path: Path, *roots, password: str | None = None, own=()) -> list[dict]:
    request = {
        "input": str(path),
        "password": password,
        "roots": [der(r) for r in (*roots, *own)],
        "own": [der(o) for o in own],
    }
    return asyncio.run(verify.verify(request))["signatures"]


def openssl_verify(path: Path, pki: TestPki, folder: Path, index: int = 0) -> str:
    """Check a signature with OpenSSL, which shares no code with the app."""
    from pyhanko.pdf_utils.reader import PdfFileReader

    data = path.read_bytes()
    reader = PdfFileReader(io.BytesIO(data), strict=False)
    if reader.encrypted:
        raise AssertionError("open encrypted files with openssl_verify_locked")
    return _openssl(data, reader.embedded_signatures[index], pki, folder)


def _openssl(data: bytes, signature, pki: TestPki, folder: Path) -> str:
    a, b, c, d = (int(v) for v in signature.byte_range)
    (folder / "content.bin").write_bytes(data[a : a + b] + data[c : c + d])
    (folder / "sig.der").write_bytes(
        signature.signed_data_raw
        if hasattr(signature, "signed_data_raw")
        else bytes(signature.pkcs7_content)
    )
    (folder / "root.pem").write_bytes(pki.root.public_bytes(serialization.Encoding.PEM))
    done = subprocess.run(
        [
            "openssl",
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-in",
            folder / "sig.der",
            "-content",
            folder / "content.bin",
            "-CAfile",
            folder / "root.pem",
            "-purpose",
            "any",
            "-out",
            os.devnull,
        ],
        capture_output=True,
        text=True,
    )
    return done.stderr.strip()


@pytest.fixture(scope="session")
def checker():
    """Paths of Java and veraPDF, or skip."""
    java = shutil.which("java")
    folder = os.environ.get("PRATHAP_VERAPDF_DIR", "")
    if not java or not Path(folder).is_dir() or not folder:
        pytest.skip("set PRATHAP_VERAPDF_DIR and install Java to check PDF/A")
    return {"java": str(Path(java).resolve().parents[1]), "verapdf": folder}
