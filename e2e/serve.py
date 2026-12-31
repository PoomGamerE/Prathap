"""Prathap with a throwaway certificate authority and timestamp server, for browser tests.

    python e2e/serve.py [folder]        # writes test files there, serves on :8000

Everything it makes is a test credential. Nothing here is used in production.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import uvicorn

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from cryptography.hazmat.primitives.serialization import Encoding  # noqa: E402

from prathap.config import Config  # noqa: E402
from prathap.web import create_app  # noqa: E402
from tests.pki import TestPki  # noqa: E402


def main() -> None:
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp())
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "pki").mkdir(exist_ok=True)
    pki = TestPki(folder / "pki")
    (folder / "signer.p12").write_bytes(pki.p12())
    (folder / "expired.p12").write_bytes(pki.p12("expired"))
    (folder / "root.pem").write_bytes(pki.root.public_bytes(Encoding.PEM))
    (folder / "tsa.txt").write_text(pki.tsa_url)
    vera = os.environ.get("PRATHAP_VERAPDF_DIR")
    config = Config(
        data_dir=Path(tempfile.mkdtemp()),
        work_dir=Path(tempfile.mkdtemp()),
        static_dir=ROOT / "frontend" / "dist",
        helper_dir=ROOT / "helper" / "bin",
        setup_token="first-run",
        secure_cookies=False,
        allowed_hosts=("127.0.0.1",),
        **({"verapdf_dir": Path(vera)} if vera else {}),
    )
    uvicorn.run(create_app(config), host="127.0.0.1", port=8000, log_level="warning")


if __name__ == "__main__":
    main()
