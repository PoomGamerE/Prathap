"""Changed documents must be reported as changed."""

from __future__ import annotations

import pikepdf
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

from .conftest import run_sign, run_verify


def test_flipped_byte_in_the_page(plain, pki, make_request):
    out = run_sign(make_request(plain, level="lta"))
    data = bytearray(out.read_bytes())
    position = data.index(b"stream\n") + 20
    data[position] ^= 1
    out.write_bytes(data)
    first = run_verify(out, pki.root)[0]
    assert first["verdict"] == "broken" and not first["intact"]


def test_text_added_after_signing(plain, pki, make_request, tmp_path):
    out = run_sign(make_request(plain))
    forged = tmp_path / "forged.pdf"
    with out.open("rb") as handle:
        writer = IncrementalPdfFileWriter(handle)
        extra = writer.add_object(generic.StreamObject(stream_data=b"0 0 1 rg 72 72 200 50 re f"))
        writer.add_stream_to_page(0, extra)
        with forged.open("wb") as target:
            writer.write(target)
    first = run_verify(forged, pki.root)[0]
    assert first["intact"], "the signed revision itself is untouched"
    assert (first["verdict"], first["changes"]) == ("altered", "other")


def test_signature_moved_to_another_document(plain, pki, make_request, tmp_path):
    out = run_sign(make_request(plain))
    rewritten = tmp_path / "rewritten.pdf"
    with pikepdf.open(out) as pdf:
        pdf.pages[0].Rotate = 180
        pdf.save(rewritten)
    assert run_verify(rewritten, pki.root)[0]["verdict"] == "broken"


def test_revoked_after_signing(plain, pki, make_request):
    """Evidence gathered while the certificate was good keeps the signature valid."""
    out = run_sign(make_request(plain, level="lta"))
    pki.revoked.add(pki.signer.serial_number)
    assert run_verify(out, pki.root)[0]["verdict"] == "valid"


def test_damaged_signature_container(plain, pki, make_request):
    out = run_sign(make_request(plain))
    data = out.read_bytes()
    start = data.index(b"/Contents <") + len(b"/Contents <")
    out.write_bytes(data[:start] + b"00" * 40 + data[start + 80 :])
    [result] = run_verify(out, pki.root)
    assert (result["verdict"], result["reason"]) == ("broken", "unreadable")


def test_unsupported_signature_formats_are_reported_not_hidden(plain, make_request, tmp_path):
    """An old signature format must neither vanish nor let the file be rewritten."""
    import pytest

    from prathap.errors import AppError
    from prathap.worker import prepare
    from prathap.worker.inspect import inspect

    out = run_sign(make_request(plain))
    old = out.read_bytes().replace(b"/ETSI.CAdES.detached", b"/adbe.x509.rsa_sha1")
    out.write_bytes(old.replace(b"/adbe.x509.rsa_sha1", b"/adbe.x509.rsa_sha1 "))
    [result] = run_verify(out)
    assert (result["verdict"], result["reason"]) == ("unknown", "unsupported_format")
    assert inspect(str(out), None)["can"]["lock"] == "already_signed"
    with pytest.raises(AppError, match="already_signed"):
        prepare.lock(str(out), str(tmp_path / "l.pdf"), None, {"open_password": "abcd"})
