"""Files as real programs write them: every one must sign, verify and look the same."""

from __future__ import annotations

import io
import struct
import subprocess
import zlib
from pathlib import Path

import pikepdf
import pytest

from prathap.errors import AppError
from prathap.worker import prepare
from prathap.worker.compare import compare_pages
from prathap.worker.inspect import inspect

from .conftest import openssl_verify, run_sign, run_verify


def qpdf(source: Path, *options: str) -> bytes:
    target = source.with_name("qpdf.pdf")
    subprocess.run(["qpdf", *options, str(source), str(target)], check=True)
    return target.read_bytes()


def edited(source: Path, change, **save) -> bytes:
    out = io.BytesIO()
    with pikepdf.open(source) as pdf:
        change(pdf)
        pdf.save(out, **save)
    return out.getvalue()


def hybrid() -> bytes:
    """A classic table that points at a cross-reference stream, as Microsoft Word writes it."""
    body = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
    offsets = {}

    def add(number: int, content: bytes) -> None:
        nonlocal body
        offsets[number] = len(body)
        body += b"%d 0 obj\n%s\nendobj\n" % (number, content)

    page = b"BT /F1 24 Tf 72 700 Td (Hybrid file) Tj ET"
    add(1, b"<</Type/Catalog/Pages 2 0 R>>")
    add(2, b"<</Type/Pages/Kids[3 0 R]/Count 1>>")
    add(
        3,
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Contents 4 0 R"
        b"/Resources<</Font<</F1 6 0 R>>>>>>",
    )
    add(4, b"<</Length %d>>stream\n%s\nendstream" % (len(page), page))
    inner = b"6 0 <</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"
    packed = zlib.compress(inner)
    add(
        5,
        b"<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length %d>>stream\n%s\nendstream"
        % (len(packed), packed),
    )
    rows = struct.pack(">BHB", 2, 5, 0)
    stream_at = len(body)
    body += (
        b"7 0 obj\n<</Type/XRef/Size 8/W[1 2 1]/Index[6 1]/Length %d>>"
        b"stream\n%s\nendstream\nendobj\n" % (len(rows), rows)
    )
    table_at = len(body)
    body += b"xref\n0 8\n0000000006 65535 f\r\n"
    for number in range(1, 6):
        body += b"%010d 00000 n\r\n" % offsets[number]
    body += b"0000000000 65535 f\r\n%010d 00000 n\r\n" % stream_at
    body += b"trailer\n<</Size 8/Root 1 0 R/XRefStm %d>>\nstartxref\n%d\n%%%%EOF\n" % (
        stream_at,
        table_at,
    )
    return body


def crop_and_rotate(pdf: pikepdf.Pdf) -> None:
    pdf.pages[0].cropbox = [40, 60, 500, 800]
    pdf.pages[0].Rotate = 270
    pdf.pages[1].UserUnit = 2


def form_and_note(pdf: pikepdf.Pdf) -> None:
    page = pdf.pages[0]
    text = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Widget,
            FT=pikepdf.Name.Tx,
            T="amount",
            V="1,500",
            Rect=[72, 500, 200, 520],
            F=4,
            P=page.obj,
            DA="/Helv 12 Tf 0 g",
        )
    )
    note = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Annot,
            Subtype=pikepdf.Name.Square,
            Rect=[300, 500, 400, 550],
            C=[1, 0, 0],
            F=4,
            Contents="Check this",
        )
    )
    page.Annots = pdf.make_indirect(pikepdf.Array([text, note]))
    pdf.Root.AcroForm = pdf.make_indirect(pikepdf.Dictionary(Fields=[text]))


FILES = {
    "object streams": lambda p: qpdf(p, "--object-streams=generate"),
    "web optimised": lambda p: qpdf(p, "--linearize"),
    "old version": lambda p: qpdf(p, "--force-version=1.3", "--object-streams=disable"),
    "updated twice": lambda p: p.read_bytes(),
    "Word style table": lambda p: hybrid(),
    "bytes after the end": lambda p: p.read_bytes() + b"\r\n\x00\x00  \n",
    "cropped, rotated, scaled": lambda p: edited(p, crop_and_rotate),
    "form and comment": lambda p: edited(p, form_and_note),
    "locked, opens freely, RC4": lambda p: qpdf(
        p, "--allow-weak-crypto", "--encrypt", "", "owner", "128", "--use-aes=n", "--"
    ),
    "locked, opens freely, AES-128": lambda p: qpdf(
        p, "--encrypt", "", "owner", "128", "--use-aes=y", "--"
    ),
}


@pytest.mark.parametrize("name", FILES)
def test_signs_and_keeps_its_looks(name, plain, pki, make_request, visible, tmp_path):
    source = tmp_path / "source.pdf"
    source.write_bytes(FILES[name](plain))
    facts = inspect(str(source), None)
    assert not facts["needs_repair"], name
    assert facts["can"]["sign"] == ""

    out = run_sign(make_request(source, level="lta", **visible))
    assert out.read_bytes().startswith(source.read_bytes())
    (first, stamp) = run_verify(out, pki.root)
    assert (first["verdict"], first["level"], stamp["verdict"]) == ("valid", "lta", "valid")
    look = compare_pages(str(source), str(out), None, None)
    assert look["same"], look
    if not facts["locked"]:
        assert "successful" in openssl_verify(out, pki, tmp_path)


DAMAGE = {
    "wrong table address": lambda d: d.replace(b"startxref\n", b"startxref\n9"),
    "cut off at the end": lambda d: d[: d.rindex(b"xref", 0, d.rindex(b"startxref"))],
    "bytes before the start": lambda d: b"\r\n\r\n" + d,
}


@pytest.mark.parametrize("name", DAMAGE)
def test_damaged_files_are_repaired_or_signed_but_never_changed(
    name, plain, pki, make_request, tmp_path
):
    source = tmp_path / "damaged.pdf"
    source.write_bytes(DAMAGE[name](plain.read_bytes()))
    if inspect(str(source), None)["needs_repair"]:
        with pytest.raises(AppError):
            run_sign(make_request(source))
        fixed = tmp_path / "fixed.pdf"
        prepare.repair(str(source), str(fixed), None)
        if name == "cut off at the end":
            # No program can draw this one, so a repair cannot be proven harmless.
            with pytest.raises(AppError, match="pdf_damaged"):
                compare_pages(str(source), str(fixed), None, None)
            return
        assert compare_pages(str(source), str(fixed), None, None)["same"]
        source = fixed
        assert not inspect(str(source), None)["needs_repair"]
    out = run_sign(make_request(source, level="t"))
    assert run_verify(out, pki.root)[0]["verdict"] == "valid"
