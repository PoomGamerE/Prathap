"""PDF/A results are judged by veraPDF, before and after signing."""

from __future__ import annotations

import pikepdf
import pytest

from prathap.errors import AppError
from prathap.worker import compare, prepare, vera

from .conftest import run_sign, run_verify


def _check(checker, folder, path, flavour):
    return vera.check({"input": str(path), "flavour": flavour, "work_dir": str(folder), **checker})


@pytest.mark.parametrize("flavour", ["2b", "3b"])
def test_convert_then_sign(plain, pki, make_request, visible, tmp_path, checker, flavour):
    assert not _check(checker, tmp_path, plain, flavour)["conforms"]
    converted = tmp_path / "a.pdf"
    made = prepare.to_pdfa(str(plain), str(converted), flavour)
    assert made["changes"]
    assert compare.compare_pages(str(plain), str(converted), None, None)["same"]
    assert _check(checker, tmp_path, converted, flavour)["conforms"]
    out = run_sign(make_request(converted, level="lta", mode="certify", **visible))
    assert run_verify(out, pki.root)[0]["verdict"] == "valid"
    verdict = _check(checker, tmp_path, out, flavour)
    assert verdict["conforms"], verdict["findings"]


def test_file_that_cannot_become_pdfa_says_why(tmp_path, checker):
    from reportlab.pdfgen import canvas

    source, out = tmp_path / "s.pdf", tmp_path / "o.pdf"
    pdf = canvas.Canvas(str(source))
    pdf.drawString(72, 700, "Helvetica is not embedded")
    pdf.save()
    prepare.to_pdfa(str(source), str(out), "2b")
    verdict = _check(checker, tmp_path, out, "2b")
    assert not verdict["conforms"]
    assert any("font" in f["message"].lower() for f in verdict["findings"])


def test_locked_files_are_refused(plain, tmp_path):
    locked = tmp_path / "locked.pdf"
    prepare.lock(str(plain), str(locked), None, {"open_password": "", "owner_password": "owner"})
    with pytest.raises(AppError, match="pdfa_locked"):
        prepare.to_pdfa(str(locked), str(tmp_path / "x.pdf"), "2b")


def test_scripts_are_removed_for_pdfa(plain, tmp_path):
    source, out = tmp_path / "js.pdf", tmp_path / "a.pdf"
    with pikepdf.open(plain) as pdf:
        action = pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS="app.alert(1)")
        pdf.Root.Names = pikepdf.Dictionary(
            JavaScript=pikepdf.Dictionary(Names=pikepdf.Array([pikepdf.String("a"), action]))
        )
        pdf.save(source)
    made = prepare.to_pdfa(str(source), str(out), "2b")
    assert any("JavaScript" in c["text"] for c in made["changes"])
