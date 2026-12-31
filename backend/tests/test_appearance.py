from __future__ import annotations

import io

import pikepdf
import pypdfium2
import pytest
from PIL import Image

from prathap.appearance.assets import from_json, read_art, to_json
from prathap.appearance.layout import Details, compose
from prathap.appearance.render import to_svg
from prathap.errors import AppError

from .conftest import run_sign

SVG = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 80">
<g transform="translate(5 5)"><path d="M5 55C35-5 55-5 65 45S95 75 115 25" fill="none"
 stroke="#123a8c" stroke-width="4"/><circle cx="150" cy="40" r="20" fill="rgb(200,30,30)"/>
</g></svg>"""


def _png(mode="RGBA", size=(60, 30), color=(20, 40, 160, 255)) -> bytes:
    out = io.BytesIO()
    Image.new(mode, size, color[: len(mode)]).save(out, "PNG")
    return out.getvalue()


def _pdf_art(**extra) -> bytes:
    with pikepdf.new() as pdf:
        page = pdf.add_blank_page(page_size=(120, 60))
        page.obj.Contents = pdf.make_stream(b"0 0.4 0 rg 10 10 60 30 re f")
        page.obj.Annots = pikepdf.Array(
            [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=[0, 0, 9, 9],
                        A=pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS="app.alert(1)"),
                    )
                )
            ]
        )
        out = io.BytesIO()
        pdf.save(out, **extra)
    return out.getvalue()


@pytest.mark.parametrize(
    ("kind", "data"),
    [
        ("svg", SVG),
        ("image", _png()),
        ("image", _png("RGB")),
        ("pdf", _pdf_art()),
        ("text", "ภูผา ใจดี".encode()),
    ],
    ids=["svg", "png-alpha", "png", "pdf", "typed"],
)
def test_art_survives_storage_and_appears_in_the_document(plain, make_request, kind, data):
    art, dropped = read_art(kind, data, "charm")
    assert dropped == []
    again = from_json(to_json(art))
    assert to_svg(again) == to_svg(art)
    out = run_sign(
        make_request(
            plain,
            field={"page": 1, "rect": [100, 100, 300, 180]},
            appearance={"layout": "graphic", "art": to_json(art)},
        )
    )
    document = pypdfium2.PdfDocument(out)
    document.init_forms()
    before = document[1].render(may_draw_forms=False).to_pil().convert("RGB")
    after = document[1].render(may_draw_forms=True).to_pil().convert("RGB")
    assert before.tobytes() != after.tobytes(), "the artwork must be visible"
    assert b"JavaScript" not in out.read_bytes()


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b"<html/>", "svg_invalid"),
        (b"not xml", "svg_invalid"),
        (b"<svg xmlns='http://www.w3.org/2000/svg'/>", "svg_empty"),
        (b"<!DOCTYPE svg [<!ENTITY a 'aaaa'><!ENTITY b '&a;&a;'>]><svg>&b;</svg>", "svg_unsafe"),
        (b"<!DOCTYPE svg [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><svg>&x;</svg>", "svg_unsafe"),
        (
            b"<svg xmlns='http://www.w3.org/2000/svg' xmlns:x='http://www.w3.org/1999/xlink'>"
            b"<g id='a'><path d='M0 0h1'/><use x:href='#a'/></g></svg>",
            "svg_too_complex",
        ),
        (b"<svg xmlns='http://www.w3.org/2000/svg'><path d='M0 0L1e999 5'/></svg>", "svg_"),
    ],
    ids=["html", "text", "empty", "entities", "external-entity", "self-use", "infinity"],
)
def test_hostile_svg(body, code):
    with pytest.raises(AppError, match=code):
        read_art("svg", body)


def test_nested_use_bomb():
    levels = "".join(
        f"<g id='l{i}'>" + f"<use href='#l{i - 1}'/>" * 10 + "</g>" for i in range(1, 9)
    )
    body = (
        f"<svg xmlns='http://www.w3.org/2000/svg'><g id='l0'><path d='M0 0h1'/></g>{levels}</svg>"
    ).encode()
    with pytest.raises(AppError, match="svg_too_complex"):
        read_art("svg", body)


def test_active_svg_content_never_reaches_the_preview():
    body = SVG.replace(
        b"</svg>",
        b"<script>alert(1)</script><a href='javascript:alert(1)'><rect width='9' height='9' "
        b"onclick='alert(1)'/></a><image href='http://10.0.0.1/x.png' width='5' height='5'/>"
        b"<foreignObject><body/></foreignObject></svg>",
    )
    art, dropped = read_art("svg", body)
    text = to_svg(art)
    for word in ("script", "javascript", "onclick", "http://10", "foreignObject"):
        assert word not in text
    assert dropped == ["image"]


@pytest.mark.parametrize(
    ("kind", "data", "code"),
    [
        ("image", b"GIF89a", "image_invalid"),
        ("image", _png()[:60], "image_invalid"),
        ("pdf", b"%PDF-1.7 nothing", "pdf_art_invalid"),
        ("text", b"", "typed_text_length"),
        ("text", "漢字".encode(), "typed_text_characters"),
        ("exe", b"", "art_kind_unknown"),
    ],
)
def test_unusable_art(kind, data, code):
    with pytest.raises(AppError, match=code):
        read_art(kind, data, "mali")


def test_image_bomb():
    out = io.BytesIO()
    Image.new("1", (30000, 30000)).save(out, "PNG")
    with pytest.raises(AppError, match="image_too_large"):
        read_art("image", out.getvalue())


def test_photo_metadata_is_dropped():
    out = io.BytesIO()
    exif = Image.Exif()
    exif[0x010E] = "SECRET-PLACE"
    Image.new("RGB", (20, 10)).save(out, "JPEG", exif=exif)
    art, _ = read_art("image", out.getvalue())
    assert b"SECRET-PLACE" not in art.marks[0].png


def test_long_text_stays_inside_the_box():
    details = Details("ลงนามโดย " + "ชื่อยาวมาก" * 12, ["เหตุผล: " + "คำอธิบาย" * 20] * 3)
    drawing = compose(160, 60, layout="text", art=None, details=details)
    for mark in drawing.marks:
        a, _, _, d, e, f = mark.matrix
        for seg in mark.segments:
            for x, y in zip(seg[1::2], seg[2::2], strict=True):
                assert -1 <= a * x + e <= 161
                assert -3 <= d * y + f <= 63
