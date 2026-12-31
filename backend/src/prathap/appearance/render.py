"""Write a display list as SVG (preview) or as a PDF form XObject (document)."""

from __future__ import annotations

import base64
import io

from PIL import Image
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.content import AppearanceContent, ResourceType
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.images import pil_image
from pyhanko.pdf_utils.layout import BoxConstraints
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import BasePdfFileWriter
from pyhanko.stamp import BaseStampStyle

from .model import Color, Drawing, ImageMark, Matrix, PathMark, PdfMark


def _n(value: float) -> str:
    text = f"{value:.4f}".rstrip("0").rstrip(".")
    return "0" if text in ("", "-0") else text


def _numbers(*values: float) -> str:
    return " ".join(_n(v) for v in values)


# --- SVG -----------------------------------------------------------------------------


def _hex(color: Color) -> str:
    return "#" + "".join(f"{round(max(0, min(1, c)) * 255):02x}" for c in color)


def to_svg(drawing: Drawing) -> str:
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {_n(drawing.width)} '
        f'{_n(drawing.height)}"><g transform="matrix(1 0 0 -1 0 {_n(drawing.height)})">'
    ]
    for mark in drawing.marks:
        transform = f'transform="matrix({_numbers(*mark.matrix)})"'
        if isinstance(mark, PathMark):
            d = "".join(seg[0] + _numbers(*seg[1:]) for seg in mark.segments)
            fill = _hex(mark.fill) if mark.fill else "none"
            stroke = (
                f' stroke="{_hex(mark.stroke)}" stroke-width="{_n(mark.stroke_width)}" '
                f'stroke-opacity="{_n(mark.stroke_opacity)}" '
                f'stroke-linecap="{("butt", "round", "square")[mark.line_cap]}" '
                f'stroke-linejoin="{("miter", "round", "bevel")[mark.line_join]}"'
                if mark.stroke
                else ""
            )
            rule = ' fill-rule="evenodd"' if mark.even_odd else ""
            parts.append(
                f'<path {transform} fill="{fill}" fill-opacity="{_n(mark.fill_opacity)}"'
                f'{stroke}{rule} d="{d}"/>'
            )
        else:
            png = mark.png if isinstance(mark, ImageMark) else mark.preview_png
            w, h = (1.0, 1.0) if isinstance(mark, ImageMark) else (mark.width, mark.height)
            data = base64.b64encode(png).decode()
            parts.append(
                f'<g {transform}><image transform="matrix(1 0 0 -1 0 {_n(h)})" '
                f'width="{_n(w)}" height="{_n(h)}" preserveAspectRatio="none" '
                f'href="data:image/png;base64,{data}"/></g>'
            )
    parts.append("</g></svg>")
    return "".join(parts)


# --- PDF -----------------------------------------------------------------------------

#: Counter-rotation so the artwork stands upright on a rotated page.
_ROTATION: dict[int, Matrix] = {
    90: (0, 1, -1, 0, 0, 0),
    180: (-1, 0, 0, -1, 0, 0),
    270: (0, -1, 1, 0, 0, 0),
}


class _Appearance(AppearanceContent):
    def __init__(self, writer: BasePdfFileWriter, drawing: Drawing, rotation: int):
        super().__init__(writer=writer, box=BoxConstraints(drawing.width, drawing.height))
        self.drawing = drawing
        self.rotation = rotation
        self._states: dict[tuple[float, float], str] = {}

    def _state(self, fill: float, stroke: float) -> str:
        key = (round(fill, 3), round(stroke, 3))
        if key == (1.0, 1.0):
            return ""
        if key not in self._states:
            name = f"/GS{len(self._states)}"
            self._states[key] = name
            self.set_resource(
                ResourceType.EXT_G_STATE,
                pdf_name(name),
                generic.DictionaryObject(
                    {
                        pdf_name("/ca"): generic.FloatObject(key[0]),
                        pdf_name("/CA"): generic.FloatObject(key[1]),
                    }
                ),
            )
        return f"{self._states[key]} gs "

    def _xobject(self, ref: generic.IndirectObject, index: int) -> str:
        name = f"/X{index}"
        self.set_resource(ResourceType.XOBJECT, pdf_name(name), ref)
        return name

    def _path(self, mark: PathMark) -> str:
        ops = {"M": "m", "L": "l", "C": "c"}
        out = ["q ", self._state(mark.fill_opacity, mark.stroke_opacity)]
        out.append(f"{_numbers(*mark.matrix)} cm ")
        if mark.fill:
            out.append(f"{_numbers(*mark.fill)} rg ")
        if mark.stroke:
            out.append(
                f"{_numbers(*mark.stroke)} RG {_n(mark.stroke_width)} w "
                f"{mark.line_cap} J {mark.line_join} j "
            )
        for seg in mark.segments:
            out.append("h " if seg[0] == "Z" else f"{_numbers(*seg[1:])} {ops[seg[0]]} ")
        star = "*" if mark.even_odd else ""
        if mark.fill and mark.stroke:
            out.append(f"B{star} Q\n")
        elif mark.fill:
            out.append(f"f{star} Q\n")
        else:
            out.append("S Q\n")
        return "".join(out)

    def render(self) -> bytes:
        writer = self._ensure_writer
        out: list[str] = []
        for index, mark in enumerate(self.drawing.marks):
            if isinstance(mark, PathMark):
                out.append(self._path(mark))
                continue
            if isinstance(mark, ImageMark):
                with Image.open(io.BytesIO(mark.png), formats=("PNG",)) as img:
                    img.load()
                    ref = pil_image(img, writer)
            elif isinstance(mark, PdfMark):
                ref = writer.import_page_as_xobject(PdfFileReader(io.BytesIO(mark.pdf)))
            name = self._xobject(ref, index)
            out.append(f"q {_numbers(*mark.matrix)} cm {name} Do Q\n")
        return "".join(out).encode("ascii")

    def as_form_xobject(self) -> generic.StreamObject:
        form = super().as_form_xobject()
        if self.rotation in _ROTATION:
            form[pdf_name("/Matrix")] = generic.ArrayObject(
                generic.NumberObject(v) for v in _ROTATION[self.rotation]
            )
        form.compress()
        return form


class DrawingStampStyle(BaseStampStyle):
    """Adapter that lets pyHanko's signer use our display list as its appearance."""

    def __init__(self, drawing: Drawing, rotation: int = 0):
        super().__init__(border_width=0)
        object.__setattr__(self, "drawing", drawing)
        object.__setattr__(self, "rotation", rotation)

    def create_stamp(self, writer, box, text_params):
        return _Appearance(writer, self.drawing, self.rotation)  # type: ignore[attr-defined]
