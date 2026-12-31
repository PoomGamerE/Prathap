"""Display list shared by the on-screen preview and the PDF appearance stream.

One layout produces one list of marks. The SVG preview and the PDF form XObject are both
written from that list, so what the user places is what ends up in the document.
Coordinates are PDF points with the origin at the bottom left.
"""

from __future__ import annotations

from dataclasses import dataclass, field

Color = tuple[float, float, float]
Matrix = tuple[float, float, float, float, float, float]
Segment = tuple  # ("M", x, y) | ("L", x, y) | ("C", x1, y1, x2, y2, x, y) | ("Z",)

IDENTITY: Matrix = (1, 0, 0, 1, 0, 0)


@dataclass
class PathMark:
    segments: list[Segment]
    fill: Color | None = (0, 0, 0)
    stroke: Color | None = None
    stroke_width: float = 1.0
    even_odd: bool = False
    fill_opacity: float = 1.0
    stroke_opacity: float = 1.0
    line_cap: int = 0
    line_join: int = 0
    matrix: Matrix = IDENTITY


@dataclass
class ImageMark:
    """A raster image, drawn in the unit square mapped by ``matrix``."""

    png: bytes
    matrix: Matrix


@dataclass
class PdfMark:
    """The first page of a one-page PDF, embedded as vector content."""

    pdf: bytes
    preview_png: bytes
    width: float
    height: float
    matrix: Matrix


Mark = PathMark | ImageMark | PdfMark


@dataclass
class Drawing:
    width: float
    height: float
    marks: list[Mark] = field(default_factory=list)


def multiply(m: Matrix, n: Matrix) -> Matrix:
    """Return the matrix that applies ``m`` first and ``n`` second."""
    a, b, c, d, e, f = m
    a2, b2, c2, d2, e2, f2 = n
    return (
        a * a2 + b * c2,
        a * b2 + b * d2,
        c * a2 + d * c2,
        c * b2 + d * d2,
        e * a2 + f * c2 + e2,
        e * b2 + f * d2 + f2,
    )


def place(drawing: Drawing, x: float, y: float, w: float, h: float) -> list[Mark]:
    """Scale a drawing to fit a box, centred, keeping its proportions."""
    if drawing.width <= 0 or drawing.height <= 0 or w <= 0 or h <= 0:
        return []
    scale = min(w / drawing.width, h / drawing.height)
    dx = x + (w - drawing.width * scale) / 2
    dy = y + (h - drawing.height * scale) / 2
    outer: Matrix = (scale, 0, 0, scale, dx, dy)
    placed: list[Mark] = []
    for mark in drawing.marks:
        fields = dict(mark.__dict__)
        fields["matrix"] = multiply(mark.matrix, outer)
        placed.append(type(mark)(**fields))
    return placed
