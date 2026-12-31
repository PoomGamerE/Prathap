"""Lay out a visible signature: artwork, details, or both."""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import Color, Drawing, Mark, PathMark, place
from .text import shape, text_mark, wrap

TEXT_COLOR: Color = (0.11, 0.12, 0.14)
RULE_COLOR: Color = (0.55, 0.58, 0.62)
MAX_SIZE, COMFORTABLE_SIZE, MIN_SIZE, LEADING = 11.0, 7.0, 3.0, 1.32


@dataclass
class Details:
    """Lines of text; ``title`` is set in a heavier weight above ``lines``."""

    title: str = ""
    lines: list[str] = field(default_factory=list)

    def rows(self) -> list[tuple[str, int]]:
        rows = [(self.title, 600)] if self.title else []
        return rows + [(line, 400) for line in self.lines if line]


def _fit(rows: list[tuple[str, int]], w: float, h: float) -> tuple[float, list[tuple[str, int]]]:
    """Prefer smaller type over broken lines, and broken lines over illegible type."""
    size = MAX_SIZE
    while size >= COMFORTABLE_SIZE:
        fits = all(shape(text, weight=weight).width * size <= w for text, weight in rows)
        if fits and len(rows) * size * LEADING <= h:
            return size, rows
        size -= 0.25
    size = MAX_SIZE
    while True:
        wrapped = [(part, weight) for text, weight in rows for part in wrap(text, w, size, weight)]
        if len(wrapped) * size * LEADING <= h or size <= MIN_SIZE:
            return size, wrapped
        size = max(MIN_SIZE, size - 0.25)


def _set_text(details: Details, x: float, y: float, w: float, h: float) -> list[Mark]:
    rows = details.rows()
    if not rows or w <= 0 or h <= 0:
        return []
    size, wrapped = _fit(rows, w, h)
    total = len(wrapped) * size * LEADING
    top = y + h - max(0.0, (h - total) / 2)
    marks: list[Mark] = []
    for i, (text, weight) in enumerate(wrapped):
        baseline = top - (i + 0.76) * size * LEADING
        marks.append(text_mark(shape(text, weight=weight), size, x, baseline, TEXT_COLOR))
    return marks


def compose(
    width: float,
    height: float,
    *,
    layout: str,
    art: Drawing | None,
    details: Details,
    border: bool = False,
) -> Drawing:
    pad = min(4.0, width * 0.04, height * 0.08)
    x, y, w, h = pad, pad, width - 2 * pad, height - 2 * pad
    marks: list[Mark] = []
    has_text = bool(details.rows())
    if layout == "graphic" or (art and not has_text):
        if art:
            marks += place(art, x, y, w, h)
    elif layout == "text" or not art:
        marks += _set_text(details, x, y, w, h)
    elif layout == "below":
        split = h * 0.52
        marks += place(art, x, y + h - split, w, split)
        marks += _set_text(details, x, y, w, h - split - pad / 2)
    else:
        split = w * 0.46
        marks += place(art, x, y, split, h)
        marks += _set_text(details, x + split + pad, y, w - split - pad, h)
    if border:
        i = 0.35
        box = [
            ("M", i, i),
            ("L", width - i, i),
            ("L", width - i, height - i),
            ("L", i, height - i),
            ("Z",),
        ]
        marks.append(PathMark(list(box), fill=None, stroke=RULE_COLOR, stroke_width=0.7))
    return Drawing(width, height, marks)
