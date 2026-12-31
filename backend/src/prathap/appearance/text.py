"""Text shaped with HarfBuzz and drawn as outlines.

Outlines need no embedded font, look the same in every viewer and stay valid in PDF/A.
Thai needs real shaping (stacked vowels and tone marks), which is why HarfBuzz is used.
"""

from __future__ import annotations

import io
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files

import uharfbuzz as hb
from fontTools.pens.basePen import BasePen
from fontTools.ttLib import TTFont

from .model import Color, PathMark, Segment

#: Handwriting-style faces offered for typed signatures.
SCRIPT_FONTS = ("charm", "mali", "charmonman", "thasadith", "srisakdi")
BODY = "ibm-plex-sans-thai"


class _SegmentPen(BasePen):
    """Collects cubic segments; BasePen turns quadratic curves into cubics."""

    def __init__(self, glyph_set):
        super().__init__(glyph_set)
        self.segments: list[Segment] = []

    def _moveTo(self, pt):
        self.segments.append(("M", *pt))

    def _lineTo(self, pt):
        self.segments.append(("L", *pt))

    def _curveToOne(self, p1, p2, p3):
        self.segments.append(("C", *p1, *p2, *p3))

    def _closePath(self):
        self.segments.append(("Z",))

    def _endPath(self):
        pass


class Face:
    def __init__(self, name: str):
        raw = (files("prathap") / "fonts" / f"{name}.woff2").read_bytes()
        tt = TTFont(io.BytesIO(raw))
        tt.flavor = None
        plain = io.BytesIO()
        tt.save(plain)
        self.tt = TTFont(io.BytesIO(plain.getvalue()))
        self.cmap = self.tt.getBestCmap()
        self.upem = self.tt["head"].unitsPerEm
        self.ascent = self.tt["hhea"].ascent / self.upem
        self.descent = -self.tt["hhea"].descent / self.upem
        self.glyphs = self.tt.getGlyphSet()
        self.order = self.tt.getGlyphOrder()
        self.hb_font = hb.Font(hb.Face(plain.getvalue()))
        self._outlines: dict[int, list[Segment]] = {}

    def outline(self, gid: int) -> list[Segment]:
        if gid not in self._outlines:
            pen = _SegmentPen(self.glyphs)
            self.glyphs[self.order[gid]].draw(pen)
            self._outlines[gid] = pen.segments
        return self._outlines[gid]


@lru_cache(maxsize=32)
def face(name: str) -> Face:
    return Face(name)


@dataclass
class ShapedLine:
    """Glyph outlines of one line at 1 pt size, plus its advance width."""

    segments: list[Segment]
    width: float
    ascent: float
    descent: float


def _is_thai(char: str) -> bool:
    return "\u0e00" <= char <= "\u0e7f"


def _runs(text: str, thai: Face, latin: Face) -> list[tuple[Face, str]]:
    runs: list[tuple[Face, str]] = []
    for char in text:
        if ord(char) in latin.cmap and not _is_thai(char):
            chosen = latin
        elif ord(char) in thai.cmap:
            chosen = thai
        else:
            chosen, char = latin, "?"
        if runs and runs[-1][0] is chosen:
            runs[-1] = (chosen, runs[-1][1] + char)
        else:
            runs.append((chosen, char))
    return runs


def unsupported_characters(text: str, family: str = BODY, weight: int = 400) -> str:
    thai, latin = face(f"{family}-thai-{weight}"), face(f"{family}-latin-{weight}")
    return "".join(
        sorted(
            {c for c in text if ord(c) not in latin.cmap and ord(c) not in thai.cmap and c > " "}
        )
    )


@lru_cache(maxsize=512)
def shape(text: str, family: str = BODY, weight: int = 400) -> ShapedLine:
    thai, latin = face(f"{family}-thai-{weight}"), face(f"{family}-latin-{weight}")
    segments: list[Segment] = []
    x = 0.0
    for used, chunk in _runs(text, thai, latin):
        buf = hb.Buffer()
        buf.add_str(chunk)
        buf.guess_segment_properties()
        hb.shape(used.hb_font, buf)
        scale = 1 / used.upem
        for info, pos in zip(buf.glyph_infos, buf.glyph_positions, strict=True):
            ox, oy = x + pos.x_offset * scale, pos.y_offset * scale
            for seg in used.outline(info.codepoint):
                coords = [v * scale + (ox if i % 2 == 0 else oy) for i, v in enumerate(seg[1:])]
                segments.append((seg[0], *coords))
            x += pos.x_advance * scale
    return ShapedLine(segments, x, max(thai.ascent, latin.ascent), max(thai.descent, latin.descent))


def text_mark(line: ShapedLine, size: float, x: float, baseline: float, color: Color) -> PathMark:
    return PathMark(line.segments, fill=color, matrix=(size, 0, 0, size, x, baseline))


def _clusters(word: str) -> list[str]:
    """Split a word where a line may break without separating Thai marks from their base."""
    above_below = set(
        "\u0e31\u0e34\u0e35\u0e36\u0e37\u0e38\u0e39\u0e3a\u0e47\u0e48\u0e49"
        "\u0e4a\u0e4b\u0e4c\u0e4d\u0e4e\u0e30\u0e32\u0e33\u0e45"
    )
    leading = set("\u0e40\u0e41\u0e42\u0e43\u0e44")
    clusters: list[str] = []
    for char in word:
        joins = clusters and (char in above_below or clusters[-1][-1] in leading)
        if joins:
            clusters[-1] += char
        else:
            clusters.append(char)
    return clusters


def wrap(text: str, max_width: float, size: float, weight: int) -> list[str]:
    """Wrap on spaces; break inside a word only when the word alone is too wide."""
    lines: list[str] = []
    current = ""
    for word in text.split(" "):
        trial = f"{current} {word}" if current else word
        if shape(trial, weight=weight).width * size <= max_width:
            current = trial
            continue
        if current:
            lines.append(current)
        current = ""
        for cluster in _clusters(word):
            if current and shape(current + cluster, weight=weight).width * size > max_width:
                lines.append(current)
                current = ""
            current += cluster
    if current:
        lines.append(current)
    return lines
