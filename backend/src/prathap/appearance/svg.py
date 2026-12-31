"""Turn an uploaded SVG into plain vector paths.

The SVG file itself is never stored in a document or sent back to a browser. It is parsed
with entities disabled, reduced to geometry, and anything that is not geometry (scripts,
external references, embedded pages) is dropped before the geometry reader sees it.
"""

from __future__ import annotations

import io
import math
from xml.etree import ElementTree

import svgelements as se
from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeTree

from ..errors import AppError
from .model import Color, Drawing, PathMark, Segment

MAX_BYTES = 5 * 1024 * 1024
MAX_NODES = 50_000
MAX_SEGMENTS = 400_000

_DROPPED = {
    "script",
    "foreignobject",
    "iframe",
    "audio",
    "video",
    "animate",
    "set",
    "animatetransform",
    "animatemotion",
    "handler",
    "listener",
}
#: Elements that change how the picture looks but cannot be reduced to simple paths.
_UNSUPPORTED = {"text", "image", "filter", "mask", "clippath", "pattern"}


def _local(tag: object) -> str:
    return str(tag).rsplit("}", 1)[-1].lower()


def _sanitise(data: bytes) -> tuple[bytes, set[str]]:
    if len(data) > MAX_BYTES:
        raise AppError("svg_too_large")
    try:
        root = SafeTree.fromstring(
            data, forbid_dtd=False, forbid_entities=True, forbid_external=True
        )
    except DefusedXmlException as exc:
        raise AppError("svg_unsafe") from exc
    except ElementTree.ParseError as exc:
        raise AppError("svg_invalid") from exc
    if _local(root.tag) != "svg":
        raise AppError("svg_invalid")
    nodes = list(root.iter())
    if len(nodes) > MAX_NODES:
        raise AppError("svg_too_complex")

    unsupported: set[str] = set()
    for parent in nodes:
        for child in list(parent):
            name = _local(child.tag)
            if name in _DROPPED:
                parent.remove(child)
            elif name in _UNSUPPORTED:
                # Definitions that nothing uses do not change the picture.
                if name in {"text", "image"} or child.get("id"):
                    unsupported.add(name)
                parent.remove(child)
    used: set[str] = set()
    for node in root.iter():
        for key, value in list(node.attrib.items()):
            local = _local(key)
            if local.startswith("on") or (local == "href" and not value.startswith("#")):
                del node.attrib[key]
            elif "url(" in value and local in {"fill", "stroke", "style"}:
                used.add("gradient")
            elif "url(" in value and local in {"mask", "clip-path", "filter"}:
                used.add({"clip-path": "clippath"}.get(local, local))
    effects = {"mask", "clippath", "filter", "pattern"}
    unsupported = {u for u in unsupported if u not in effects or u in used} | (used & {"gradient"})
    _limit_use_expansion(root)
    return ElementTree.tostring(root), unsupported


def _limit_use_expansion(root: ElementTree.Element) -> None:
    """Refuse nested <use> trees that expand into an enormous drawing."""
    by_id = {n.get("id"): n for n in root.iter() if n.get("id")}
    sizes: dict[int, float] = {}

    def size(node: ElementTree.Element, active: frozenset[int]) -> float:
        key = id(node)
        if key in active:
            raise AppError("svg_too_complex")
        if key in sizes:
            return sizes[key]
        inside = active | {key}
        if len(inside) > 200:
            raise AppError("svg_too_complex")
        total = 1.0 + sum(size(c, inside) for c in node)
        if _local(node.tag) == "use":
            target = next((v for k, v in node.attrib.items() if _local(k) == "href"), "")
            if target[1:] in by_id:
                total += size(by_id[target[1:]], inside)
        sizes[key] = total
        if total > MAX_NODES:
            raise AppError("svg_too_complex")
        return total

    size(root, frozenset())


def _color(value: object) -> tuple[Color | None, float]:
    if not isinstance(value, se.Color) or value.value is None:
        return None, 1.0
    return (value.red / 255, value.green / 255, value.blue / 255), value.opacity


def _segments(path: se.Path) -> list[Segment]:
    out: list[Segment] = []
    for seg in path:
        if isinstance(seg, se.Move):
            out.append(("M", seg.end.x, seg.end.y))
        elif isinstance(seg, se.Close):
            out.append(("Z",))
        elif isinstance(seg, se.Line):
            out.append(("L", seg.end.x, seg.end.y))
        elif isinstance(seg, se.QuadraticBezier):
            s, c, e = seg.start, seg.control, seg.end
            out.append(
                (
                    "C",
                    s.x + 2 / 3 * (c.x - s.x),
                    s.y + 2 / 3 * (c.y - s.y),
                    e.x + 2 / 3 * (c.x - e.x),
                    e.y + 2 / 3 * (c.y - e.y),
                    e.x,
                    e.y,
                )
            )
        elif isinstance(seg, se.CubicBezier):
            out.append(
                (
                    "C",
                    seg.control1.x,
                    seg.control1.y,
                    seg.control2.x,
                    seg.control2.y,
                    seg.end.x,
                    seg.end.y,
                )
            )
        elif isinstance(seg, se.Arc):
            for c in seg.as_cubic_curves():
                out.append(
                    ("C", c.control1.x, c.control1.y, c.control2.x, c.control2.y, c.end.x, c.end.y)
                )
    return out


def _bounds(marks: list[PathMark]) -> tuple[float, float, float, float]:
    xs: list[float] = []
    ys: list[float] = []
    for mark in marks:
        pad = mark.stroke_width / 2 if mark.stroke else 0
        for seg in mark.segments:
            for i, value in enumerate(seg[1:]):
                (xs if i % 2 == 0 else ys).extend((value - pad, value + pad))
    if not xs:
        raise AppError("svg_empty")
    return min(xs), min(ys), max(xs), max(ys)


def read_svg(data: bytes, *, trim: bool = True) -> tuple[Drawing, list[str]]:
    """Return the drawing and a sorted list of features that could not be kept."""
    clean, unsupported = _sanitise(data)
    try:
        document = se.SVG.parse(io.BytesIO(clean), reify=True, ppi=96, color="black")
    except (ValueError, TypeError, AttributeError, ZeroDivisionError, RecursionError) as exc:
        raise AppError("svg_invalid") from exc

    marks: list[PathMark] = []
    count = 0
    for element in document.elements():
        if not isinstance(element, se.Shape):
            continue
        if element.values.get("display") == "none" or element.values.get("visibility") == "hidden":
            continue
        path = abs(se.Path(element))
        segments = _segments(path)
        count += len(segments)
        if count > MAX_SEGMENTS:
            raise AppError("svg_too_complex")
        if any(not math.isfinite(v) for s in segments for v in s[1:]):
            raise AppError("svg_invalid")
        fill, fill_opacity = _color(element.fill)
        stroke, stroke_opacity = _color(element.stroke)
        try:
            group_opacity = float(element.values.get("opacity") or 1)
        except ValueError:
            group_opacity = 1.0
        if not segments or (fill is None and stroke is None):
            continue
        width = float(element.stroke_width or 0) if stroke else 0.0
        if stroke and width <= 0:
            stroke = None
        marks.append(
            PathMark(
                segments,
                fill=fill,
                stroke=stroke,
                stroke_width=width or 1.0,
                even_odd=element.values.get("fill-rule") == "evenodd",
                fill_opacity=max(0.0, min(1.0, fill_opacity * group_opacity)),
                stroke_opacity=max(0.0, min(1.0, stroke_opacity * group_opacity)),
                line_cap={"round": 1, "square": 2}.get(element.values.get("stroke-linecap"), 0),
                line_join={"round": 1, "bevel": 2}.get(element.values.get("stroke-linejoin"), 0),
            )
        )
    if not marks:
        raise AppError("svg_empty", unsupported=sorted(unsupported))
    x0, y0, x1, y1 = _bounds(marks)
    if not trim and document.width and document.height:
        x0, y0, x1, y1 = 0, 0, float(document.width), float(document.height)
    width, height = max(x1 - x0, 0.01), max(y1 - y0, 0.01)
    for mark in marks:
        # SVG grows downwards, PDF grows upwards.
        mark.matrix = (1, 0, 0, -1, -x0, y1)
    return Drawing(width, height, list(marks)), sorted(unsupported)
