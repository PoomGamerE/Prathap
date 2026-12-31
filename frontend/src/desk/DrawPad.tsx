import { getStroke } from "perfect-freehand";
import { type PointerEvent, useRef, useState } from "react";
import { useT } from "../i18n";
import { Button, Segments } from "../ui/controls";

type Point = [x: number, y: number, pressure: number];
interface Stroke {
  points: Point[];
  pen: boolean;
}

export const INKS = { blue: "#1a3a8f", black: "#111111" } as const;
export type Ink = keyof typeof INKS;

export function outline(stroke: Stroke, width: number): string {
  const points = getStroke(stroke.points, {
    size: width,
    thinning: 0.55,
    smoothing: 0.6,
    streamline: 0.4,
    // A pen reports its own pressure; for a finger or mouse it follows from speed.
    simulatePressure: !stroke.pen,
    last: true,
  });
  const [first, ...rest] = points;
  if (!first) return "";
  const n = (value: number) => value.toFixed(2);
  let path = `M${n(first[0] ?? 0)} ${n(first[1] ?? 0)}Q`;
  const all = [first, ...rest];
  for (let i = 0; i < all.length; i++) {
    const [x0 = 0, y0 = 0] = all[i] ?? [];
    const [x1 = 0, y1 = 0] = all[(i + 1) % all.length] ?? [];
    path += `${n(x0)} ${n(y0)} ${n((x0 + x1) / 2)} ${n((y0 + y1) / 2)} `;
  }
  return `${path.trim()}Z`;
}

export function drawingToSvg(strokes: Stroke[], width: number, ink: Ink): string {
  const d = strokes.map((stroke) => outline(stroke, width)).join("");
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 240"><path fill="${INKS[ink]}" d="${d}"/></svg>`;
}

export function DrawPad({ onChange }: { onChange: (svg: string) => void }) {
  const t = useT();
  const [strokes, setStrokes] = useState<Stroke[]>([]);
  const [ink, setInk] = useState<Ink>("blue");
  const [width, setWidth] = useState(9);
  const [now, setNow] = useState<Stroke | null>(null);
  const active = useRef<{ id: number; stroke: Stroke } | null>(null);

  const update = (next: Stroke[], size = width, colour = ink) => {
    setStrokes(next);
    onChange(next.length ? drawingToSvg(next, size, colour) : "");
  };

  const place = (event: { clientX: number; clientY: number; pressure: number }, box: DOMRect): Point => [
    ((event.clientX - box.left) / box.width) * 600,
    ((event.clientY - box.top) / box.height) * 240,
    event.pressure || 0.5,
  ];

  const down = (event: PointerEvent<SVGSVGElement>) => {
    if (active.current || event.button !== 0) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture(event.pointerId);
    const stroke = {
      points: [place(event, event.currentTarget.getBoundingClientRect())],
      pen: event.pointerType === "pen",
    };
    active.current = { id: event.pointerId, stroke };
    setNow(stroke);
  };
  const move = (event: PointerEvent<SVGSVGElement>) => {
    const current = active.current;
    if (!current || current.id !== event.pointerId) return;
    const box = event.currentTarget.getBoundingClientRect();
    const native = event.nativeEvent;
    const samples = native.getCoalescedEvents?.() ?? [];
    current.stroke = {
      ...current.stroke,
      points: [
        ...current.stroke.points,
        ...(samples.length ? samples : [native]).map((sample) => place(sample, box)),
      ],
    };
    setNow(current.stroke);
  };
  const up = (event: PointerEvent<SVGSVGElement>) => {
    const current = active.current;
    if (!current || current.id !== event.pointerId) return;
    active.current = null;
    setNow(null);
    update([...strokes, current.stroke]);
  };

  const visible = now ? [...strokes, now] : strokes;
  return (
    <div className="draw">
      <svg
        className="pad"
        viewBox="0 0 600 240"
        role="img"
        aria-label={t("art.drawHere")}
        onPointerDown={down}
        onPointerMove={move}
        onPointerUp={up}
        onPointerCancel={up}
      >
        <path className="baseline" d="M40 186H560" />
        {visible.map((stroke, index) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: strokes are only added or removed at the end
          <path key={index} d={outline(stroke, width)} fill={INKS[ink]} />
        ))}
      </svg>
      {!visible.length && <p className="pad-hint">{t("art.drawHere")}</p>}
      <div className="row">
        <Segments
          label={t("art.ink")}
          value={ink}
          options={[
            { value: "blue", label: t("art.blue") },
            { value: "black", label: t("art.black") },
          ]}
          onChange={(next) => {
            setInk(next);
            update(strokes, width, next);
          }}
        />
        <label className="slider">
          <span>{t("art.width")}</span>
          <input
            type="range"
            min={4}
            max={16}
            step={1}
            value={width}
            onChange={(event) => {
              const next = Number(event.target.value);
              setWidth(next);
              update(strokes, next);
            }}
          />
        </label>
        <span className="spacer" />
        <Button look="quiet" disabled={!strokes.length} onClick={() => update(strokes.slice(0, -1))}>
          {t("art.undo")}
        </Button>
        <Button look="quiet" disabled={!strokes.length} onClick={() => update([])}>
          {t("art.clear")}
        </Button>
      </div>
    </div>
  );
}
