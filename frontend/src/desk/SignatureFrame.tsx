import { type KeyboardEvent, type PointerEvent, useEffect, useRef, useState } from "react";
import { useT } from "../i18n";
import { clampFrame, type Frame } from "./options";
import type { PageSize } from "./Viewer";

/** The signature on the page: drag, resize or nudge with the arrow keys. */
export function SignatureFrame({
  frame,
  size,
  scale,
  preview,
  onChange,
  onOtherPage,
}: {
  frame: Frame;
  size: PageSize;
  scale: number;
  preview: string;
  onChange: (frame: Frame) => void;
  /** Dropped outside its page; true if another page took it. */
  onOtherPage: (clientX: number, clientY: number) => boolean;
}) {
  const t = useT();
  const start = useRef<{ x: number; y: number; frame: Frame; resize: boolean } | null>(null);
  const [live, setLive] = useState<Frame | null>(null);
  const shown = live ?? frame;

  // A drag keeps going when the pointer leaves the frame, and the page must not scroll.
  const down = (event: PointerEvent<HTMLElement>, resize: boolean) => {
    if (event.button !== 0) return;
    event.stopPropagation();
    event.currentTarget.setPointerCapture(event.pointerId);
    start.current = { x: event.clientX, y: event.clientY, frame, resize };
  };
  const move = (event: PointerEvent<HTMLElement>) => {
    const from = start.current;
    if (!from) return;
    const dx = (event.clientX - from.x) / scale;
    const dy = (event.clientY - from.y) / scale;
    if (from.resize) {
      setLive(
        clampFrame(
          {
            ...from.frame,
            width: Math.min(from.frame.width + dx, size.width - from.frame.x),
            height: Math.min(from.frame.height + dy, size.height - from.frame.y),
          },
          size,
        ),
      );
    } else {
      // Unclamped while moving, so the frame can cross to the next page.
      setLive({ ...from.frame, x: from.frame.x + dx, y: from.frame.y + dy });
    }
  };
  const up = (event: PointerEvent<HTMLElement>) => {
    const from = start.current;
    start.current = null;
    if (!from || !live) return;
    setLive(null);
    const box = event.currentTarget.closest(".page")?.getBoundingClientRect();
    const outside = box && (event.clientY < box.top || event.clientY > box.bottom);
    if (!from.resize && outside && onOtherPage(event.clientX, event.clientY)) return;
    onChange(clampFrame(live, size));
  };
  const cancel = () => {
    start.current = null;
    setLive(null);
  };

  const key = (event: KeyboardEvent) => {
    const directions: Record<string, [number, number]> = {
      ArrowLeft: [-1, 0],
      ArrowRight: [1, 0],
      ArrowUp: [0, -1],
      ArrowDown: [0, 1],
    };
    const direction = directions[event.key];
    if (!direction) return;
    event.preventDefault();
    const amount = event.altKey ? 1 : 6;
    const [dx, dy] = [direction[0] * amount, direction[1] * amount];
    onChange(
      clampFrame(
        event.shiftKey
          ? { ...frame, width: frame.width + dx, height: frame.height + dy }
          : { ...frame, x: frame.x + dx, y: frame.y + dy },
        size,
      ),
    );
  };

  return (
    // biome-ignore lint/a11y/useSemanticElements: a draggable box has no native element
    <div
      className={`frame ${live ? "moving" : ""}`}
      style={{
        left: shown.x * scale,
        top: shown.y * scale,
        width: shown.width * scale,
        height: shown.height * scale,
      }}
      role="group"
      tabIndex={0}
      aria-label={t("box.label", { page: frame.page + 1 })}
      onPointerDown={(event) => down(event, false)}
      onPointerMove={move}
      onPointerUp={up}
      onPointerCancel={cancel}
      onKeyDown={key}
    >
      {preview && <img src={preview} alt="" draggable={false} />}
      <span
        className="handle"
        aria-hidden="true"
        title={t("box.resize")}
        onPointerDown={(event) => down(event, true)}
        onPointerMove={(event) => {
          event.stopPropagation();
          move(event);
        }}
        onPointerUp={(event) => {
          event.stopPropagation();
          up(event);
        }}
        onPointerCancel={cancel}
      />
    </div>
  );
}

/** Object URL for an SVG string, released when it changes. */
export function useSvgUrl(svg: string): string {
  const [url, setUrl] = useState("");
  useEffect(() => {
    if (!svg) {
      setUrl("");
      return;
    }
    const next = URL.createObjectURL(new Blob([svg], { type: "image/svg+xml" }));
    setUrl(next);
    return () => URL.revokeObjectURL(next);
  }, [svg]);
  return url;
}
