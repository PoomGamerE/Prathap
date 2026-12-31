import { memo, type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useT } from "../i18n";
import { Icon, Notice } from "../ui/controls";
import type { PDFDocumentProxy, PDFPageProxy } from "./pdf";

export interface PageSize {
  width: number;
  height: number;
}

const ZOOM = [0.5, 0.67, 0.8, 1, 1.25, 1.5, 2, 3];
const GAP = 16;

export function Viewer({
  pdf,
  pages,
  children,
  goTo,
}: {
  pdf: PDFDocumentProxy;
  pages: PDFPageProxy[];
  /** Drawn on top of a page, in a layer that is `scale` pixels per point. */
  children?: (page: number, size: PageSize, scale: number) => ReactNode;
  /** Scrolls here whenever the object changes; `y` is in points from the top of the page. */
  goTo?: { page: number; y: number } | null;
}) {
  const t = useT();
  const scroller = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [zoom, setZoom] = useState(1);
  const [current, setCurrent] = useState(0);

  const sizes = useMemo(
    () =>
      pages.map((page) => {
        const { width, height } = page.getViewport({ scale: 1 });
        return { width, height };
      }),
    [pages],
  );
  const widest = Math.max(...sizes.map((size) => size.width), 1);

  useEffect(() => {
    const element = scroller.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry && entry.contentRect.width > 0) setWidth(entry.contentRect.width);
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  // Fill the width on small screens; stop at a comfortable reading size on large ones.
  const padding = width < 700 ? 12 : 32;
  const base = width ? Math.min((width - 2 * padding) / widest, 1.35) : 0;
  const scale = base * zoom;

  const onScroll = () => {
    const element = scroller.current;
    if (!element) return;
    const middle = element.scrollTop + element.clientHeight / 2;
    let top = padding;
    for (let i = 0; i < sizes.length; i++) {
      top += (sizes[i]?.height ?? 0) * scale + GAP;
      if (middle < top || i === sizes.length - 1) {
        setCurrent(i);
        return;
      }
    }
  };

  const change = (next: number) => {
    const element = scroller.current;
    const share = element ? element.scrollTop / Math.max(element.scrollHeight, 1) : 0;
    setZoom(next);
    requestAnimationFrame(() => {
      if (element) element.scrollTop = share * element.scrollHeight;
    });
  };

  const ready = scale > 0;
  // biome-ignore lint/correctness/useExhaustiveDependencies: zooming must not scroll back
  useEffect(() => {
    const element = scroller.current;
    const page = element?.querySelector<HTMLElement>(`[data-page="${goTo?.page}"]`);
    if (!goTo || !element || !page) return;
    element.scrollTop = page.offsetTop + goTo.y * scale - element.clientHeight * 0.6;
  }, [goTo, ready]);

  const step = ZOOM.indexOf(zoom);
  return (
    <div className="viewer">
      {/* biome-ignore lint/a11y/noNoninteractiveTabindex: a scroll area needs keyboard focus */}
      <div className="pages" ref={scroller} onScroll={onScroll} tabIndex={0} role="region" aria-label={t("tab.document")}>
        {ready && (
          <div className="page-stack" style={{ padding: `${padding}px`, gap: `${GAP}px` }}>
            {pages.map((page, index) => {
              const size = sizes[index] as PageSize;
              return (
                <div
                  key={page.pageNumber}
                  className="page"
                  data-page={index}
                  style={{ width: size.width * scale, height: size.height * scale }}
                >
                  <PageCanvas
                    pdf={pdf}
                    page={page}
                    scale={scale}
                    label={t("view.page", { page: index + 1, total: pages.length })}
                  />
                  {children?.(index, size, scale)}
                </div>
              );
            })}
          </div>
        )}
      </div>
      <div className="view-bar">
        <span aria-live="polite">
          {t("view.page", { page: current + 1, total: pages.length })}
        </span>
        <span className="spacer" />
        <button
          type="button"
          className="icon"
          aria-label={t("view.zoomOut")}
          disabled={step <= 0}
          onClick={() => change(ZOOM[step - 1] ?? 1)}
        >
          <Icon name="minus" />
        </button>
        <button type="button" className="icon" aria-label={t("view.fit")} onClick={() => change(1)}>
          <Icon name="fit" />
        </button>
        <button
          type="button"
          className="icon"
          aria-label={t("view.zoomIn")}
          disabled={step >= ZOOM.length - 1}
          onClick={() => change(ZOOM[step + 1] ?? 1)}
        >
          <Icon name="plus" />
        </button>
      </div>
    </div>
  );
}

/** Safari on phones refuses canvases beyond about 16 million pixels. */
const MAX_PIXELS = 16_000_000;

const PageCanvas = memo(function PageCanvas({
  page,
  scale,
  label,
}: {
  pdf: PDFDocumentProxy;
  page: PDFPageProxy;
  scale: number;
  label: string;
}) {
  const t = useT();
  const holder = useRef<HTMLDivElement>(null);
  const [near, setNear] = useState(false);
  const [failed, setFailed] = useState(false);
  const [text, setText] = useState("");

  useEffect(() => {
    const element = holder.current;
    if (!element) return;
    const observer = new IntersectionObserver(
      ([entry]) => setNear(entry?.isIntersecting ?? false),
      { root: element.closest(".pages"), rootMargin: "800px 0px" },
    );
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const element = holder.current;
    if (!near || !element) return;
    const viewport = page.getViewport({ scale });
    const density = Math.min(
      Math.max(window.devicePixelRatio || 1, 1),
      3,
      Math.sqrt(MAX_PIXELS / (viewport.width * viewport.height)),
    );
    const canvas = document.createElement("canvas");
    canvas.width = Math.floor(viewport.width * density);
    canvas.height = Math.floor(viewport.height * density);
    const task = page.render({
      canvas,
      viewport,
      transform: density === 1 ? undefined : [density, 0, 0, density, 0, 0],
    } as Parameters<PDFPageProxy["render"]>[0]);
    task.promise.then(
      () => {
        setFailed(false);
        // Swap only once drawn, so zooming never flashes an empty page.
        element.replaceChildren(canvas);
      },
      (error: unknown) => {
        if (!(error instanceof Error) || error.name !== "RenderingCancelledException") {
          setFailed(true);
        }
      },
    );
    return () => task.cancel();
  }, [near, page, scale]);

  useEffect(() => {
    if (near) return;
    // Give memory back for pages far from view.
    const canvas = holder.current?.querySelector("canvas");
    if (canvas) {
      canvas.width = 0;
      canvas.remove();
    }
  }, [near]);

  useEffect(() => {
    if (!near || text) return;
    let alive = true;
    void page
      .getTextContent()
      .then((content) => {
        if (alive) {
          setText(content.items.map((item) => ("str" in item ? item.str : "")).join(" ").slice(0, 20_000));
        }
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, [near, page, text]);

  return (
    <>
      <div className="page-canvas" ref={holder} aria-hidden="true" />
      <p className="sr-only">
        {label}. {text}
      </p>
      {failed && <Notice tone="warn">{t("view.failed")}</Notice>}
    </>
  );
});
