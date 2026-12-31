import * as pdfjs from "pdfjs-dist/legacy/build/pdf.mjs";
import workerUrl from "pdfjs-dist/legacy/build/pdf.worker.mjs?url";
import type { PDFDocumentProxy, PDFPageProxy } from "pdfjs-dist";
import type { Frame } from "./options";

pdfjs.GlobalWorkerOptions.workerSrc = workerUrl;

export type { PDFDocumentProxy, PDFPageProxy };

export function openPdf(id: string, password: string) {
  return pdfjs.getDocument({
    url: `/api/documents/${id}/file`,
    ...(password ? { password } : {}),
    cMapUrl: "/pdfjs/cmaps/",
    cMapPacked: true,
    standardFontDataUrl: "/pdfjs/standard_fonts/",
    wasmUrl: "/pdfjs/wasm/",
    iccUrl: "/pdfjs/iccs/",
    disableRange: true,
    disableStream: true,
    disableAutoFetch: true,
  } as Parameters<typeof pdfjs.getDocument>[0]);
}

/** From what the reader sees to the page's own coordinates, rotation included. */
export function toPdfRect(page: PDFPageProxy, frame: Frame): number[] {
  const view = page.getViewport({ scale: 1 });
  const [x1, y1] = view.convertToPdfPoint(frame.x, frame.y) as [number, number];
  const [x2, y2] = view.convertToPdfPoint(frame.x + frame.width, frame.y + frame.height) as [
    number,
    number,
  ];
  return [Math.min(x1, x2), Math.min(y1, y2), Math.max(x1, x2), Math.max(y1, y2)];
}

export function toViewRect(page: PDFPageProxy, rect: number[]): Omit<Frame, "page"> {
  const view = page.getViewport({ scale: 1 });
  const [ax, ay, bx, by] = rect as [number, number, number, number];
  const [x1, y1] = view.convertToViewportPoint(ax, ay) as [number, number];
  const [x2, y2] = view.convertToViewportPoint(bx, by) as [number, number];
  return {
    x: Math.min(x1, x2),
    y: Math.min(y1, y2),
    width: Math.abs(x2 - x1),
    height: Math.abs(y2 - y1),
  };
}
