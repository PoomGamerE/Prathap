/**
 * Lift ink off a photographed or scanned sheet: pixels close to the local paper colour
 * become transparent and the rest keep their colour. Paper brightness is estimated per
 * block, so a shadow across the photo does not turn into a grey patch.
 */
export function liftInk(pixels: Uint8ClampedArray, width: number, height: number): void {
  const step = Math.max(8, Math.round(Math.max(width, height) / 24));
  const columns = Math.ceil(width / step);
  const rows = Math.ceil(height / step);
  const paper = new Float32Array(columns * rows);
  const light = (i: number) =>
    0.299 * (pixels[i] ?? 0) + 0.587 * (pixels[i + 1] ?? 0) + 0.114 * (pixels[i + 2] ?? 0);

  for (let row = 0; row < rows; row++) {
    for (let column = 0; column < columns; column++) {
      const histogram = new Uint32Array(256);
      let count = 0;
      for (let y = row * step; y < Math.min(height, (row + 1) * step); y++) {
        for (let x = column * step; x < Math.min(width, (column + 1) * step); x++) {
          const bin = Math.round(light((y * width + x) * 4));
          histogram[bin] = (histogram[bin] ?? 0) + 1;
          count++;
        }
      }
      let rest = count * 0.25;
      let value = 255;
      while (value > 0 && rest > (histogram[value] ?? 0)) rest -= histogram[value--] ?? 0;
      paper[row * columns + column] = value;
    }
  }
  // A block full of ink has no paper in it; its neighbours do.
  const smooth = paper.map((_, i) => {
    const row = Math.floor(i / columns);
    const column = i % columns;
    let best = 0;
    for (let dy = -1; dy <= 1; dy++) {
      for (let dx = -1; dx <= 1; dx++) {
        const r = row + dy;
        const c = column + dx;
        if (r >= 0 && r < rows && c >= 0 && c < columns) {
          best = Math.max(best, paper[r * columns + c] ?? 0);
        }
      }
    }
    return best;
  });

  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const i = (y * width + x) * 4;
      const fx = Math.min(Math.max((x + 0.5) / step - 0.5, 0), columns - 1);
      const fy = Math.min(Math.max((y + 0.5) / step - 0.5, 0), rows - 1);
      const [x0, y0] = [Math.floor(fx), Math.floor(fy)];
      const [x1, y1] = [Math.min(x0 + 1, columns - 1), Math.min(y0 + 1, rows - 1)];
      const at = (r: number, c: number) => smooth[r * columns + c] ?? 255;
      const top = at(y0, x0) + (at(y0, x1) - at(y0, x0)) * (fx - x0);
      const bottom = at(y1, x0) + (at(y1, x1) - at(y1, x0)) * (fx - x0);
      const local = Math.max(top + (bottom - top) * (fy - y0), 1);
      const darkness = (local - light(i)) / local;
      const cover = Math.min(Math.max((darkness - 0.14) / 0.26, 0), 1);
      pixels[i + 3] = Math.round((pixels[i + 3] ?? 255) * cover);
    }
  }
}

/** The part of the picture that is not see-through, with a little air around it. */
export function inkBounds(pixels: Uint8ClampedArray, width: number, height: number) {
  let [left, top, right, bottom] = [width, height, -1, -1];
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      if ((pixels[(y * width + x) * 4 + 3] ?? 0) < 60) continue;
      left = Math.min(left, x);
      right = Math.max(right, x);
      top = Math.min(top, y);
      bottom = Math.max(bottom, y);
    }
  }
  if (right < 0) return { x: 0, y: 0, width, height };
  const air = 4;
  const x = Math.max(0, left - air);
  const y = Math.max(0, top - air);
  return {
    x,
    y,
    width: Math.min(width, right + air + 1) - x,
    height: Math.min(height, bottom + air + 1) - y,
  };
}

export async function withoutPaper(file: Blob): Promise<Blob> {
  const bitmap = await createImageBitmap(file);
  const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(bitmap.width * scale));
  canvas.height = Math.max(1, Math.round(bitmap.height * scale));
  const context = canvas.getContext("2d", { willReadFrequently: true });
  if (!context) throw new Error("no canvas");
  context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  bitmap.close();
  const image = context.getImageData(0, 0, canvas.width, canvas.height);
  liftInk(image.data, canvas.width, canvas.height);
  const ink = inkBounds(image.data, canvas.width, canvas.height);
  canvas.width = ink.width;
  canvas.height = ink.height;
  context.putImageData(image, -ink.x, -ink.y);
  return new Promise((resolve, reject) =>
    canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error("no image"))), "image/png"),
  );
}
