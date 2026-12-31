// pdf.js loads character maps, fallback fonts, colour profiles and image decoders on
// demand. They are served from this site, so nothing is fetched from a CDN.
import { cpSync, mkdirSync, rmSync } from "node:fs";

const source = new URL("../node_modules/pdfjs-dist/", import.meta.url);
const target = new URL("../public/pdfjs/", import.meta.url);

rmSync(target, { recursive: true, force: true });
mkdirSync(target, { recursive: true });
for (const folder of ["cmaps", "standard_fonts", "wasm", "iccs"]) {
  cpSync(new URL(`${folder}/`, source), new URL(`${folder}/`, target), { recursive: true });
}
