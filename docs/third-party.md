# Third-party software

Prathap itself is MIT licensed. It uses these packages unmodified. All allow redistribution together with MIT code; exact versions are in `backend/uv.lock`, `frontend/package-lock.json`, `helper/go.sum` and `tools/verapdf/pom.xml`.

## Server

| Package | Licence |
|---|---|
| pyHanko, pyhanko-certvalidator, asn1crypto, oscrypto | MIT |
| pikepdf (with qpdf, Apache-2.0) | MPL-2.0 |
| pypdfium2 (with PDFium) | BSD-3-Clause, Apache-2.0 |
| veraPDF, run as a separate program | GPL-3.0+ or MPL-2.0+ |
| OpenJDK (Temurin) | GPL-2.0 with Classpath Exception |
| FastAPI, pydantic, argon2-cffi, pyotp, svgelements, fontTools | MIT |
| Starlette, uvicorn, segno, lxml | BSD |
| cryptography | Apache-2.0 or BSD-3-Clause |
| aiohttp, python-multipart, uharfbuzz, tzdata | Apache-2.0 |
| Pillow | MIT-CMU |
| defusedxml | PSF |
| certifi (Mozilla's certificate list) | MPL-2.0 |

## Web client

| Package | Licence |
|---|---|
| React, perfect-freehand | MIT |
| pdf.js | Apache-2.0 |

## Helper

| Package | Licence |
|---|---|
| piv-go | Apache-2.0 |
| PC/SC headers from pcsc-lite, for building | BSD-3-Clause |
| golang.org/x/term, golang.org/x/sys | BSD-3-Clause |

## Fonts

IBM Plex Sans Thai, Charm, Charmonman, Mali, Srisakdi and Thasadith, under the SIL Open Font License 1.1. The licence texts are in `backend/src/prathap/fonts`.

## Beside the app

Caddy (Apache-2.0) runs as its own container. EU DSS (LGPL-2.1) and Playwright (Apache-2.0) are used for tests only and are not part of the image.
