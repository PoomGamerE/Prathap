# Testing

Every push runs all of this on GitHub Actions, see [ci.yml](../.github/workflows/ci.yml).

| What | How | Independent judge |
|---|---|---|
| Signing at every level, certification, locks, timestamps | Test certificate authority with real OCSP, CRL and TSA answers | OpenSSL, EU DSS 6.5 |
| Tampering: flipped bytes, added text, moved signatures, revoked keys | Files are forged, then checked | EU DSS 6.5 |
| Awkward files: Word-style, web-optimised, rotated, cropped, locked, damaged | Signed, verified, compared page by page | OpenSSL |
| PDF/A before and after signing | Converted and checked | veraPDF 1.28 |
| Hostile SVG, images, addresses, cookies, cross-site requests, sandbox | Attacks that must fail | – |
| The web client: draw, photo, vector, certify, lock, timestamp, check | Chromium, Firefox and WebKit on desktop, tablet and phone sizes | axe, WCAG 2.2 AA |
| The YubiKey helper | The real program in a terminal, PC/SC, a simulated PIV card | EU DSS 6.5 |
| `docker compose up -d` from nothing | x86-64 and ARM64, over HTTPS, with public timestamp providers | veraPDF |

## Run it yourself

```sh
# server
cd backend && uv sync && uv run pytest          # needs openssl and qpdf

# PDF/A tests also need Java and veraPDF
mvn -f tools/verapdf/pom.xml dependency:copy-dependencies -DoutputDirectory=/tmp/verapdf
PRATHAP_VERAPDF_DIR=/tmp/verapdf uv run pytest

# web client
cd frontend && npm ci && npm run build && npm test
cd e2e && npm ci && PYTHON=../backend/.venv/bin/python ./run.sh

# helper with a simulated card: needs pcscd and vsmartcard-vpcd
cd helper && go test ./... && go build -o bin/prathap-key .
backend/.venv/bin/python e2e/yubikey.py helper/bin/prathap-key out

# containers
docker compose up -d --build && python3 e2e/smoke.py --online
```

## Not tested

- A physical YubiKey, and the Windows program with a key plugged in.
- Adobe Reader and Acrobat.
- Physical phones and tablets; their screen sizes and browser engines are emulated.
