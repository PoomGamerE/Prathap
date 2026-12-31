"""Check a freshly started `docker compose up -d` from the outside, over HTTPS.

    python3 e2e/smoke.py            # what works without the internet
    python3 e2e/smoke.py --online   # and long-term signatures with the public providers
    python3 e2e/smoke.py --tunnel 8080   # the one-port mode, spoken to as Cloudflare Tunnel does

Only needs Python. Uses the containers' own log and certificate authority, no test hooks.
"""

from __future__ import annotations

import http.cookiejar
import json
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SITE = "https://localhost"
PASSWORD, PHRASE = "a long enough password", "unlock-my-key"


def compose(*words: str) -> str:
    return subprocess.run(
        ["docker", "compose", *words], check=True, capture_output=True, text=True, cwd=HERE.parent
    ).stdout


class Browser:
    def __init__(self, authority: str | None, site: str = SITE, headers: dict[str, str] | None = None):
        self.site, self.headers = site, headers or {}
        # Behind a tunnel this script stands in for the tunnel, so it carries secure cookies too.
        policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=("https", "http"))
        self.open = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=authority)),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(policy)),
        ).open

    def raw(self, method: str, path: str, body: bytes | None = None, kind: str = "application/json"):
        request = urllib.request.Request(self.site + path, body, {**self.headers}, method=method)
        request.add_header("X-Prathap", "1")
        request.add_header("Content-Type", kind)
        return self.open(request, timeout=200)

    def call(self, method: str, path: str, body: object = None):
        data = None if body is None else json.dumps(body).encode()
        try:
            return json.load(self.raw(method, "/api" + path, data))
        except urllib.error.HTTPError as error:
            raise SystemExit(f"FAILED {method} {path}: {error.read().decode()[:300]}") from error


def ok(what: str) -> None:
    print(f"  ok   {what}", flush=True)


def main() -> None:
    online = "--online" in sys.argv
    port = sys.argv[sys.argv.index("--tunnel") + 1] if "--tunnel" in sys.argv else ""
    out = Path(tempfile.mkdtemp())
    authority = out / "root.crt"

    def visitor(address: str) -> Browser:
        if not port:
            return Browser(str(authority))
        headers = {"Host": "sign.example.com", "Origin": "https://sign.example.com"}
        return Browser(None, f"http://127.0.0.1:{port}", {**headers, "Cf-Connecting-Ip": address})

    for _ in range(60):
        try:
            if not port:
                compose("cp", "caddy:/data/caddy/pki/authorities/local/root.crt", str(authority))
            page = visitor("198.51.100.1").raw("GET", "/")
            break
        except (subprocess.CalledProcessError, OSError):
            time.sleep(1)
    else:
        raise SystemExit("FAILED the site never answered")
    policy = page.headers["content-security-policy"]
    assert "script-src 'self'" in policy and "Server" not in page.headers
    ok(f"the page loads {f'on port {port}' if port else 'over HTTPS'} with a strict content policy")

    web = visitor("198.51.100.1")
    token = re.search(r"setup code: (\S+)", compose("logs", "--no-log-prefix", "app"))
    assert token, "no setup code in the log"
    web.call("POST", "/setup", {"token": token[1], "password": PASSWORD, "timezone": "Asia/Bangkok"})
    ok("set up with the code from the log")
    start = web.call("GET", "/start")
    assert start["pdfa"] and len(start["helper"]) == 2, start
    ok(f"PDF/A checker present; helpers: {', '.join(start['helper'])}")
    head = web.raw("GET", f"/api/devices/program/{start['helper'][0]}").read(4)
    assert head[:2] in (b"MZ", b"\x7fE")

    key = web.call("POST", "/credentials/self-signed", {"name": "Smoke Test", "passphrase": PHRASE})
    sample = (HERE / "fixtures" / "contract.pdf").read_bytes()
    place = {"page": 1, "rect": [300, 100, 540, 180]}
    look = {"layout": "text", "language": "th"}

    def upload() -> str:
        answer = web.raw("POST", "/api/documents?name=contract.pdf", sample, "application/pdf")
        return json.load(answer)["document"]["id"]

    def follow(job: dict) -> dict:
        while job["state"] == "running":
            time.sleep(0.2)
            job = web.call("GET", f"/jobs/{job['id']}")
        if job["state"] != "done":
            raise SystemExit(f"FAILED {job['error']}")
        return job["result"]

    def sign(name: str, **options) -> dict:
        body = {"key": {"id": key["id"], "passphrase": PHRASE}, "timezone": "Asia/Bangkok", **options}
        result = follow(web.call("POST", f"/documents/{upload()}/sign", body))
        report = result["report"]
        assert report["pages"]["same"], report
        verdict = report["signatures"][0]
        assert verdict["verdict"] == "valid", verdict
        document = web.raw("GET", f"/api/documents/{result['document']['id']}/file").read()
        (out / f"{name}.pdf").write_bytes(document)
        return report

    assert sign("visible", level="b", field=place, appearance=look)["bytes_kept"]
    ok("visible signature; every original byte kept")
    sign("locked", mode="certify", permission=1, level="b", lock={"open_password": "open-me"})
    ok("locked, then certified without a visible mark")
    report = sign("archive", mode="certify", level="b", pdfa="2b", field=place, appearance=look)
    assert report["pdfa"]["conforms"], report["pdfa"]
    ok("converted to PDF/A-2b, certified, and still PDF/A according to veraPDF")

    log = compose("exec", "-T", "app", "python", "-c", PROBE)
    assert "confined" in log, log
    ok(log.strip())

    if port:
        for _ in range(20):
            try:
                visitor("203.0.113.9").raw("POST", "/api/login", b'{"password": "wrong"}')
            except urllib.error.HTTPError as error:
                if error.code == 429:
                    break
        else:
            raise SystemExit("FAILED wrong passwords are never slowed down")
        login = json.dumps({"password": PASSWORD}).encode()
        assert visitor("198.51.100.2").raw("POST", "/api/login", login).status == 200
        ok("wrong passwords block the visitor who sent them, not everyone")

    if online:
        for tsa in web.call("GET", "/tsa"):
            test = web.call("POST", f"/tsa/{tsa['id']}/test")
            print(f"  {'ok  ' if test['status'] == 'trusted' else 'NOTE'} {tsa['label']}: "
                  f"{test['status']}, {test['elapsed_ms']} ms", flush=True)
        report = sign("lta", level="lta", field=place, appearance=look)
        assert report["signatures"][0]["level"] == "lta", report["signatures"][0]
        ok(f"long-term signature (B-LTA) with real time from {report['signatures'][0]['timestamp']['by']}")
        result = follow(web.call("POST", f"/documents/{upload()}/timestamp", {}))
        assert result["report"]["signatures"][0]["verdict"] == "valid"
        ok("timestamp only, no certificate")
    print(f"all good; signed files are in {out}")


#: Runs inside the container: the image must be able to confine its workers.
PROBE = """
import os
from pathlib import Path
from prathap.worker.sandbox import confine
assert os.getuid() == 10001
try:
    open('/opt/x', 'w')
    raise SystemExit('the system is writable')
except OSError:
    pass
confined = confine(Path('/work'), network=False)
try:
    os.listdir('/data')
    confined = False
except PermissionError:
    pass
print('not root, read-only system, workers', 'confined' if confined else 'NOT LOCKED DOWN')
"""


if __name__ == "__main__":
    main()
