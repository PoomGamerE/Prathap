"""Sign PDFs with a key that never leaves a (virtual) security key.

Runs the real helper program in a terminal of its own, against a real server and the PC/SC
service, and types the PIN as a person would. Needs pcscd and vsmartcard-vpcd running.

    python e2e/yubikey.py path/to/prathap-key [output folder]
"""

from __future__ import annotations

import os
import pty
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import uvicorn

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "e2e")]

import base64  # noqa: E402

import httpx  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding  # noqa: E402
from virtual_piv import VirtualPiv  # noqa: E402

from prathap.config import Config  # noqa: E402
from prathap.web import create_app  # noqa: E402
from tests.pki import TestPki  # noqa: E402

SITE = "http://127.0.0.1:8010"
PIN = "123456"


class Terminal:
    """The helper in a pseudo terminal."""

    def __init__(self, program: str, *arguments: str):
        self.home = tempfile.mkdtemp()
        self.seen, self.read_from = "", 0
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ.update(XDG_CONFIG_HOME=self.home, HOME=self.home)
            os.execv(program, [program, *arguments])
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        while True:
            try:
                self.seen += os.read(self.fd, 4096).decode(errors="replace")
            except OSError:
                return

    def expect(self, text: str, seconds: float = 20) -> str:
        end = time.time() + seconds
        while time.time() < end:
            at = self.seen.find(text, self.read_from)
            if at >= 0:
                passage = self.seen[self.read_from : at + len(text)]
                self.read_from = at + len(text)
                return passage
            time.sleep(0.05)
        raise AssertionError(f"never saw {text!r} in:\n{self.seen[self.read_from:]}")

    def type(self, text: str) -> None:
        os.write(self.fd, text.encode() + b"\n")


def ok(what: str) -> None:
    print(f"  ok   {what}", flush=True)


def main() -> None:
    program = str(Path(sys.argv[1]).resolve())
    out = Path(sys.argv[2] if len(sys.argv) > 2 else tempfile.mkdtemp())
    out.mkdir(parents=True, exist_ok=True)
    pki = TestPki(Path(tempfile.mkdtemp()))
    (out / "root.pem").write_bytes(pki.root.public_bytes(Encoding.PEM))
    app = create_app(
        Config(
            data_dir=Path(tempfile.mkdtemp()),
            work_dir=Path(tempfile.mkdtemp()),
            static_dir=None,
            setup_token="first-run",
            secure_cookies=False,
            allowed_hosts=("127.0.0.1",),
        )
    )
    server = uvicorn.Server(uvicorn.Config(app, port=8010, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    time.sleep(1)
    web = httpx.Client(base_url=SITE, headers={"x-prathap": "1"}, timeout=60, trust_env=False)
    web.post("/api/setup", json={"token": "first-run", "password": "a long enough password"})
    for tsa in web.get("/api/tsa").json():
        web.delete(f"/api/tsa/{tsa['id']}")
    web.post("/api/tsa", json={"label": "Test", "url": pki.tsa_url})
    root = base64.b64encode(pki.root.public_bytes(Encoding.DER)).decode()
    web.post("/api/roots", json={"data": root})

    card = VirtualPiv({0x9C: (pki.signer_key, pki.signer), 0x9A: (pki.ec_key, pki.ec)})
    code = web.post("/api/devices/code").json()["code"]
    helper = Terminal(program, "-reader", "Virtual", "-server", SITE, "-code", code, "-lang", "en")
    helper.expect("Paired with")
    helper.expect("Ready.")
    saved = Path(helper.home, "prathap", "key.json")
    assert saved.stat().st_mode & 0o077 == 0
    ok("paired with a one-time code; the token file is readable by its owner only")
    keys = {k["slot"]: k for k in web.get("/api/credentials").json()}
    assert set(keys) == {"9c", "9a"} and all(k["online"] for k in keys.values())
    ok(f"found on the card: {keys['9c']['label']} (RSA, 9c), {keys['9a']['label']} (EC, 9a)")

    sample = (ROOT / "e2e" / "fixtures" / "contract.pdf").read_bytes()

    def start(slot: str, **options) -> tuple[str, str]:
        doc = web.post("/api/documents?name=contract.pdf", content=sample).json()["document"]["id"]
        body = {"key": {"id": keys[slot]["id"]}, "level": "lta", "reason": "Approved", **options}
        job = web.post(f"/api/documents/{doc}/sign", json=body).json()
        for _ in range(200):
            now = web.get(f"/api/jobs/{job['id']}").json()
            if now["stage"] == "waiting_for_key" and now["code"]:
                return job["id"], now["code"]
            time.sleep(0.05)
        raise AssertionError(now)

    def finish(job: str) -> dict:
        for _ in range(600):
            now = web.get(f"/api/jobs/{job}").json()
            if now["state"] != "running":
                return now
            time.sleep(0.05)
        raise AssertionError(now)

    for slot, options in (("9c", {}), ("9a", {"mode": "certify", "permission": 1, "digest": "sha384"})):
        job, shown = start(slot, **options)
        screen = helper.expect("PIN: ")
        assert shown in screen and "contract.pdf" in screen and "Approved" in screen
        helper.type(PIN)
        helper.expect("Signed")
        done = finish(job)
        assert done["state"] == "done", done
        verdict = done["result"]["report"]["signatures"][0]
        assert (verdict["verdict"], verdict["level"]) == ("valid", "lta"), verdict
        file = web.get(f"/api/documents/{done['result']['document']['id']}/file").content
        (out / f"yubikey-{slot}.pdf").write_bytes(file)
        ok(f"slot {slot}: same code {shown} on both screens, PIN typed, result {verdict['kind']} B-LTA valid")

    assert PIN not in helper.seen
    ok("the PIN never appears on the screen")

    job, _ = start("9c")
    helper.expect("PIN: ")
    helper.type("")
    helper.expect("Declined")
    assert finish(job)["error"]["code"] == "helper_declined"
    ok("empty PIN declines")

    job, _ = start("9c")
    helper.expect("PIN: ")
    helper.type("000000")
    helper.expect("locks: 2")
    helper.expect("PIN: ")
    helper.type("111111")
    helper.expect("Stopping here")
    assert finish(job)["error"]["code"] == "helper_pin"
    assert card.left == 1
    ok("two wrong PINs stop the helper before the third one locks the key")

    before = card.signatures
    from prathap.devices import Devices

    devices: Devices = app.state.services.devices
    device = web.get("/api/devices").json()[0]["id"]
    import asyncio

    forged = {
        "document": "contract.pdf\x1b[2J",
        "code": "0000-0000",
        "data": base64.b64encode(pki.inter.tbs_certificate_bytes).decode(),
        "digest": "sha256",
        "certificate": keys["9c"]["certificate"]["sha256"],
        "action": "sign",
        "reason": "",
    }

    @app.get("/test/forge")
    async def forge() -> dict:
        return await devices.sign(device, forged)

    app.router.routes.insert(0, app.router.routes.pop())
    answer = web.get("/test/forge").json()
    helper.expect("Refused")
    assert answer == {"error": "helper_refused"} and card.signatures == before
    ok("a server asking to sign a certificate instead of a PDF is refused without asking for a PIN")

    web.delete(f"/api/devices/{device}")
    helper.expect("disconnected this computer", 40)
    assert not saved.exists()
    ok("disconnecting on the site ends the helper and removes its token")
    if "-v" in sys.argv:
        print(re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", helper.seen))


if __name__ == "__main__":
    main()
    os._exit(0)
