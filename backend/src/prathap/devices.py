"""Hand signature requests to a paired helper that holds a security key.

The helper always calls the server, never the other way round, so the computer with the key
needs no open port. The server only ever receives public certificates and signatures.
"""

from __future__ import annotations

import asyncio
import base64
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509

from . import certs
from .auth import Throttle, digest
from .db import Database
from .errors import AppError

PAIRING_SECONDS = 600
POLL_SECONDS = 25
SIGN_SECONDS = 180
#: No 0/O or 1/I/L, so a code can be read aloud and typed.
_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


@dataclass
class SignRequest:
    id: str
    payload: dict[str, Any]
    answer: asyncio.Future[dict[str, Any]]


@dataclass
class _Line:
    waiting: list[SignRequest] = field(default_factory=list)
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    online_until: float = 0


class Devices:
    def __init__(self, db: Database):
        self.db = db
        self.throttle = Throttle(free=5, base_seconds=60)
        self._pairing: tuple[str, float] | None = None
        self._lines: dict[str, _Line] = {}

    # --- pairing -----------------------------------------------------------------------

    def new_code(self) -> dict[str, Any]:
        code = "".join(secrets.choice(_ALPHABET) for _ in range(10))
        self._pairing = (digest(code), time.time() + PAIRING_SECONDS)
        return {"code": f"{code[:5]}-{code[5:]}", "expires_in": PAIRING_SECONDS}

    def pair(self, code: str, name: str, address: str) -> dict[str, str]:
        self.throttle.check("pair", f"pair:{address}")
        given = "".join(c for c in code.upper() if c.isalnum())
        pending = self._pairing
        if (
            pending is None
            or pending[1] < time.time()
            or not secrets.compare_digest(pending[0], digest(given))
        ):
            self.throttle.fail("pair", f"pair:{address}")
            raise AppError("pairing_code_wrong", status=403)
        self._pairing = None
        self.throttle.clear("pair", f"pair:{address}")
        device_id, token = secrets.token_urlsafe(12), secrets.token_urlsafe(32)
        now = time.time()
        self.db.run(
            "INSERT INTO device VALUES (?, ?, ?, ?, ?)",
            device_id,
            name.strip()[:80] or "helper",
            digest(token),
            now,
            now,
        )
        return {"device_id": device_id, "token": token}

    def authenticate(self, token: str) -> str:
        row = self.db.one("SELECT id FROM device WHERE token_hash = ?", digest(token))
        if row is None:
            raise AppError("device_unknown", status=401)
        return row["id"]

    def overview(self) -> list[dict[str, Any]]:
        return [
            {
                "id": r["id"],
                "name": r["name"],
                "created": r["created"],
                "seen": r["seen"],
                "online": self.online(r["id"]),
            }
            for r in self.db.all("SELECT * FROM device ORDER BY created")
        ]

    def remove(self, device_id: str) -> None:
        with self.db.transaction() as db:
            db.run("DELETE FROM credential WHERE device_id = ?", device_id)
            db.run("DELETE FROM device WHERE id = ?", device_id)
        line = self._lines.pop(device_id, None)
        for request in line.waiting if line else []:
            if not request.answer.done():
                request.answer.set_result({"error": "helper_offline"})

    def online(self, device_id: str) -> bool:
        line = self._lines.get(device_id)
        return bool(line and line.online_until > time.time())

    # --- certificates on the key -------------------------------------------------------

    def publish(self, device_id: str, items: list[dict[str, str]]) -> int:
        """Replace the certificates offered by a device, keeping ids that still exist."""
        leaves: list[tuple[str, x509.Certificate]] = []
        for item in items[:30]:
            found = certs.load_certificates(base64.b64decode(item["certificate"]))
            certs.check_key_supported(found[0].public_key())
            leaves.append((item["slot"][:4], found[0]))
        prints = {certs.fingerprint(c) for _, c in leaves}
        with self.db.transaction() as db:
            existing = {}
            for row in db.all("SELECT id, chain FROM credential WHERE device_id = ?", device_id):
                first = base64.b64decode(row["chain"].split(",")[0])
                mark = certs.fingerprint(x509.load_der_x509_certificate(first))
                if mark in prints:
                    existing[mark] = row["id"]
                else:
                    db.run("DELETE FROM credential WHERE id = ?", row["id"])
            for slot, leaf in leaves:
                if certs.fingerprint(leaf) in existing:
                    continue
                db.run(
                    "INSERT INTO credential VALUES (?, ?, 'device', ?, NULL, ?, ?, ?)",
                    secrets.token_urlsafe(12),
                    certs.common_name(leaf.subject),
                    base64.b64encode(certs.der(leaf)).decode(),
                    device_id,
                    slot,
                    time.time(),
                )
        return len(leaves)

    # --- signature requests ------------------------------------------------------------

    async def sign(self, device_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.online(device_id):
            return {"error": "helper_offline"}
        line = self._lines[device_id]
        request = SignRequest(
            secrets.token_urlsafe(18), payload, asyncio.get_running_loop().create_future()
        )
        line.waiting.append(request)
        line.changed.set()
        try:
            return await asyncio.wait_for(request.answer, SIGN_SECONDS)
        except TimeoutError:
            return {"error": "helper_timeout"}
        finally:
            if request in line.waiting:
                line.waiting.remove(request)

    async def next(self, device_id: str) -> dict[str, Any] | None:
        """Long poll: the oldest unanswered request, or None after a quiet spell."""
        line = self._lines.setdefault(device_id, _Line())
        line.online_until = time.time() + POLL_SECONDS + 10
        self.db.run("UPDATE device SET seen = ? WHERE id = ?", time.time(), device_id)
        if not line.waiting:
            line.changed.clear()
            try:
                await asyncio.wait_for(line.changed.wait(), POLL_SECONDS)
            except TimeoutError:
                line.online_until = time.time() + 10
                return None
        if not line.waiting:
            return None
        request = line.waiting[0]
        # Signing blocks the helper while the owner types a PIN, so it stays "online".
        line.online_until = time.time() + SIGN_SECONDS + 10
        return {"id": request.id, **request.payload}

    def answer(self, device_id: str, request_id: str, reply: dict[str, Any]) -> None:
        line = self._lines.get(device_id)
        request = next((r for r in line.waiting if r.id == request_id), None) if line else None
        if request is None or request.answer.done():
            raise AppError("sign_request_gone", status=404)
        assert line is not None
        line.waiting.remove(request)
        request.answer.set_result(reply)
