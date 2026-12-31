"""Owner account, sessions and rate limits."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import defaultdict
from dataclasses import dataclass, field

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from .db import Database
from .errors import AppError
from .vault import Vault

MIN_PASSWORD = 12
SESSION_LIFETIME = 12 * 3600
SESSION_IDLE = 2 * 3600
_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=1)
#: Verified when no account exists, so timing does not reveal that.
_DUMMY = _hasher.hash(secrets.token_urlsafe(16))


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Throttle:
    """Counts failures per key and locks for a time that grows with each further failure."""

    free: int = 5
    base_seconds: float = 30
    longest: float = 3600
    _failures: dict[str, tuple[int, float]] = field(
        default_factory=lambda: defaultdict(lambda: (0, 0.0))
    )

    def check(self, *keys: str) -> None:
        now = time.monotonic()
        wait = max((self._failures[k][1] - now for k in keys if k in self._failures), default=0)
        if wait > 0:
            raise AppError("too_many_attempts", status=429, seconds=int(wait) + 1)

    def fail(self, *keys: str) -> None:
        now = time.monotonic()
        for key in keys:
            count = self._failures[key][0] + 1
            delay = 0.0
            if count >= self.free:
                delay = min(self.longest, self.base_seconds * 2 ** (count - self.free))
            self._failures[key] = (count, now + delay)
        if len(self._failures) > 10_000:
            stale = [k for k, (_, until) in self._failures.items() if until < now - 3600]
            for key in stale:
                del self._failures[key]

    def clear(self, *keys: str) -> None:
        for key in keys:
            self._failures.pop(key, None)


class Accounts:
    def __init__(self, db: Database, vault: Vault, setup_token: str = ""):
        self.db, self.vault = db, vault
        self.throttle = Throttle()
        self._setup_token = setup_token or secrets.token_urlsafe(18)
        self._pending_totp: str | None = None

    # --- first run ---------------------------------------------------------------------

    @property
    def exists(self) -> bool:
        return self.db.get("password") is not None

    @property
    def setup_token(self) -> str:
        return self._setup_token

    def create(self, token: str, password: str, address: str) -> None:
        if self.exists:
            raise AppError("already_set_up", status=409)
        self.throttle.check(f"setup:{address}", "setup")
        if not hmac.compare_digest(token.strip().encode(), self._setup_token.encode()):
            self.throttle.fail(f"setup:{address}", "setup")
            raise AppError("setup_token_wrong", status=403)
        self.set_password(password)

    def set_password(self, password: str) -> None:
        if len(password) < MIN_PASSWORD:
            raise AppError("password_short", minimum=MIN_PASSWORD)
        if len(password) > 1024:
            raise AppError("password_long")
        self.db.put("password", _hasher.hash(password))

    # --- signing in --------------------------------------------------------------------

    def _password_matches(self, password: str) -> bool:
        stored = self.db.get("password") or _DUMMY
        try:
            _hasher.verify(stored, password[:1024])
        except (VerifyMismatchError, InvalidHashError):
            return False
        if stored is not _DUMMY and _hasher.check_needs_rehash(stored):
            self.db.put("password", _hasher.hash(password))
        return stored is not _DUMMY

    def confirm_password(self, password: str, address: str) -> None:
        key = f"login:{address}"
        self.throttle.check(key)
        if not self._password_matches(password):
            self.throttle.fail(key)
            raise AppError("login_wrong", status=403)
        self.throttle.clear(key)

    def login(self, password: str, code: str, address: str, agent: str) -> str:
        self.confirm_password(password, address)
        if self.totp_enabled:
            if not code:
                raise AppError("totp_needed", status=401)
            self.throttle.check(f"totp:{address}", "totp")
            if not self._check_second_factor(code):
                self.throttle.fail(f"totp:{address}", "totp")
                raise AppError("totp_wrong", status=403)
            self.throttle.clear(f"totp:{address}", "totp")
        token = secrets.token_urlsafe(32)
        now = time.time()
        self.db.run(
            "DELETE FROM session WHERE created < ? OR seen < ?",
            now - SESSION_LIFETIME,
            now - SESSION_IDLE,
        )
        self.db.run(
            "INSERT INTO session VALUES (?, ?, ?, ?, ?)",
            digest(token),
            now,
            now,
            address,
            agent[:200],
        )
        return token

    def session(self, token: str | None) -> dict | None:
        if not token:
            return None
        row = self.db.one("SELECT * FROM session WHERE token_hash = ?", digest(token))
        now = time.time()
        if (
            row is None
            or now - row["created"] > SESSION_LIFETIME
            or now - row["seen"] > SESSION_IDLE
        ):
            return None
        if now - row["seen"] > 60:
            self.db.run("UPDATE session SET seen = ? WHERE token_hash = ?", now, row["token_hash"])
        return row

    def logout(self, token_hash: str) -> None:
        self.db.run("DELETE FROM session WHERE token_hash = ?", token_hash)

    def logout_others(self, token_hash: str) -> None:
        self.db.run("DELETE FROM session WHERE token_hash <> ?", token_hash)

    # --- second factor -----------------------------------------------------------------

    @property
    def totp_enabled(self) -> bool:
        return self.db.get("totp") is not None

    def begin_totp(self) -> str:
        self._pending_totp = pyotp.random_base32()
        return pyotp.TOTP(self._pending_totp).provisioning_uri("owner", issuer_name="Prathap")

    def confirm_totp(self, code: str) -> list[str]:
        if self._pending_totp is None or not pyotp.TOTP(self._pending_totp).verify(
            code.replace(" ", ""), valid_window=1
        ):
            raise AppError("totp_wrong", status=403)
        recovery = [
            f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}"
            for _ in range(8)
        ]
        self.db.put(
            "totp",
            {
                "secret": self.vault.seal(self._pending_totp.encode(), "totp").hex(),
                "recovery": [digest(c) for c in recovery],
                "last_step": int(time.time()) // 30,
            },
        )
        self._pending_totp = None
        return recovery

    def disable_totp(self) -> None:
        self.db.run("DELETE FROM setting WHERE key = 'totp'")

    def _check_second_factor(self, code: str) -> bool:
        state = self.db.get("totp")
        code = code.strip().lower().replace(" ", "")
        if digest(code) in state["recovery"]:
            state["recovery"].remove(digest(code))
            self.db.put("totp", state)
            return True
        totp = pyotp.TOTP(self.vault.open_sealed(bytes.fromhex(state["secret"]), "totp").decode())
        step = int(time.time()) // 30
        for candidate in (step - 1, step, step + 1):
            # A code works once: each accepted time step retires itself and older ones.
            if candidate > state["last_step"] and hmac.compare_digest(
                totp.at(candidate * 30), code
            ):
                state["last_step"] = candidate
                self.db.put("totp", state)
                return True
        return False
