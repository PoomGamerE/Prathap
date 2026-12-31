"""Encryption of private keys and other secrets at rest.

A private key needs two things to open: the owner's passphrase, which is never stored, and
the server key, which lives outside the database. A stolen database or a stolen passphrase
alone is not enough.
"""

from __future__ import annotations

import os
import secrets
import struct
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import AppError

_MAGIC_PASSPHRASE, _MAGIC_SERVER = b"PK1", b"SV1"
_TIME, _MEMORY_KIB, _LANES = 3, 64 * 1024, 1
MIN_PASSPHRASE = 8


class Vault:
    def __init__(self, server_key: bytes):
        if len(server_key) != 32:
            raise ValueError("server key must be 32 bytes")
        self._server_key = server_key

    @staticmethod
    def open(path: Path) -> Vault:
        """Load the server key, creating it on first start."""
        try:
            return Vault(path.read_bytes())
        except FileNotFoundError:
            pass
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(secrets.token_bytes(32))
            handle.flush()
            os.fsync(handle.fileno())
        return Vault(path.read_bytes())

    def _derive(self, material: bytes, salt: bytes, info: bytes) -> bytes:
        return HKDF(hashes.SHA256(), 32, salt, info).derive(material + self._server_key)

    def seal_with_passphrase(self, data: bytes, passphrase: str, context: str) -> bytes:
        if len(passphrase) < MIN_PASSPHRASE:
            raise AppError("passphrase_short", minimum=MIN_PASSPHRASE)
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        header = _MAGIC_PASSPHRASE + struct.pack(">BI", _TIME, _MEMORY_KIB) + salt + nonce
        key = self._passphrase_key(passphrase, salt, _TIME, _MEMORY_KIB)
        return header + AESGCM(key).encrypt(nonce, data, header + context.encode())

    def open_with_passphrase(self, sealed: bytes, passphrase: str, context: str) -> bytes:
        if sealed[:3] != _MAGIC_PASSPHRASE:
            raise ValueError("unknown vault format")
        time_cost, memory = struct.unpack(">BI", sealed[3:8])
        salt, nonce, body = sealed[8:24], sealed[24:36], sealed[36:]
        key = self._passphrase_key(passphrase, salt, time_cost, memory)
        try:
            return AESGCM(key).decrypt(nonce, body, sealed[:36] + context.encode())
        except InvalidTag as exc:
            raise AppError("passphrase_wrong", status=403) from exc

    def _passphrase_key(self, passphrase: str, salt: bytes, time_cost: int, memory: int) -> bytes:
        stretched = hash_secret_raw(
            passphrase.encode(), salt, time_cost, memory, _LANES, 32, Type.ID
        )
        return self._derive(stretched, salt, b"prathap private key")

    def seal(self, data: bytes, context: str) -> bytes:
        """For values the server must read by itself, such as a timestamp account."""
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        header = _MAGIC_SERVER + salt + nonce
        key = self._derive(b"", salt, b"prathap server secret")
        return header + AESGCM(key).encrypt(nonce, data, header + context.encode())

    def open_sealed(self, sealed: bytes, context: str) -> bytes:
        if sealed[:3] != _MAGIC_SERVER:
            raise ValueError("unknown vault format")
        salt, nonce, body = sealed[3:19], sealed[19:31], sealed[31:]
        key = self._derive(b"", salt, b"prathap server secret")
        return AESGCM(key).decrypt(nonce, body, sealed[:31] + context.encode())
