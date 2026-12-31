"""A PIV smart card made of software, for testing the helper without a real YubiKey.

It connects to vpcd (package vsmartcard-vpcd), which makes it appear to PC/SC as a card in a
reader called "Virtual PCD". It implements the few commands needed to read certificates,
check a PIN and sign, following NIST SP 800-73-4 plus Yubico's version and metadata commands.
"""

from __future__ import annotations

import contextlib
import socket
import struct
import threading

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ATR = bytes.fromhex("3bfd1300008131fe158073c021c057597562694b657940")  # as a YubiKey 5 sends it
AID = bytes.fromhex("a000000308")
OBJECTS = {b"\x5f\xc1\x05": 0x9A, b"\x5f\xc1\x0a": 0x9C, b"\x5f\xc1\x0b": 0x9D, b"\x5f\xc1\x01": 0x9E}


def tlv(tag: int, value: bytes) -> bytes:
    raw = tag.to_bytes((tag.bit_length() + 7) // 8, "big")
    n = len(value)
    size = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else b"\x82" + struct.pack(">H", n)
    return raw + size + value


def parse(data: bytes) -> list[tuple[int, bytes]]:
    items, i = [], 0
    while i < len(data):
        tag, n, i = data[i], data[i + 1], i + 2
        if n & 0x80:
            count = n & 0x7F
            n, i = int.from_bytes(data[i : i + count], "big"), i + count
        items.append((tag, data[i : i + n]))
        i += n
    return items


class Refuse(Exception):
    def __init__(self, status: int):
        self.status = status


class VirtualPiv:
    def __init__(self, keys: dict[int, tuple], pin: str = "123456", port: int = 35963):
        self.keys, self.pin, self.left = keys, pin.encode().ljust(8, b"\xff"), 3
        self.verified, self.chain, self.more = False, b"", b""
        self.signatures = 0
        self.link = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.link.settimeout(None)
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.link.shutdown(socket.SHUT_RDWR)
        self.link.close()

    def _read(self, n: int) -> bytes:
        data = b""
        while len(data) < n:
            part = self.link.recv(n - len(data))
            if not part:
                raise ConnectionError
            data += part
        return data

    def _serve(self) -> None:
        with contextlib.suppress(OSError, ConnectionError):
            while True:
                message = self._read(struct.unpack(">H", self._read(2))[0])
                if len(message) == 1:
                    if message == b"\x04":
                        self._send(ATR)
                    else:  # power off, power on, reset
                        self.verified, self.chain, self.more = False, b"", b""
                    continue
                self._send(self._answer(message))

    def _send(self, data: bytes) -> None:
        self.link.sendall(struct.pack(">H", len(data)) + data)

    def _answer(self, apdu: bytes) -> bytes:
        cla, ins, p1, p2 = apdu[:4]
        body = b""
        if len(apdu) > 5:
            if apdu[4] == 0 and len(apdu) > 7:
                n = struct.unpack(">H", apdu[5:7])[0]
                body = apdu[7 : 7 + n]
            else:
                body = apdu[5 : 5 + apdu[4]]
        if cla & 0x10:
            self.chain += body
            return b"\x90\x00"
        body, self.chain = self.chain + body, b""
        try:
            if ins != 0xC0:
                self.more = self._command(ins, p1, p2, body)
            part, self.more = self.more[:256], self.more[256:]
            return part + (bytes([0x61, min(len(self.more), 255)]) if self.more else b"\x90\x00")
        except Refuse as refusal:
            return struct.pack(">H", refusal.status)

    def _command(self, ins: int, p1: int, p2: int, body: bytes) -> bytes:
        if ins == 0xA4:
            if not body.startswith(AID):
                raise Refuse(0x6A82)
            self.verified = False
            return tlv(0x61, tlv(0x4F, bytes.fromhex("0000100001 00")) + tlv(0x79, tlv(0x4F, AID)))
        if ins == 0xFD:
            return bytes([5, 4, 3])
        if ins == 0xF8:
            return bytes([0, 1, 2, 3])
        if ins == 0x20:
            return self._verify(p1, body)
        if ins == 0xCB:
            return self._object(parse(body)[0][1])
        if ins == 0xF7:
            return self._metadata(p2)
        if ins == 0x87:
            return self._sign(p1, p2, body)
        raise Refuse(0x6D00)

    def _verify(self, p1: int, body: bytes) -> bytes:
        if p1 == 0xFF:
            self.verified = False
            return b""
        if not body:
            if self.verified:
                return b""
            raise Refuse(0x63C0 + self.left)
        if self.left == 0:
            raise Refuse(0x6983)
        if body != self.pin:
            self.left -= 1
            self.verified = False
            raise Refuse(0x63C0 + self.left if self.left else 0x6983)
        self.left, self.verified = 3, True
        return b""

    def _object(self, name: bytes) -> bytes:
        slot = OBJECTS.get(name)
        if slot not in self.keys:
            raise Refuse(0x6A82)
        der = self.keys[slot][1].public_bytes(Encoding.DER)
        return tlv(0x53, tlv(0x70, der) + tlv(0x71, b"\x00") + tlv(0xFE, b""))

    def _algorithm(self, slot: int) -> int:
        key = self.keys[slot][0]
        if isinstance(key, rsa.RSAPrivateKey):
            return {2048: 0x07, 3072: 0x05, 4096: 0x16}[key.key_size]
        return {256: 0x11, 384: 0x14}[key.key_size]

    def _metadata(self, slot: int) -> bytes:
        if slot not in self.keys:
            raise Refuse(0x6A88)
        public = self.keys[slot][0].public_key()
        if isinstance(public, rsa.RSAPublicKey):
            n = public.public_numbers()
            shape = tlv(0x81, n.n.to_bytes(public.key_size // 8, "big")) + tlv(
                0x82, n.e.to_bytes(3, "big")
            )
        else:
            point = public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            shape = tlv(0x86, point)
        policy = bytes([3 if slot == 0x9C else 2, 1])  # PIN always for signing, never touch
        return (
            tlv(1, bytes([self._algorithm(slot)])) + tlv(2, policy) + tlv(3, b"\x02") + tlv(4, shape)
        )

    def _sign(self, algorithm: int, slot: int, body: bytes) -> bytes:
        if slot not in self.keys or algorithm != self._algorithm(slot):
            raise Refuse(0x6A80)
        if not self.verified:
            raise Refuse(0x6982)
        if slot == 0x9C:
            self.verified = False
        challenge = dict(parse(parse(body)[0][1]))[0x81]
        key = self.keys[slot][0]
        if isinstance(key, rsa.RSAPrivateKey):
            numbers, size = key.private_numbers(), key.key_size // 8
            if len(challenge) != size:
                raise Refuse(0x6A80)
            made = pow(int.from_bytes(challenge, "big"), numbers.d, numbers.public_numbers.n)
            signature = made.to_bytes(size, "big")
        else:
            from cryptography.hazmat.primitives import hashes

            digest = {32: hashes.SHA256(), 48: hashes.SHA384(), 64: hashes.SHA512()}[len(challenge)]
            signature = key.sign(challenge, ec.ECDSA(utils.Prehashed(digest)))
        self.signatures += 1
        return tlv(0x7C, tlv(0x82, signature))


Keys = dict[int, tuple[rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, x509.Certificate]]
