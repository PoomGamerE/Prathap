"""Outgoing HTTP with protection against server-side request forgery.

Certificates carry URLs (OCSP, CRL, issuer certificates) chosen by whoever made them, so a
hostile document could try to make the server call internal addresses. Every address is
checked at the moment of connecting, after DNS resolution, and for each redirect.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
from collections.abc import Iterable
from typing import Any

import aiohttp
import certifi
from aiohttp.abc import AbstractResolver, ResolveResult

MAX_RESPONSE_BYTES = 40 * 1024 * 1024  # large public CAs publish CRLs of tens of megabytes


class BlockedAddress(OSError):
    """The destination is not a public internet address."""


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96"):
            return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


class GuardedResolver(AbstractResolver):
    def __init__(self, allowed_hosts: Iterable[str] = ()):
        self._inner = aiohttp.ThreadedResolver()
        self._allowed = {h.lower() for h in allowed_hosts}

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_UNSPEC
    ) -> list[ResolveResult]:
        results = await self._inner.resolve(host, port, family)
        if host.lower() in self._allowed:
            return results
        public = [r for r in results if is_public(r["host"])]
        if not public:
            raise BlockedAddress(f"{host} does not resolve to a public address")
        return public

    async def close(self) -> None:
        await self._inner.close()


class GuardedConnector(aiohttp.TCPConnector):
    """TCPConnector skips the resolver for literal IPs, so those are checked here."""

    def __init__(self, allowed_hosts: Iterable[str], ports: set[int] | None, **kwargs: Any):
        self._allowed_hosts = {h.lower() for h in allowed_hosts}
        self._ports = ports
        super().__init__(resolver=GuardedResolver(self._allowed_hosts), **kwargs)

    async def _resolve_host(self, host: str, port: int, traces=None):  # type: ignore[override]
        if host.lower() not in self._allowed_hosts:
            if self._ports is not None and port not in self._ports:
                raise BlockedAddress(f"port {port} is not allowed")
            try:
                literal = is_public(host)
            except ValueError:
                literal = True
            if not literal:
                raise BlockedAddress(f"{host} is not a public address")
        return await super()._resolve_host(host, port, traces)


class LimitedResponse(aiohttp.ClientResponse):
    async def read(self) -> bytes:
        if self._body is None:
            chunks: list[bytes] = []
            total = 0
            async for chunk in self.content.iter_chunked(65536):
                total += len(chunk)
                if total > MAX_RESPONSE_BYTES:
                    self.close()
                    raise aiohttp.ClientPayloadError("response too large")
                chunks.append(chunk)
            self._body = b"".join(chunks)
        return self._body


def guarded_session(
    allowed_hosts: Iterable[str] = (), *, any_port: bool = False
) -> aiohttp.ClientSession:
    context = ssl.create_default_context(cafile=certifi.where())
    connector = GuardedConnector(
        allowed_hosts, None if any_port else {80, 443}, ssl=context, limit=8
    )
    return aiohttp.ClientSession(
        connector=connector,
        response_class=LimitedResponse,
        trust_env=False,
        max_line_size=8190,
        timeout=aiohttp.ClientTimeout(total=30, connect=10),
    )
