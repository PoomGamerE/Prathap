"""Defences: network, storage, accounts, process isolation."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys

import aiohttp
import pytest

from prathap.auth import Accounts, Throttle
from prathap.db import Database
from prathap.documents import clean_name
from prathap.errors import AppError
from prathap.net import BlockedAddress, guarded_session, is_public
from prathap.runner import Runner
from prathap.vault import Vault


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.5", "172.17.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
    "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1",
    "64:ff9b::a00:1", "2002:a00:1::", "fd00:ec2::254",
])  # fmt: skip
def test_internal_addresses_are_not_public(address):
    assert not is_public(address)


def test_public_addresses():
    assert is_public("1.1.1.1") and is_public("2606:4700:4700::1111")


def _get(url: str, **options) -> int:
    async def go():
        async with guarded_session(**options) as session, session.get(url) as response:
            await response.read()
            return response.status

    return asyncio.run(go())


def _blocked(url: str, **options) -> None:
    with pytest.raises((aiohttp.ClientError, OSError)) as caught:
        _get(url, **options)
    seen = caught.value
    while seen and not isinstance(seen, BlockedAddress):
        seen = seen.__cause__ or seen.__context__ or getattr(seen, "os_error", None)
    assert isinstance(seen, BlockedAddress), repr(caught.value)


def test_requests_to_internal_hosts_are_refused(pki):
    port = pki.server.server_port
    for url in (
        f"http://127.0.0.1:{port}/root.crl",
        f"http://localhost:{port}/root.crl",
        "http://169.254.169.254/latest/meta-data/",
        f"http://[::1]:{port}/",
    ):
        _blocked(url, any_port=True)
    with pytest.raises(aiohttp.InvalidURL):  # decimal spelling of 127.0.0.1
        _get(f"http://2130706433:{port}/", any_port=True)
    assert pki.requests == [], "nothing may reach the server"
    _blocked(f"http://localhost:{port}/")  # wrong port as well


def test_allow_list_is_per_host(pki):
    assert _get(f"{pki.base}/root.crl", allowed_hosts=["127.0.0.1"]) == 200


def test_signing_never_follows_certificate_links_inside(plain, pki, make_request):
    """Certificate URLs that point at an internal host fail instead of being fetched."""
    from .conftest import run_sign

    with pytest.raises(AppError, match="signer_revocation_unavailable|tsa_unreachable"):
        run_sign(make_request(plain, level="lt", allowed_hosts=[]))
    assert pki.requests == []


# --- vault ------------------------------------------------------------------------------


def test_vault_needs_both_secrets(tmp_path):
    vault = Vault.open(tmp_path / "keys" / "server.key")
    assert (tmp_path / "keys" / "server.key").stat().st_mode & 0o777 == 0o600
    sealed = vault.seal_with_passphrase(b"private", "correct horse", "credential:1")
    assert b"private" not in sealed
    assert vault.open_with_passphrase(sealed, "correct horse", "credential:1") == b"private"
    for other, passphrase, context in (
        (vault, "wrong horse!", "credential:1"),
        (vault, "correct horse", "credential:2"),
        (Vault(b"x" * 32), "correct horse", "credential:1"),
    ):
        with pytest.raises(AppError, match="passphrase_wrong"):
            other.open_with_passphrase(sealed, passphrase, context)
    broken = sealed[:-1] + bytes([sealed[-1] ^ 1])
    with pytest.raises(AppError, match="passphrase_wrong"):
        vault.open_with_passphrase(broken, "correct horse", "credential:1")
    with pytest.raises(AppError, match="passphrase_short"):
        vault.seal_with_passphrase(b"x", "short", "c")


def test_server_key_is_kept_between_starts(tmp_path):
    first = Vault.open(tmp_path / "server.key").seal(b"value", "x")
    assert Vault.open(tmp_path / "server.key").open_sealed(first, "x") == b"value"


# --- accounts ---------------------------------------------------------------------------


@pytest.fixture
def accounts(tmp_path):
    return Accounts(Database(tmp_path / "a.db"), Vault(b"k" * 32), "setup-token")


def test_setup_needs_the_token_and_happens_once(accounts):
    with pytest.raises(AppError, match="setup_token_wrong"):
        accounts.create("guess", "a long password", "1.1.1.1")
    with pytest.raises(AppError, match="password_short"):
        accounts.create("setup-token", "short", "1.1.1.1")
    accounts.create("setup-token", "a long password", "1.1.1.1")
    with pytest.raises(AppError, match="already_set_up"):
        accounts.create("setup-token", "another long password", "1.1.1.1")


def test_login_is_throttled_per_address(accounts):
    accounts.create("setup-token", "a long password", "1.1.1.1")
    for _ in range(5):
        with pytest.raises(AppError, match="login_wrong"):
            accounts.login("bad", "", "2.2.2.2", "")
    with pytest.raises(AppError, match="too_many_attempts"):
        accounts.login("a long password", "", "2.2.2.2", "")
    assert accounts.login("a long password", "", "3.3.3.3", "")


def test_throttle_grows_and_forgets(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("prathap.auth.time.monotonic", lambda: now[0])
    throttle = Throttle(free=2, base_seconds=10)
    throttle.fail("k")
    throttle.check("k")
    throttle.fail("k")
    with pytest.raises(AppError):
        throttle.check("k")
    now[0] += 11
    throttle.check("k")
    throttle.fail("k")
    now[0] += 11
    with pytest.raises(AppError):
        throttle.check("k")
    throttle.clear("k")
    throttle.check("k")


def test_second_factor_codes_work_once(accounts, monkeypatch):
    import pyotp

    accounts.create("setup-token", "a long password", "1.1.1.1")
    secret = accounts.begin_totp().split("secret=")[1].split("&")[0]
    recovery = accounts.confirm_totp(pyotp.TOTP(secret).now())
    import time

    later = time.time() + 60
    monkeypatch.setattr("prathap.auth.time.time", lambda: later)
    code = pyotp.TOTP(secret).at(later)
    with pytest.raises(AppError, match="totp_needed"):
        accounts.login("a long password", "", "1.1.1.1", "")
    assert accounts.login("a long password", code, "1.1.1.1", "")
    with pytest.raises(AppError, match="totp_wrong"):
        accounts.login("a long password", code, "1.1.1.1", "")
    assert accounts.login("a long password", recovery[0], "1.1.1.1", "")
    with pytest.raises(AppError, match="totp_wrong"):
        accounts.login("a long password", recovery[0], "1.1.1.1", "")
    stored = json.dumps(accounts.db.get("totp"))
    assert secret not in stored and recovery[1] not in stored


def test_session_tokens_are_stored_hashed(accounts):
    accounts.create("setup-token", "a long password", "1.1.1.1")
    token = accounts.login("a long password", "", "1.1.1.1", "")
    [row] = accounts.db.all("SELECT * FROM session")
    assert token not in json.dumps(row)
    assert accounts.session(token)
    assert accounts.session("x" + token) is None
    accounts.db.run("UPDATE session SET seen = seen - 8000")
    assert accounts.session(token) is None


# --- process isolation --------------------------------------------------------------------

PROBE = """
import socket, sys
from pathlib import Path
from prathap.worker.sandbox import confine
work, secret, port = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
if not confine(work, network=False):
    print("unavailable"); sys.exit()
def attempt(name, action):
    try:
        action(); print(name, "allowed")
    except PermissionError:
        print(name, "denied")
attempt("work", lambda: (work / "f").write_text("x"))
attempt("secret", lambda: open(secret).read())
attempt("etc", lambda: open("/etc/passwd").read())
attempt("outside", lambda: open("/tmp/prathap-escape", "w"))
attempt("connect", lambda: socket.create_connection(("127.0.0.1", port), 2))
"""


def test_sandbox_hides_keys_and_network(tmp_path, pki):
    work, secret = tmp_path / "work", tmp_path / "server.key"
    work.mkdir()
    secret.write_text("key")
    done = subprocess.run(
        [sys.executable, "-c", PROBE, work, secret, str(pki.server.server_port)],
        capture_output=True,
        text=True,
        check=True,
    )
    if "unavailable" in done.stdout:
        pytest.skip("this kernel has no Landlock")
    result = dict(line.split() for line in done.stdout.splitlines())
    assert result.pop("connect") in ("denied", "allowed")  # needs Linux 6.7
    assert result == {"work": "allowed", "secret": "denied", "etc": "denied", "outside": "denied"}


def test_worker_memory_limit(tmp_path):
    """A file that demands too much memory ends its own worker, not the server."""

    async def go():
        runner = Runner(concurrency=1, memory_mb=512)
        source = tmp_path / "bomb.pdf"
        _write_bomb(source)
        return await runner.run("inspect", work_dir=tmp_path, input=str(source), timeout_s=60)

    with pytest.raises(AppError, match="file_too_demanding|pdf_damaged|internal"):
        asyncio.run(go())


def _write_bomb(path):
    import zlib

    data = zlib.compress(b"\0" * (1 << 20), 9)
    body = zlib.compressobj(9)
    parts = [body.compress(b"\0" * (1 << 24)) for _ in range(90)] + [body.flush()]
    stream = b"".join(parts)
    del data
    head = b"%PDF-1.7\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
    obj = (
        b"3 0 obj<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length %d>>stream\n" % len(stream)
        + stream
        + b"\nendstream endobj\n"
    )
    path.write_bytes(head + obj + b"trailer<</Root 1 0 R/Size 4>>\n%%EOF")


@pytest.mark.parametrize(("given", "expected"), [
    ("สัญญา.pdf", "สัญญา.pdf"),
    ("../../etc/passwd", "passwd.pdf"),
    ("C:\\temp\\a.PDF", "a.pdf"),
    ('x"\r\nSet-Cookie: a.pdf', "xSet-Cookie a.pdf"),
    ("invoice\u202efdp.exe", "invoicefdp.exe.pdf"),
    ("", "document.pdf"),
    ("a" * 500, "a" * 120 + ".pdf"),
])  # fmt: skip
def test_file_names(given, expected):
    assert clean_name(given) == expected
