"""The HTTP interface from first start to a signed download."""

from __future__ import annotations

import base64
import threading
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from fastapi.testclient import TestClient

from prathap.config import Config
from prathap.web import create_app

from .conftest import b64, der, run_verify

PASSWORD = "a long enough password"
PHRASE = "unlock-my-key"
API = {"x-prathap": "1"}


@pytest.fixture
def config(tmp_path, pki):
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<!doctype html><title>Prathap</title>")
    (static / "assets" / "app-123.js").write_text("1")
    helpers = tmp_path / "helpers"
    helpers.mkdir()
    (helpers / "prathap-key-linux-amd64").write_bytes(b"elf")
    return Config(
        data_dir=tmp_path / "data",
        work_dir=tmp_path / "work",
        static_dir=static,
        helper_dir=helpers,
        max_upload_mb=2,
        setup_token="first-run",
        allowed_hosts=("127.0.0.1",),
    )


@pytest.fixture
def anonymous(config):
    with TestClient(create_app(config), base_url="https://sign.example", headers=API) as client:
        yield client


@pytest.fixture
def client(anonymous, pki):
    done = anonymous.post("/api/setup", json={"token": "first-run", "password": PASSWORD})
    assert done.status_code == 200
    for tsa in anonymous.get("/api/tsa").json():
        anonymous.delete(f"/api/tsa/{tsa['id']}")
    anonymous.post("/api/tsa", json={"label": "Test", "url": pki.tsa_url})
    anonymous.post("/api/roots", json={"data": der(pki.root)})
    return anonymous


@pytest.fixture
def key_id(client, pki):
    made = client.post(
        "/api/credentials/p12",
        json={"data": b64(pki.p12()), "password": "test-pass", "passphrase": PHRASE},
    )
    assert made.status_code == 200, made.text
    return made.json()["id"]


def upload(client, path, name="สัญญา.pdf"):
    made = client.post("/api/documents", params={"name": name}, content=path.read_bytes())
    assert made.status_code == 200, made.text
    return made.json()


def finish(client, started) -> dict:
    assert started.status_code == 200, started.text
    job = started.json()
    for _ in range(600):
        if job["state"] != "running":
            return job
        time.sleep(0.05)
        job = client.get(f"/api/jobs/{job['id']}").json()
    raise AssertionError(job)


def fetch(client, doc_id, target):
    got = client.get(f"/api/documents/{doc_id}/file", params={"download": True})
    assert got.status_code == 200
    target.write_bytes(got.content)
    return got


# --- access -----------------------------------------------------------------------------


def test_everything_private_needs_a_session(client, config):
    fresh = TestClient(client.app, base_url="https://sign.example", headers=API)
    public = {"/api/start", "/api/setup", "/api/login", "/api/helper/pair", "/healthz"}
    checked = 0
    for route in client.app.routes:
        path = getattr(route, "path", "")
        if not path.startswith("/api/") or path in public or path == "/api/{path:path}":
            continue
        for method in route.methods - {"HEAD"}:
            answer = fresh.request(method, path.replace("{", "").replace("}", ""), json={})
            assert answer.status_code == 401, (method, path, answer.status_code)
            checked += 1
    assert checked >= 35


def test_cross_site_requests_are_refused(client):
    for headers in ({"x-prathap": ""}, {"origin": "https://evil.example"}):
        answer = client.post("/api/roots", json={"data": "x"}, headers=headers)
        assert (answer.status_code, answer.json()["code"]) == (403, "cross_site")
    assert (
        client.post(
            "/api/tsa",
            json={"label": "a", "url": "https://a.example"},
            headers={"origin": "https://sign.example"},
        ).status_code
        == 200
    )


def test_cookie_and_headers(anonymous):
    done = anonymous.post("/api/setup", json={"token": "first-run", "password": PASSWORD})
    cookie = done.headers["set-cookie"].lower()
    assert cookie.startswith("__host-prathap=")
    for flag in ("httponly", "secure", "samesite=strict", "path=/"):
        assert flag in cookie
    page = anonymous.get("/")
    assert "script-src 'self' 'wasm-unsafe-eval'" in page.headers["content-security-policy"]
    assert "unsafe-inline" not in page.headers["content-security-policy"]
    assert page.headers["x-content-type-options"] == "nosniff"
    assert anonymous.get("/api/start").headers["cache-control"] == "no-store"
    assert "immutable" in anonymous.get("/assets/app-123.js").headers["cache-control"]


def test_static_files_cannot_escape(anonymous):
    for path in ("/../data/keys/server.key", "/%2e%2e/data/keys/server.key", "/..%2fdata"):
        answer = anonymous.get(path)
        assert b"<!doctype html>" in answer.content or answer.status_code == 404


def test_login_logout_and_password_change(client):
    assert client.post("/api/logout").status_code == 200
    assert client.get("/api/credentials").status_code == 401
    assert client.post("/api/login", json={"password": "nope"}).status_code == 403
    assert client.post("/api/login", json={"password": PASSWORD}).status_code == 200
    changed = client.post(
        "/api/account/password", json={"current": PASSWORD, "new": "an even longer password"}
    )
    assert changed.status_code == 200
    events = [e["event"] for e in client.get("/api/audit").json()]
    assert events[:3] == ["password_changed", "login", "login_failed"]


def test_validation_errors_do_not_echo_values(client):
    answer = client.post("/api/login", json={"password": ["hunter2-secret"]})
    assert answer.status_code == 422
    assert "hunter2" not in answer.text


# --- uploads ----------------------------------------------------------------------------


def test_upload_limits(client, tmp_path):
    too_big = client.post("/api/documents", content=b"%PDF-" + b"0" * (3 << 20))
    assert (too_big.status_code, too_big.json()["code"]) == (413, "file_too_large")

    def endless():
        yield b"%PDF-"
        for _ in range(100):
            yield b"0" * 65536

    streamed = client.post("/api/documents", content=endless())
    assert streamed.json()["code"] == "file_too_large"
    assert client.post("/api/documents", content=b"MZ not a pdf").json()["code"] == "not_a_pdf"
    assert client.post("/api/documents", content=b"%PDF-1.7 junk").json()["code"] == "pdf_damaged"
    assert list((tmp_path / "work").iterdir()) == [], "rejected files must not linger"
    assert client.post("/api/login", content=b" " * (3 << 20)).status_code == 413


def test_documents_belong_to_one_session(client, plain, tmp_path):
    document = upload(client, plain)["document"]
    other = TestClient(client.app, base_url="https://sign.example", headers=API)
    other.post("/api/login", json={"password": PASSWORD})
    assert other.get(f"/api/documents/{document['id']}/file").status_code == 404
    client.post("/api/logout")
    assert list((tmp_path / "work").iterdir()) == [], "signing out removes the files"


def test_documents_expire(client, plain, tmp_path):
    upload(client, plain)
    services = client.app.state.services
    for document in services.documents._documents.values():
        document.expires = time.time() - 1
    assert services.documents.sweep() == 1
    assert list((tmp_path / "work").iterdir()) == []


# --- signing ----------------------------------------------------------------------------


def test_sign_with_an_imported_certificate(client, key_id, plain, pki, tmp_path):
    art = client.post(
        "/api/art", params={"kind": "text", "font": "mali"}, content="สมชาย".encode()
    ).json()
    saved = client.post("/api/artwork", json={"id": art["id"], "label": "ชื่อ", "kind": "text"})
    look = {"art": saved.json()["id"], "layout": "side", "border": True}
    preview = client.post(
        "/api/appearance/preview",
        json={
            "appearance": look,
            "width": 220,
            "height": 70,
            "key": key_id,
            "timezone": "Asia/Bangkok",
        },
    )
    assert preview.headers["content-type"].startswith("image/svg+xml")

    document = upload(client, plain)["document"]
    job = finish(
        client,
        client.post(
            f"/api/documents/{document['id']}/sign",
            json={
                "key": {"id": key_id, "passphrase": PHRASE},
                "level": "lta",
                "reason": "อนุมัติ",
                "field": {"page": 0, "rect": [300, 100, 520, 170]},
                "appearance": look,
                "timezone": "Asia/Bangkok",
            },
        ),
    )
    assert job["state"] == "done", job
    result = job["result"]
    assert result["report"]["bytes_kept"] and result["report"]["pages"]["same"]
    assert result["report"]["signatures"][0]["verdict"] == "valid"
    assert result["document"]["name"] == "สัญญา-signed.pdf"
    got = fetch(client, result["document"]["id"], tmp_path / "signed.pdf")
    assert "filename*=UTF-8''%E0%B8%AA" in got.headers["content-disposition"]
    assert run_verify(tmp_path / "signed.pdf", pki.root)[0]["level"] == "lta"


def test_one_time_certificate_is_not_stored(client, plain, pki):
    document = upload(client, plain)["document"]
    job = finish(
        client,
        client.post(
            f"/api/documents/{document['id']}/sign",
            json={"key": {"p12": b64(pki.p12("ec")), "passphrase": "test-pass"}, "level": "b"},
        ),
    )
    assert job["state"] == "done", job
    assert client.get("/api/credentials").json() == []


def test_lock_and_certify(client, key_id, plain, tmp_path):
    import pikepdf

    document = upload(client, plain)["document"]
    job = finish(
        client,
        client.post(
            f"/api/documents/{document['id']}/sign",
            json={
                "mode": "certify",
                "permission": 1,
                "level": "lta",
                "key": {"id": key_id, "passphrase": PHRASE},
                "lock": {"open_password": "ผู้รับ-1234", "owner_password": "เจ้าของ-1234"},
            },
        ),
    )
    assert job["state"] == "done", job
    assert not job["result"]["report"]["bytes_kept"], "locking rewrites the container"
    assert job["result"]["report"]["pages"]["same"]
    fetch(client, job["result"]["document"]["id"], tmp_path / "locked.pdf")
    with pytest.raises(pikepdf.PasswordError):
        pikepdf.open(tmp_path / "locked.pdf")
    with pikepdf.open(tmp_path / "locked.pdf", password="ผู้รับ-1234") as pdf:
        assert pdf.encryption.R == 6

    again = client.post("/api/documents", content=(tmp_path / "locked.pdf").read_bytes()).json()
    assert again["password"] == "needed"
    url = f"/api/documents/{again['document']['id']}/open"
    assert client.post(url, json={"password": "bad"}).json()["code"] == "password_wrong"
    opened = client.post(url, json={"password": "ผู้รับ-1234"}).json()
    assert opened["facts"]["can"]["sign"] == "certified_final"


def test_final_signature_and_chosen_limits(client, key_id, plain, tmp_path):
    import pikepdf

    document = upload(client, plain)["document"]
    job = finish(
        client,
        client.post(
            f"/api/documents/{document['id']}/sign",
            json={
                "final": True,
                "level": "b",
                "key": {"id": key_id, "passphrase": PHRASE},
                "lock": {"owner_password": "edit-me", "allow_print": "low", "allow_copy": False},
            },
        ),
    )
    assert job["state"] == "done", job
    result = job["result"]
    assert result["facts"]["owner"], "whoever locked it goes on as the owner"
    assert result["facts"]["can"]["sign"] == "certified_final"
    assert result["report"]["signatures"][0]["permission"] == 1
    fetch(client, result["document"]["id"], tmp_path / "locked.pdf")
    with pikepdf.open(tmp_path / "locked.pdf") as pdf:
        assert pdf.allow.print_lowres and not pdf.allow.print_highres
        assert not pdf.allow.extract and not pdf.allow.modify_form


@pytest.mark.parametrize(("options", "code"), [
    ({"lock": {"open_password": "abcd"}, "pdfa": "2b"}, "pdfa_and_lock"),
    ({"pdfa": "2b"}, "pdfa_checker_missing"),
    ({"format": "cms", "level": "lta"}, "ltv_needs_pades"),
    ({"lock": {}}, "lock_password_missing"),
    ({"lock": {"open_password": "same", "owner_password": "same"}}, "lock_passwords_equal"),
    ({"field": {"page": 9, "rect": [10, 10, 90, 90]}, "appearance": {}}, "page_missing"),
    ({"field": {"existing": "nope"}, "appearance": {}}, "field_missing"),
])  # fmt: skip
def test_impossible_combinations_are_explained(client, key_id, plain, options, code):
    document = upload(client, plain)["document"]
    job = finish(
        client,
        client.post(
            f"/api/documents/{document['id']}/sign",
            json={"key": {"id": key_id, "passphrase": PHRASE}, "level": "b", **options},
        ),
    )
    assert (job["state"], job["error"]["code"]) == ("failed", code)


def test_wrong_passphrase_is_throttled(client, key_id, plain):
    document = upload(client, plain)["document"]
    codes = []
    for _ in range(6):
        job = finish(
            client,
            client.post(
                f"/api/documents/{document['id']}/sign",
                json={"key": {"id": key_id, "passphrase": "not-this-one"}, "level": "b"},
            ),
        )
        codes.append(job["error"]["code"])
    assert codes == ["passphrase_wrong"] * 5 + ["too_many_attempts"]


def test_timestamp_only(client, plain):
    document = upload(client, plain)["document"]
    job = finish(client, client.post(f"/api/documents/{document['id']}/timestamp", json={}))
    assert job["state"] == "done", job
    assert [s["kind"] for s in job["result"]["report"]["signatures"]] == ["timestamp"]


def test_self_signed_and_export(client, pki):
    made = client.post(
        "/api/credentials/self-signed",
        json={"name": "สมชาย", "passphrase": PHRASE, "kind": "p256", "country": "TH"},
    )
    assert made.status_code == 200, made.text
    cred = made.json()["id"]
    assert (
        client.post(f"/api/credentials/{cred}/export", json={"passphrase": "wrong-one"}).status_code
        == 403
    )
    exported = client.post(f"/api/credentials/{cred}/export", json={"passphrase": PHRASE})
    assert exported.status_code == 200
    from prathap import certs

    _, leaf, _ = certs.read_pkcs12(exported.content, PHRASE)
    assert certs.common_name(leaf.subject) == "สมชาย"
    assert client.delete(f"/api/credentials/{cred}").status_code == 200


def test_duplicate_certificate(client, key_id, pki):
    again = client.post(
        "/api/credentials/p12",
        json={"data": b64(pki.p12()), "password": "test-pass", "passphrase": PHRASE},
    )
    assert again.json()["code"] == "credential_exists"


def test_private_key_never_touches_the_disk_in_clear(client, key_id, pki, tmp_path):
    numbers = pki.signer_key.private_numbers()
    secret = numbers.d.to_bytes(256, "big")
    raw = pki.signer_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    for path in (tmp_path / "data").rglob("*"):
        if path.is_file():
            body = path.read_bytes()
            assert secret not in body and raw not in body and PHRASE.encode() not in body


# --- timestamp servers --------------------------------------------------------------------


def test_tsa_test_reports_trust(client, pki):
    [tsa] = client.get("/api/tsa").json()
    report = client.post(f"/api/tsa/{tsa['id']}/test").json()
    assert report["status"] == "trusted"
    assert [c["subject"] for c in report["chain"]] == [
        "Test TSA",
        "Test Issuing CA",
        "Test Root CA",
    ]
    [root] = client.get("/api/roots").json()
    client.delete(f"/api/roots/{root['sha256']}")
    assert client.post(f"/api/tsa/{tsa['id']}/test").json()["status"] == "tsa_untrusted"


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("ftp://a.example", "tsa_url"),
        ("https://user@a.example/", "tsa_url"),
        ("nonsense", "tsa_url"),
    ],
)
def test_tsa_urls(client, url, code):
    assert client.post("/api/tsa", json={"label": "x", "url": url}).json()["code"] == code


def test_tsa_password_needs_https_and_is_not_returned(client):
    entry = {"label": "x", "url": "http://tsa.example", "username": "me", "password": "tsa-secret"}
    assert client.post("/api/tsa", json=entry).json()["code"] == "tsa_needs_https"
    client.post("/api/tsa", json={**entry, "url": "https://tsa.example"})
    assert "tsa-secret" not in client.get("/api/tsa").text


# --- security keys ------------------------------------------------------------------------


class FakeHelper:
    """Behaves like the desktop helper, with the key in software."""

    def __init__(self, client, pki, name="Office PC"):
        code = client.post("/api/devices/code").json()["code"]
        self.web = TestClient(client.app, base_url="https://sign.example")
        self.web.portal = client.portal  # one event loop, as in the real server
        made = self.web.post("/api/helper/pair", json={"code": code.lower(), "name": name}).json()
        self.auth = {"authorization": f"Bearer {made['token']}"}
        self.pki, self.seen, self.answer = pki, [], None
        self.web.put(
            "/api/helper/certificates",
            headers=self.auth,
            json={"items": [{"slot": "9c", "certificate": der(pki.signer)}]},
        )

    def serve_one(self):
        thread = threading.Thread(target=self._serve, daemon=True)
        thread.start()
        time.sleep(0.3)
        return thread

    def _serve(self):
        request = self.web.get("/api/helper/next", headers=self.auth).json()["request"]
        self.seen.append(request)
        reply = self.answer
        if reply is None:
            signature = self.pki.signer_key.sign(
                base64.b64decode(request["data"]), padding.PKCS1v15(), hashes.SHA256()
            )
            reply = {"signature": b64(signature)}
        self.web.post(f"/api/helper/requests/{request['id']}", headers=self.auth, json=reply)


def test_sign_with_a_security_key(client, plain, pki, tmp_path):
    helper = FakeHelper(client, pki)
    [credential] = client.get("/api/credentials").json()
    assert (credential["kind"], credential["slot"], credential["online"]) == ("device", "9c", False)
    document = upload(client, plain)["document"]
    url = f"/api/documents/{document['id']}/sign"
    options = {"key": {"id": credential["id"]}, "level": "lta", "reason": "อนุมัติ"}
    assert finish(client, client.post(url, json=options))["error"]["code"] == "helper_offline"

    helper.serve_one()
    job = finish(client, client.post(url, json=options))
    assert job["state"] == "done", job
    [seen] = helper.seen
    assert seen["document"] == "สัญญา.pdf"
    assert seen["code"].replace("-", "").lower() == document["sha256"][:8]
    assert job["code"] == seen["code"], "the page and the helper show the same code"
    fetch(client, job["result"]["document"]["id"], tmp_path / "signed.pdf")
    first = run_verify(tmp_path / "signed.pdf", pki.root)[0]
    assert (first["verdict"], first["level"]) == ("valid", "lta")

    helper.answer = {"error": "helper_declined"}
    helper.serve_one()
    assert finish(client, client.post(url, json=options))["error"]["code"] == "helper_declined"
    helper.answer = {"signature": b64(b"\1" * 256)}
    helper.serve_one()
    assert finish(client, client.post(url, json=options))["error"]["code"] == "helper_bad_signature"

    [device] = client.get("/api/devices").json()
    client.delete(f"/api/devices/{device['id']}")
    assert client.get("/api/credentials").json() == []
    assert helper.web.get("/api/helper/next", headers=helper.auth).status_code == 401


def test_pairing_codes(client, pki):
    code = client.post("/api/devices/code").json()["code"]
    outsider = TestClient(client.app, base_url="https://sign.example")
    first = outsider.post("/api/helper/pair", json={"code": code, "name": "a"})
    assert first.status_code == 200
    reused = outsider.post("/api/helper/pair", json={"code": code, "name": "b"})
    assert reused.json()["code"] == "pairing_code_wrong"
    client.post("/api/devices/code")
    for _ in range(4):
        outsider.post("/api/helper/pair", json={"code": "AAAAA-AAAAA", "name": "x"})
    locked = outsider.post("/api/helper/pair", json={"code": "AAAAA-AAAAA", "name": "x"})
    assert locked.json()["code"] == "too_many_attempts"


def test_helper_download(client):
    assert client.get("/api/start").json()["helper"] == ["prathap-key-linux-amd64"]
    assert client.get("/api/devices/program/prathap-key-linux-amd64").content == b"elf"
    assert client.get("/api/devices/program/..%2F..%2Fdata").status_code == 404
