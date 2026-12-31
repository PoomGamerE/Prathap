"""Every kind of signature the app offers, checked by the app and by OpenSSL."""

from __future__ import annotations

import asyncio
import io

import pikepdf
import pytest
from pyhanko.pdf_utils.reader import PdfFileReader

from prathap.errors import AppError
from prathap.worker import compare, prepare, sign
from prathap.worker.inspect import inspect

from .conftest import Silent, _openssl, der, openssl_verify, run_sign, run_timestamp, run_verify


@pytest.mark.parametrize("level", ["b", "t", "lt", "lta"])
@pytest.mark.parametrize("mode", ["sign", "certify"])
@pytest.mark.parametrize("shown", [True, False], ids=["visible", "invisible"])
def test_every_level_and_mode(plain, pki, make_request, visible, tmp_path, level, mode, shown):
    out = run_sign(
        make_request(plain, level=level, mode=mode, permission=2, **(visible if shown else {}))
    )
    assert compare.is_exact_prefix(str(plain), str(out)), "original bytes must stay as they were"
    pages = compare.compare_pages(str(plain), str(out), None, None)
    assert pages == {"same": True, "pages": 2, "compared": 2, "different": []}

    results = run_verify(out, pki.root)
    first = results[0]
    assert first["verdict"] == "valid", first
    assert first["level"] == level
    assert first["kind"] == ("certification" if mode == "certify" else "signature")
    assert (first["timestamp"] is not None) == (level != "b")
    assert len(results) == (2 if level == "lta" else 1)
    assert "successful" in openssl_verify(out, pki, tmp_path)


@pytest.mark.parametrize("which", ["signer", "ec"])
@pytest.mark.parametrize("digest", ["sha256", "sha384", "sha512"])
def test_keys_and_digests(plain, pki, make_request, tmp_path, which, digest):
    out = run_sign(make_request(plain, which, digest=digest))
    [result] = run_verify(out, pki.root)
    assert (result["verdict"], result["digest"]) == ("valid", digest)
    assert "successful" in openssl_verify(out, pki, tmp_path)


def test_adobe_format(plain, pki, make_request, tmp_path):
    out = run_sign(make_request(plain, format="cms", level="t"))
    [result] = run_verify(out, pki.root)
    assert (result["verdict"], result["format"]) == ("valid", "adbe.pkcs7.detached")
    with pytest.raises(AppError, match="ltv_needs_pades"):
        run_sign(make_request(plain, format="cms", level="lt"))


@pytest.mark.parametrize("permission", [1, 2, 3])
def test_certification_controls_later_changes(plain, pki, make_request, tmp_path, permission):
    first = run_sign(make_request(plain, mode="certify", permission=permission))
    assert run_verify(first, pki.root)[0]["permission"] == permission
    again = make_request(first, "ec", output=str(tmp_path / "again.pdf"))
    if permission == 1:
        with pytest.raises(AppError, match="certified_final"):
            run_sign(again)
        return
    results = run_verify(run_sign(again), pki.root)
    assert [r["verdict"] for r in results] == ["valid", "valid"]


def test_final_certification_still_accepts_archival_timestamps(plain, pki, make_request, tmp_path):
    first = run_sign(make_request(plain, mode="certify", permission=1, level="lta"))
    out = run_timestamp(
        {
            "input": str(first),
            "output": str(tmp_path / "ts.pdf"),
            "ltv": True,
            "tsa": {"url": pki.tsa_url},
            "roots": [der(pki.root)],
            "allowed_hosts": ["127.0.0.1"],
        }
    )
    results = run_verify(out, pki.root)
    assert [r["verdict"] for r in results] == ["valid"] * 3


def _with_fields(plain, tmp_path, *names):
    """The sample with empty signature fields, as a form designer would leave it."""
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign.fields import SigFieldSpec, append_signature_field

    path = tmp_path / "fields.pdf"
    with open(plain, "rb") as source, open(path, "wb") as target:
        writer = IncrementalPdfFileWriter(source)
        for i, name in enumerate(names):
            box = (100, 100 + 100 * i, 300, 160 + 100 * i)
            append_signature_field(writer, SigFieldSpec(name, on_page=1, box=box))
        writer.write(target)
    return path


@pytest.mark.parametrize("level", ["b", "lta"])
@pytest.mark.parametrize("where", ["visible", "invisible", "existing"])
def test_locking_after_signing(plain, pki, make_request, visible, tmp_path, level, where):
    source, place = plain, {}
    if where == "visible":
        place = visible
    elif where == "existing":
        source = _with_fields(plain, tmp_path, "Buyer")
        [field] = inspect(str(source), None)["empty_fields"]
        place = {**visible, "field": {"existing": "Buyer", "page": 1, "rect": field["rect"]}}
    out = run_sign(make_request(source, level=level, final=True, **place))
    assert compare.is_exact_prefix(str(source), str(out))
    first = run_verify(out, pki.root)[0]
    assert (first["verdict"], first["kind"], first["permission"]) == ("valid", "signature", 1)
    assert "successful" in openssl_verify(out, pki, tmp_path)

    with pikepdf.open(out) as pdf:
        assert "/Perms" not in pdf.Root, "locked, but not a certification"
        [field] = [f for f in pdf.Root.AcroForm.Fields if str(f.get("/T")) == first["field"]]
        assert (field.Lock.Action, field.Lock.P) == ("/All", 1)
        params = field.V.Reference[0].TransformParams
        assert (params.Action, params.P) == ("/All", 1)

    facts = inspect(str(out), None)
    assert facts["can"]["sign"] == "certified_final"
    assert facts["can"]["timestamp"] == ""
    with pytest.raises(AppError, match="certified_final"):
        run_sign(make_request(out, "ec", output=str(tmp_path / "again.pdf")))


def test_the_last_of_several_signers_can_lock(plain, pki, make_request, visible, tmp_path):
    first = run_sign(make_request(_with_fields(plain, tmp_path, "Buyer")))
    last = {"final": True, "output": str(tmp_path / "last.pdf"), **visible}
    out = run_sign(make_request(first, "ec", **last))
    results = run_verify(out, pki.root)
    assert [r["verdict"] for r in results] == ["valid", "valid"]
    assert [r.get("permission") for r in results] == [None, 1]

    # A field the first signature already covers cannot take the lock without spoiling it.
    [field] = inspect(str(first), None)["empty_fields"]
    last["field"] = {"existing": "Buyer", "page": 1, "rect": field["rect"]}
    with pytest.raises(AppError, match="final_needs_new_field"):
        run_sign(make_request(first, "ec", **last))


def test_changes_after_the_lock_are_reported(plain, pki, make_request, tmp_path):
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign.fields import SigFieldSpec, append_signature_field

    for final, verdict in ((False, "valid"), (True, "altered")):
        out = run_sign(make_request(plain, final=final, output=str(tmp_path / f"{final}.pdf")))
        changed = tmp_path / f"{final}-changed.pdf"
        with open(out, "rb") as source, open(changed, "wb") as target:
            writer = IncrementalPdfFileWriter(source)
            append_signature_field(writer, SigFieldSpec("Late", on_page=0, box=(50, 50, 150, 90)))
            writer.write(target)
        assert run_verify(changed, pki.root)[0]["verdict"] == verdict


def test_a_locked_document_still_accepts_archival_timestamps(plain, pki, make_request, tmp_path):
    first = run_sign(make_request(plain, final=True, level="lta"))
    out = run_timestamp(
        {
            "input": str(first),
            "output": str(tmp_path / "ts.pdf"),
            "ltv": True,
            "tsa": {"url": pki.tsa_url},
            "roots": [der(pki.root)],
            "allowed_hosts": ["127.0.0.1"],
        }
    )
    assert [r["verdict"] for r in run_verify(out, pki.root)] == ["valid"] * 3


@pytest.mark.parametrize(("changes", "allowed"), [
    ("none", set()),
    ("pages", {"modify_assembly"}),
    ("forms", {"modify_form"}),
    ("comments", {"modify_form", "modify_annotation"}),
    ("any", {"modify_assembly", "modify_form", "modify_annotation", "modify_other"}),
])  # fmt: skip
@pytest.mark.parametrize("printing", ["none", "low", "high"])
def test_what_an_edit_lock_allows(plain, tmp_path, changes, allowed, printing):
    locked = tmp_path / "locked.pdf"
    options = {"owner_password": "edit-me", "changes": changes, "print": printing, "copy": False}
    prepare.lock(str(plain), str(locked), None, options)
    with pikepdf.open(locked) as pdf:
        found = {name for name in pdf.allow._fields if getattr(pdf.allow, name)}
    prints = {"none": set(), "low": {"print_lowres"}, "high": {"print_lowres", "print_highres"}}
    assert found == allowed | prints[printing] | {"accessibility"}


def test_certify_must_come_first(plain, make_request, tmp_path):
    first = run_sign(make_request(plain))
    with pytest.raises(AppError, match="already_signed"):
        run_sign(make_request(first, mode="certify", output=str(tmp_path / "x.pdf")))


@pytest.mark.parametrize("mode", ["sign", "certify"])
@pytest.mark.parametrize("shown", [True, False], ids=["visible", "invisible"])
@pytest.mark.parametrize("passwords", [("open-me", ""), ("", "owner-pw"), ("open-me", "owner-pw")])
def test_lock_then_sign(plain, pki, make_request, visible, tmp_path, mode, shown, passwords):
    user, owner = passwords
    locked = tmp_path / "locked.pdf"
    prepare.lock(
        str(plain),
        str(locked),
        None,
        {"open_password": user, "owner_password": owner, "print": "none"},
    )
    assert compare.compare_pages(str(plain), str(locked), None, user)["same"]
    out = run_sign(
        make_request(
            locked, mode=mode, level="lta", password=user or None, **(visible if shown else {})
        )
    )
    assert compare.is_exact_prefix(str(locked), str(out))
    results = run_verify(out, pki.root, password=user or None)
    assert [r["verdict"] for r in results] == ["valid", "valid"]
    assert results[0]["level"] == "lta"

    if user:
        with pytest.raises(pikepdf.PasswordError):
            pikepdf.open(out)
    with pikepdf.open(out, password=user) as pdf:
        assert pdf.encryption.R == 6
        assert pdf.encryption.bits == 256
        assert not pdf.allow.print_highres
    data = out.read_bytes()
    reader = PdfFileReader(io.BytesIO(data))
    reader.decrypt(user)
    assert "successful" in _openssl(data, reader.embedded_signatures[0], pki, tmp_path)


@pytest.mark.parametrize("permission", [1, 2, 3])
def test_edit_lock_leaves_the_file_readable(plain, pki, make_request, tmp_path, permission):
    """Anyone can open it; only the password lifts the limits, and the certification stays valid."""
    locked = tmp_path / "locked.pdf"
    prepare.lock(
        str(plain),
        str(locked),
        None,
        {
            "open_password": "",
            "owner_password": "edit-me",
            "changes": {1: "none", 2: "forms", 3: "comments"}[permission],
        },
    )
    # Signed as the owner, the way the service does it.
    out = run_sign(
        make_request(locked, mode="certify", permission=permission, level="lta", password="edit-me")
    )
    assert [r["verdict"] for r in run_verify(out, pki.root)] == ["valid", "valid"]
    with pikepdf.open(out) as reader:
        assert reader.user_password_matched and not reader.owner_password_matched
        assert reader.allow.print_highres and reader.allow.extract
        assert not reader.allow.modify_other and not reader.allow.modify_assembly
        assert reader.allow.modify_form == (permission >= 2)
        assert reader.allow.modify_annotation == (permission == 3)
        assert int(reader.Root.Perms.DocMDP.Reference[0].TransformParams.P) == permission
    with pikepdf.open(out, password="edit-me") as owner:
        assert owner.owner_password_matched
    with pytest.raises(pikepdf.PasswordError):
        pikepdf.open(out, password="wrong")


def test_locking_a_signed_file_is_refused(plain, make_request, tmp_path):
    signed = run_sign(make_request(plain))
    for action in (
        lambda: prepare.lock(str(signed), str(tmp_path / "l.pdf"), None, {"open_password": "abcd"}),
        lambda: prepare.to_pdfa(str(signed), str(tmp_path / "a.pdf"), "2b"),
        lambda: prepare.repair(str(signed), str(tmp_path / "r.pdf"), None),
    ):
        with pytest.raises(AppError, match="already_signed"):
            action()


def test_timestamp_only(plain, pki, tmp_path):
    request = {
        "input": str(plain),
        "output": str(tmp_path / "ts.pdf"),
        "ltv": False,
        "tsa": {"url": pki.tsa_url},
        "roots": [der(pki.root)],
        "allowed_hosts": ["127.0.0.1"],
    }
    out = run_timestamp(request)
    assert compare.is_exact_prefix(str(plain), str(out))
    [result] = run_verify(out, pki.root)
    assert (result["kind"], result["verdict"]) == ("timestamp", "valid")
    assert result["timestamp"]["by"] == "Test TSA"


def test_timestamp_upgrades_a_basic_signature(plain, pki, make_request, tmp_path):
    signed = run_sign(make_request(plain, level="t"))
    assert run_verify(signed, pki.root)[0]["level"] == "t"
    out = run_timestamp(
        {
            "input": str(signed),
            "output": str(tmp_path / "ts.pdf"),
            "ltv": True,
            "tsa": {"url": pki.tsa_url},
            "roots": [der(pki.root)],
            "allowed_hosts": ["127.0.0.1"],
        }
    )
    assert [r["verdict"] for r in run_verify(out, pki.root)] == ["valid", "valid"]
    assert run_verify(out, pki.root)[0]["level"] == "lta"


def test_ltv_evidence_works_without_the_network(plain, pki, make_request):
    out = run_sign(make_request(plain, level="lta"))
    fetched = list(pki.requests)
    assert "/ocsp" in fetched and "/root.crl" in fetched
    pki.requests.clear()
    assert run_verify(out, pki.root)[0]["level"] == "lta"
    assert pki.requests == [], "verifying must not contact any server"


def test_revoked_and_expired_signers(plain, pki, make_request):
    with pytest.raises(AppError, match="signer_expired"):
        run_sign(make_request(plain, "expired"))
    pki.revoked.add(pki.signer.serial_number)
    with pytest.raises(AppError, match="signer_revoked"):
        run_sign(make_request(plain, level="lt"))


def test_missing_revocation_data_is_an_error_not_a_shrug(plain, pki, make_request):
    pki.down.update({"/ocsp", "/inter.crl"})
    with pytest.raises(AppError, match="signer_revocation_unavailable"):
        run_sign(make_request(plain, level="lt"))


def test_timestamp_server_problems(plain, pki, make_request):
    pki.down.add("/tsa")
    with pytest.raises(AppError, match="tsa_unreachable"):
        run_sign(make_request(plain, level="t"))
    pki.down.clear()
    with pytest.raises(AppError, match="tsa_untrusted"):
        # The signer's own chain is accepted as evidence; the timestamp server's is not.
        request = make_request(plain, level="lt", roots=[])
        request["key"]["chain"] = []
        request["key"]["certificate"] = der(pki.self_signed()[1])
        request["key"]["pkcs8"] = pki.self_signed()[0]
        run_sign(request)


def test_self_signed_certificate_reaches_lta(plain, pki, make_request):
    key, cert = pki.self_signed()
    request = make_request(plain, level="lta")
    request["key"] = {"type": "pkcs8", "pkcs8": key, "certificate": der(cert), "chain": []}
    out = run_sign(request)
    stranger = run_verify(out, pki.root)[0]
    assert (stranger["verdict"], stranger["reason"]) == ("untrusted", "self_signed")
    assert stranger["intact"] and stranger["level"] == "lta"
    mine = run_verify(out, pki.root, own=[cert])[0]
    assert mine["verdict"] == "valid" and mine["own"]


def test_chain_is_completed_from_the_certificate(plain, pki, make_request):
    """A key without its issuers, as on a security key, still gets full evidence."""
    request = make_request(plain, level="lta")
    request["key"]["chain"] = []
    out = run_sign(request)
    result = run_verify(out, pki.root)[0]
    assert result["level"] == "lta"
    assert [c["subject"] for c in result["chain"]] == [
        "Somchai Test",
        "Test Issuing CA",
        "Test Root CA",
    ]


def test_existing_empty_field(plain, pki, make_request, visible, tmp_path):
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign.fields import SigFieldSpec, append_signature_field

    prepared = tmp_path / "field.pdf"
    with plain.open("rb") as handle:
        writer = IncrementalPdfFileWriter(handle)
        append_signature_field(writer, SigFieldSpec("Buyer", on_page=1, box=(72, 72, 272, 132)))
        with prepared.open("wb") as target:
            writer.write(target)
    facts = inspect(str(prepared), None)
    [field] = facts["empty_fields"]
    assert (field["name"], field["page"], field["visible"]) == ("Buyer", 1, True)
    out = run_sign(
        make_request(
            prepared,
            appearance=visible["appearance"],
            field={"existing": "Buyer", "page": 1, "rect": field["rect"]},
        )
    )
    [result] = run_verify(out, pki.root)
    assert (result["field"], result["verdict"]) == ("Buyer", "valid")


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_visible_signature_on_rotated_page(plain, pki, make_request, visible, tmp_path, rotation):
    rotated = tmp_path / "rotated.pdf"
    with pikepdf.open(plain) as pdf:
        pdf.pages[0].Rotate = rotation
        pdf.save(rotated)
    rect = [100, 100, 170, 320] if rotation in (90, 270) else [100, 100, 320, 170]
    visible["field"]["rect"] = rect
    out = run_sign(make_request(rotated, **visible))
    assert run_verify(out, pki.root)[0]["verdict"] == "valid"
    with pikepdf.open(out) as pdf:
        form = pdf.pages[0].Annots[0].AP.N
        # The artwork is always laid out upright as the reader sees it.
        assert float(form.BBox[2]) == 220 and float(form.BBox[3]) == 70
        assert ("/Matrix" in form) == (rotation != 0)


def test_three_people_sign_in_turn(plain, pki, make_request, tmp_path):
    current = plain
    for number, who in enumerate(["signer", "ec", "signer"]):
        current = run_sign(
            make_request(current, who, level="t", output=str(tmp_path / f"{number}.pdf"))
        )
    results = run_verify(current, pki.root)
    assert [r["verdict"] for r in results] == ["valid"] * 3
    assert [r["covers_whole_file"] for r in results] == [False, False, True]


def test_remote_key_signature_is_checked_before_use(plain, pki, make_request):
    import base64

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    class Key(Silent):
        def __init__(self, honest):
            super().__init__()
            self.honest = honest

        async def ask(self, event, **data):
            body = base64.b64decode(data["data"]) + (b"" if self.honest else b"x")
            made = pki.signer_key.sign(body, padding.PKCS1v15(), hashes.SHA256())
            return {"signature": base64.b64encode(made).decode()}

    request = make_request(plain, level="lta")
    request["key"] = {"type": "remote", "certificate": der(pki.signer), "chain": []}
    asyncio.run(sign.sign(request, Key(honest=True)))
    from pathlib import Path

    assert run_verify(Path(request["output"]), pki.root)[0]["level"] == "lta"
    with pytest.raises(AppError, match="helper_bad_signature"):
        asyncio.run(sign.sign(request, Key(honest=False)))
