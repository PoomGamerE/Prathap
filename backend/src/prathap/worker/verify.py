"""Check every signature in a document and describe the result in neutral terms."""

from __future__ import annotations

import logging
from typing import Any

from asn1crypto import crl, ocsp
from cryptography import x509
from pyhanko.pdf_utils.decode_limits import DecodePurpose
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.ades.report import AdESPassed
from pyhanko.sign.diff_analysis import ModificationLevel
from pyhanko.sign.validation import read_certification_data
from pyhanko.sign.validation.ades import (
    ades_basic_validation,
    ades_lta_validation,
    ades_timestamp_validation,
    ades_with_time_validation,
)
from pyhanko.sign.validation.dss import DocumentSecurityStore
from pyhanko.sign.validation.generic_cms import extract_tst_data_iter
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
from pyhanko.sign.validation.policy_decl import (
    LocalKnowledge,
    PdfSignatureValidationSpec,
    RevinfoOnlineFetchingRule,
    RevocationInfoGatheringSpec,
    SignatureValidationSpec,
)
from pyhanko.sign.validation.settings import KeyUsageConstraints
from pyhanko.sign.validation.status import PdfSignatureStatus, SignatureCoverageLevel
from pyhanko_certvalidator.context import CertValidationPolicySpec
from pyhanko_certvalidator.policy_decl import CertRevTrustPolicy, RevocationCheckingPolicy
from pyhanko_certvalidator.registry import SimpleTrustManager
from pyhanko_certvalidator.revinfo.archival import CRLContainer, OCSPContainer

from .. import certs
from . import trust
from .opening import BROKEN, Found, open_reader, signatures_of

log = logging.getLogger(__name__)

SUPPORTED = {"/ETSI.CAdES.detached", "/adbe.pkcs7.detached", "/ETSI.RFC3161"}
_CHANGES = {
    ModificationLevel.NONE: "none",
    ModificationLevel.LTA_UPDATES: "evidence",
    ModificationLevel.FORM_FILLING: "forms",
    ModificationLevel.ANNOTATIONS: "annotations",
    ModificationLevel.OTHER: "other",
}


def _spec(anchors: list[Any], mode: str, known: LocalKnowledge) -> SignatureValidationSpec:
    policy = CertValidationPolicySpec(
        trust_manager=SimpleTrustManager.build(trust_roots=anchors),
        revinfo_policy=CertRevTrustPolicy(RevocationCheckingPolicy.from_legacy(mode)),
    )
    return SignatureValidationSpec(
        cert_validation_policy=policy,
        ts_cert_validation_policy=policy,
        # Offline on purpose: opening someone's file must not call addresses they chose.
        revinfo_gathering_policy=RevocationInfoGatheringSpec(
            online_fetching_rule=RevinfoOnlineFetchingRule.LOCAL_ONLY
        ),
        key_usage_settings=KeyUsageConstraints(),
        local_knowledge=known,
    )


def _with_certs(base: LocalKnowledge, more: list[x509.Certificate]) -> LocalKnowledge:
    return LocalKnowledge(
        known_certs=[*base.known_certs, *(certs.to_asn1(c) for c in more)],
        known_ocsps=base.known_ocsps,
        known_crls=base.known_crls,
    )


def _load(cert: Any) -> x509.Certificate:
    return x509.load_der_x509_certificate(cert.dump())


def _evidence(reader: PdfFileReader) -> LocalKnowledge:
    """Certificates and revocation answers stored in the document itself."""
    try:
        store = DocumentSecurityStore.read_dss(reader)
        return LocalKnowledge(
            known_certs=list(store.load_certs()),
            known_ocsps=[
                container
                for ref in store.ocsps
                for container in OCSPContainer.load_multi(
                    ocsp.OCSPResponse.load(ref.get_object().read_data(DecodePurpose.OCSP_RESPONSE))
                )
            ],
            known_crls=[
                CRLContainer(
                    crl.CertificateList.load(ref.get_object().read_data(DecodePurpose.CRL))
                )
                for ref in store.crls
            ],
        )
    except BROKEN:
        return LocalKnowledge()


async def _judge(
    sig: EmbeddedPdfSignature, spec: SignatureValidationSpec, has_timestamp: bool
) -> Any:
    """Apply the ETSI EN 319 102-1 process that fits the evidence in the file.

    A signature without a timestamp is judged as of now. With a timestamp it is judged as of
    that moment, and if a certificate has since expired or been revoked, later document
    timestamps may still prove that the signature came first.
    """
    if not has_timestamp:
        return await ades_basic_validation(sig.signed_data, spec, raw_digest=sig.compute_digest())
    common: dict[str, Any] = {
        "raw_digest": sig.compute_digest(),
        "extra_status_kwargs": sig.summarise_integrity_info(),
        "status_cls": PdfSignatureStatus,
    }
    outcome = await ades_with_time_validation(sig.signed_data, spec, **common)
    if outcome.ades_subindic == AdESPassed.OK:
        return outcome
    archival = await ades_lta_validation(sig, PdfSignatureValidationSpec(spec))
    return archival if archival.ades_subindic == AdESPassed.OK else outcome


def _signature_timestamp(sig: EmbeddedPdfSignature) -> Any | None:
    try:
        return next(extract_tst_data_iter(sig.signer_info, signed=False), None)
    except BROKEN:
        return None


def _tst_certs(token: Any) -> list[x509.Certificate]:
    return [_load(c.chosen) for c in token["certificates"] if c.name == "certificate"]


def _tst_signer(token: Any) -> x509.Certificate | None:
    try:
        serial = token["signer_infos"][0]["sid"].chosen["serial_number"].native
        return next((c for c in _tst_certs(token) if c.serial_number == serial), None)
    except BROKEN:
        return None


async def verify(request: dict[str, Any]) -> dict[str, Any]:
    logging.getLogger("pyhanko").setLevel(logging.CRITICAL)
    extra = trust.decode_certs(request.get("roots", []))
    own = {certs.fingerprint(c) for c in trust.decode_certs(request.get("own", []))}
    with open_reader(request["input"], request.get("password")) as reader:
        evidence = _evidence(reader)
        try:
            certification = read_certification_data(reader)
        except BROKEN:
            certification = None
        certifier = certification.author_sig.get_container_ref() if certification else None
        results = []
        for found in signatures_of(reader):
            results.append(await _describe(found, extra, own, evidence))
            sig = found.signature
            if certification and sig and sig.sig_object.get_container_ref() == certifier:
                results[-1]["kind"] = "certification"
                results[-1]["permission"] = certification.permission.value
        # A signature is archival when a later document timestamp is itself sound.
        for i, result in enumerate(results):
            later = [r for r in results[i + 1 :] if r["kind"] == "timestamp" and r.get("intact")]
            if result.get("level") == "lt" and later:
                result["level"] = "lta"
    return {"signatures": results}


async def _describe(
    found: Found, extra: list[x509.Certificate], own: set[str], evidence: LocalKnowledge
) -> dict[str, Any]:
    reason = "unreadable"
    if found.signature:
        subfilter = str(found.signature.sig_object.get("/SubFilter", ""))
        if subfilter in SUPPORTED:
            try:
                return await _one(found.signature, extra, own, evidence)
            except BROKEN:
                log.exception("signature could not be read")
        else:
            reason = "unsupported_format"
    return {
        "field": found.name,
        "kind": "timestamp" if found.timestamp else "signature",
        "verdict": "unknown" if reason == "unsupported_format" else "broken",
        "reason": reason,
    }


async def _one(
    sig: EmbeddedPdfSignature,
    extra: list[x509.Certificate],
    own: set[str],
    evidence: LocalKnowledge,
) -> dict[str, Any]:
    is_timestamp = sig.sig_object_type == "/DocTimeStamp"
    sig.compute_integrity_info()
    integrity = sig.summarise_integrity_info()
    obj = sig.sig_object
    result: dict[str, Any] = {
        "field": sig.field_name,
        "kind": "timestamp" if is_timestamp else "signature",
        "format": str(obj.get("/SubFilter", "")).lstrip("/"),
        "reason_given": str(obj.get("/Reason", "")),
        "location": str(obj.get("/Location", "")),
        "claimed_time": None,
        "timestamp": None,
        "covers_whole_file": sig.coverage == SignatureCoverageLevel.ENTIRE_FILE,
        "covers_revision": sig.coverage is not None
        and sig.coverage >= SignatureCoverageLevel.ENTIRE_REVISION,
    }
    embedded = [_load(c) for c in sig.other_embedded_certs]
    leaf = _load(sig.signer_cert)
    chain = certs.order_chain(leaf, [*embedded, *(_load(c) for c in evidence.known_certs), *extra])
    result["certificate"] = certs.describe(leaf)
    result["chain"] = [certs.describe(c) for c in chain]
    known = _with_certs(evidence, embedded)
    anchors = trust.roots(extra)

    if is_timestamp:
        outcome = await ades_timestamp_validation(
            sig.signed_data, _spec(anchors, "soft-fail", known), sig.compute_digest
        )
        status = outcome.api_status
        info = sig.signed_data["encap_content_info"]["content"].parsed
        result["timestamp"] = {
            "time": info["gen_time"].native.isoformat(),
            "by": certs.common_name(leaf.subject),
        }
        changes = _changes(sig, integrity)
        complete = False
    else:
        token = _signature_timestamp(sig)
        outcome = await _judge(sig, _spec(anchors, "soft-fail", known), token is not None)
        status = outcome.api_status
        claimed = sig.self_reported_timestamp
        result["claimed_time"] = claimed.isoformat() if claimed else None
        if token is not None:
            signer = _tst_signer(token)
            info = token["encap_content_info"]["content"].parsed
            result["timestamp"] = {
                "time": info["gen_time"].native.isoformat(),
                "by": certs.common_name(signer.subject) if signer else "",
                "valid": bool(
                    status
                    and status.timestamp_validity
                    and status.timestamp_validity.valid
                    and status.timestamp_validity.intact
                ),
                "trusted": bool(
                    status and status.timestamp_validity and status.timestamp_validity.trusted
                ),
            }
            embedded += _tst_certs(token)
        changes = _changes(sig, integrity)
        complete = token is not None and await _evidence_complete(
            sig, chain, token, extra, _with_certs(known, embedded)
        )

    intact = bool(status and status.intact and status.valid) and result["covers_revision"]
    passed = outcome.ades_subindic == AdESPassed.OK
    fingerprint = certs.fingerprint(leaf)
    trusted = passed and (fingerprint in own or not certs.web_only(leaf))
    reason = "" if trusted else _reason(outcome.ades_subindic, passed)
    if reason in ("other", "unknown_issuer") and not _anchored(chain, extra):
        reason = "self_signed" if certs.is_self_signed(leaf) else "unknown_issuer"
    result.update(
        intact=intact,
        changes=changes,
        allowed_changes=integrity.get("docmdp_ok") is not False,
        digest=(status.md_algorithm if status else ""),
        own=fingerprint in own,
        reason=reason,
    )
    if not is_timestamp:
        if sig.docmdp_level is not None:
            result["permission"] = sig.docmdp_level.value
        result["level"] = "lt" if complete else ("t" if result["timestamp"] else "b")
    if not intact:
        result["verdict"] = "broken"
    elif changes == "other" or not result["allowed_changes"]:
        result["verdict"] = "altered"
    elif trusted:
        result["verdict"] = "valid"
    else:
        result["verdict"] = "revoked" if "REVOKED" in result["reason"].upper() else "untrusted"
    return result


def _changes(sig: EmbeddedPdfSignature, integrity: dict[str, Any]) -> str:
    """What was appended after this signature, judged by pyHanko's difference analysis."""
    if sig.coverage == SignatureCoverageLevel.ENTIRE_FILE:
        return "none"
    level = getattr(integrity.get("diff_result"), "modification_level", ModificationLevel.OTHER)
    return _CHANGES.get(level, "other")


def _anchored(chain: list[x509.Certificate], extra: list[x509.Certificate]) -> bool:
    known = {certs.fingerprint(c) for c in extra}
    return any(certs.fingerprint(c) in known for c in chain) or not trust.anchor_of(chain)


def _reason(indication: Any, passed: bool) -> str:
    if passed:
        return "web_certificate"
    return {
        "NO_CERTIFICATE_CHAIN_FOUND": "unknown_issuer",
        "CERTIFICATE_CHAIN_GENERAL_FAILURE": "unknown_issuer",
        "OUT_OF_BOUNDS_NO_POE": "expired",
        "OUT_OF_BOUNDS_NOT_REVOKED": "expired",
        "EXPIRED": "expired",
        "NOT_YET_VALID": "not_yet_valid",
        "REVOKED": "revoked",
        "REVOKED_NO_POE": "revoked",
        "REVOKED_CA_NO_POE": "revoked",
        "TRY_LATER": "no_revocation_data",
        "CRYPTO_CONSTRAINTS_FAILURE": "weak_algorithm",
        "CRYPTO_CONSTRAINTS_FAILURE_NO_POE": "weak_algorithm",
        "HASH_FAILURE": "hash_mismatch",
        "SIG_CRYPTO_FAILURE": "signature_mismatch",
    }.get(indication.standard_name, "other")


async def _evidence_complete(
    sig: EmbeddedPdfSignature,
    chain: list[x509.Certificate],
    token: Any,
    extra: list[x509.Certificate],
    known: LocalKnowledge,
) -> bool:
    """Would this still validate offline if the ends of its own chains were trusted?"""
    signer = _tst_signer(token)
    if signer is None:
        return False
    pool = [_load(c) for c in known.known_certs]
    tsa_chain = certs.order_chain(signer, [*_tst_certs(token), *pool, *extra])
    anchors = trust.roots([*extra, *trust.anchor_of(chain), *trust.anchor_of(tsa_chain)])
    try:
        outcome = await _judge(sig, _spec(anchors, "hard-fail", known), True)
    except BROKEN:
        return False
    return outcome.ades_subindic == AdESPassed.OK
