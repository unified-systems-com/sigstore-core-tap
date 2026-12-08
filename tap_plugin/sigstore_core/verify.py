"""Canonical TAP-side Sigstore bundle verification.

Every TAP plugin that verifies a Sigstore signature bundle calls
``verify_bundle`` here. The function wraps ``sigstore-python`` so the
upstream API is contained in this single module: consumer plugins import
only from ``sigstore_core.*`` and never from ``sigstore.*`` directly.

Spec: plugins/sigstore_core/specs/spec-sigstore-core-v0.md
(req-sigstore-core-verify, req-sigstore-core-policy, req-sigstore-core-disclosure,
req-sigstore-core-dsse).

v0 supports Sigstore bundles whose verification rests on a Rekor
transparency-log inclusion proof. RFC3161 timestamp-only bundles are
rejected with ``failure_code="no_rekor_proof"``.

``verify_dsse_bundle`` is the sibling entry point for bundles whose content is a
DSSE envelope (in-toto attestations, e.g. the CycloneDX SBOM attestations GitHub
Actions publishes). It applies the same Rekor-proof fence and the same policy
translation, and returns the verified payload bytes. Reading the in-toto
Statement out of that payload lives in ``sigstore_core.statement``.

Both entry points take the calling run's context. sigstore-python keeps its TUF
metadata and target cache under ``XDG_DATA_HOME`` and ``XDG_CACHE_HOME``, so the
trust-root refresh runs with the run's ``ctx.scratch_env()`` and its files go
with the run (req-sigstore-core-verify-9; tap's req-tap-plugin-datadir-scratch-env).
"""

from __future__ import annotations

import os
import subprocess  # nosec B404 - runs this interpreter on a fixed program, never a shell (see _fetch_trusted_root)
import sys
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import cryptography.x509 as x509
from sigstore.models import Bundle, InvalidBundle, TrustedRoot
from sigstore.verify import Verifier
from sigstore.verify import policy as sigstore_policy

if TYPE_CHECKING:
    from tap_cares.run_context import RunContext

# Public Fulcio + Rekor identifiers. v0 only encounters the public-good
# instances; the model layer accommodates others without code change.
PUBLIC_GOOD_FULCIO_URL = "https://fulcio.sigstore.dev"
PUBLIC_GOOD_FULCIO_NAME = "Sigstore Public Good Fulcio"
PUBLIC_GOOD_REKOR_URL = "https://rekor.sigstore.dev"
TUF_PUBLIC_GOOD_SOURCE = "tuf-public-good"


@dataclass(frozen=True)
class GitHubWorkflowPolicy:
    """Verification policy for GitHub Actions-signed bundles.

    ``oidc_issuer`` and ``github_repository`` are required (repo-level
    binding is the weakest useful identity check). The optional fields
    tighten the check; the applied predicates are recorded on the
    ATTESTED_BY_LOG_ENTRY edge so the verdict is interpretable later.

    Spec: req-sigstore-core-policy-2.
    """

    oidc_issuer: str
    github_repository: str
    workflow_identity_uri: str | None = None
    workflow_ref: str | None = None
    workflow_sha: str | None = None
    # Fulcio "Build Signer Digest" (OID 1.3.6.1.4.1.57264.1.10): the commit of the workflow FILE
    # that signed. For a reusable workflow it is the called workflow's commit (the ``@<sha>`` in the
    # SAN), which is not ``workflow_sha`` (the triggering commit of the calling repository).
    build_signer_digest: str | None = None


# Union alias for future policy descriptors (EmailIdentityPolicy,
# GitLabWorkflowPolicy, etc.). v0 ships exactly one concrete policy.
VerificationPolicy = GitHubWorkflowPolicy


@dataclass
class VerificationResult:
    """Structured outcome of a ``verify_bundle`` call.

    Spec: req-sigstore-core-verify, req-sigstore-core-verify-2,
    req-sigstore-core-verify-4.

    ``signature_verified`` is three-state:
      * ``True``  — signature, cert chain, Rekor inclusion proof, and policy all matched.
      * ``False`` — bundle parsed but some check failed; ``failure_code`` names the mode.
      * ``None``  — bundle could not be parsed at all; only ``failure_code`` and ``failure_detail`` are populated.
    """

    signature_verified: bool | None
    signed_by: str = ""
    signing_issuer: str = ""
    log_key_id: str = ""
    rekor_log_url: str = ""
    rekor_log_index: str = ""
    integrated_time: str = ""
    entry_kind: str = ""
    verified_at: str = ""
    failure_code: str = ""
    failure_detail: str = ""
    # The parsed bundle is opaque to consumers; it's passed back to
    # ``decompose.bundle_to_grift_fragment`` to avoid double-parsing. Not
    # part of any serialized representation.
    parsed_bundle: Bundle | None = field(default=None, repr=False)


# DSSE payloadType of an in-toto Statement (https://github.com/in-toto/attestation).
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"


@dataclass
class DsseVerificationResult:
    """Structured outcome of a ``verify_dsse_bundle`` call.

    Spec: req-sigstore-core-dsse-1, req-sigstore-core-dsse-2, req-sigstore-core-dsse-4.

    ``signature_verified`` is three-state exactly as on ``VerificationResult``
    (``None`` = bundle unparseable). ``payload`` and ``payload_type`` are set
    ONLY when ``signature_verified`` is ``True``: an unverified payload is never
    handed to a caller. All other fields mirror ``VerificationResult`` and are
    populated from the cert / log entry as far as the bundle parsed, so a failed
    identity is still visible.
    """

    signature_verified: bool | None
    payload_type: str = ""
    payload: bytes = b""
    signed_by: str = ""
    signing_issuer: str = ""
    build_signer_digest: str = ""
    log_key_id: str = ""
    rekor_log_url: str = ""
    rekor_log_index: str = ""
    integrated_time: str = ""
    entry_kind: str = ""
    verified_at: str = ""
    failure_code: str = ""
    failure_detail: str = ""
    parsed_bundle: Bundle | None = field(default=None, repr=False)


#: The two variables sigstore-python reads, through ``platformdirs``, to place its TUF metadata
#: (``$XDG_DATA_HOME/sigstore-python/tuf``) and its TUF target cache (``$XDG_CACHE_HOME/sigstore-python/tuf``).
#: sigstore-python 4.6.0 takes no directory argument: these variables are its only option.
TUF_ENV_VARS: tuple[str, ...] = ("XDG_DATA_HOME", "XDG_CACHE_HOME")

# Run in a child interpreter whose environment is the calling run's scratch environment, so the TUF
# refresh writes into the run's scratch and nowhere else; this process's own environment is never changed.
# It writes the TUF-verified trusted root to the path it is given. ``_inner`` is the protobuf-backed
# model behind sigstore-python's TrustedRoot: the same upstream-containment seam as ``_log_entry_inner``.
_TRUST_ROOT_PROGRAM = (
    "import sys\n"
    "from pathlib import Path\n"
    "from sigstore.models import ClientTrustConfig\n"
    "Path(sys.argv[1]).write_text(ClientTrustConfig.production().trusted_root._inner.to_json())\n"
)


class TrustRootUnavailable(Exception):
    """The production trust root could not be fetched through TUF into the run's scratch."""


def _checked_run_context(run_context: object) -> RunContext:
    """The caller's run context, refused unless it is one of core's (``tap_cares.run_context.RunContext``).

    Spec: req-sigstore-core-verify-9. Raises ``TypeError``: anything else is a caller error, never a
    verification verdict. The scratch the TUF cache goes to is asked of the run itself, so it is the
    run's own scratch by construction, not a path the caller chose.
    """
    from tap_cares.run_context import RunContext as _RunContext

    if not isinstance(run_context, _RunContext):
        raise TypeError(
            f"run_context must be the calling run's context (a tap_cares RunContext); got {type(run_context).__name__}"
        )
    return run_context


def _fetch_trusted_root(run_context: RunContext) -> TrustedRoot:
    """Fetch the production trust root through TUF, keeping every TUF file in the run's scratch.

    Spec: req-sigstore-core-verify-9. The child inherits this process's environment (proxy and CA
    settings included) with the run's ``scratch_env()`` laid over it: core's HOME, TMPDIR and XDG homes,
    all inside the run's scratch directory.
    """
    scratch_env = {str(k): str(v) for k, v in run_context.scratch_env().items()}
    missing = [name for name in TUF_ENV_VARS if not scratch_env.get(name)]
    if missing:
        raise TrustRootUnavailable(f"the run's scratch_env() does not set {', '.join(missing)}")
    out_dir = Path(scratch_env["XDG_CACHE_HOME"]) / "sigstore-core"
    out_dir.mkdir(mode=0o700, exist_ok=True)
    out = out_dir / "trusted_root.json"
    completed = subprocess.run(  # nosec B603  # nosemgrep  # noqa: S603 — argv list, no shell, the program is a constant
        [sys.executable, "-I", "-c", _TRUST_ROOT_PROGRAM, str(out)],
        env={**os.environ, **scratch_env},
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        lines = completed.stderr.strip().splitlines()
        reason = lines[-1] if lines else f"exit status {completed.returncode}"
        raise TrustRootUnavailable(f"TUF trust-root refresh failed: {reason}")
    return TrustedRoot.from_file(str(out))


_verifier_lock = threading.Lock()
_verifier: Verifier | None = None


def _get_verifier(run_context: RunContext) -> Verifier:
    """The production Verifier, built once per worker process — fetching the TUF trust root is heavy.

    Spec: req-sigstore-core-verify-6, req-sigstore-core-verify-9. The first call asks the calling run for
    its scratch and fetches the trust root into it; later calls reuse the verifier, never ask for scratch
    and write nothing. A failed fetch is not cached, so the next call tries again.
    """
    global _verifier
    with _verifier_lock:
        if _verifier is None:
            _verifier = Verifier(trusted_root=_fetch_trusted_root(run_context))
        return _verifier


def _reset_verifier() -> None:
    """Forget the cached Verifier (tests)."""
    global _verifier
    with _verifier_lock:
        _verifier = None


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _signed_by_from_cert(bundle: Bundle) -> str:
    """Extract the signing cert's SAN URI — the workflow identity that signed."""
    cert = bundle.signing_certificate
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return ""
    for name in san_ext:
        if isinstance(name, x509.UniformResourceIdentifier):
            return name.value
    return ""


def _decode_fulcio_issuer(raw: Any) -> str:
    """Decode a Fulcio issuer-extension value to a clean string.

    The legacy issuer OID (.1.1) stores a raw UTF-8 string; the RFC8693 issuer
    OID (.1.8) stores a *DER-encoded* UTF8String (tag 0x0c). Reading the .1.8
    bytes verbatim leaks the TLV header (e.g. ``\\x0c+https://...``), so strip
    the short-form DER UTF8String wrapper when present.
    """
    if isinstance(raw, str):
        return raw
    if not isinstance(raw, bytes):
        return ""
    # DER UTF8String: 0x0c <length> <value>. Short-form length (< 0x80) covers
    # every real issuer URL.
    if len(raw) >= 2 and raw[0] == 0x0C:
        length = raw[1]
        if length < 0x80 and len(raw) >= 2 + length:
            try:
                return raw[2 : 2 + length].decode("utf-8")
            except UnicodeDecodeError:
                pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def _signing_issuer_from_cert(bundle: Bundle) -> str:
    """Extract the OIDC issuer URL from the signing cert when present.

    Fulcio puts the OIDC issuer in a custom extension OID 1.3.6.1.4.1.57264.1.1
    (legacy) or OID 1.3.6.1.4.1.57264.1.8 (RFC8693 issuer URI, DER UTF8String).
    v0 best-effort reads either; absence is non-fatal.
    """
    cert = bundle.signing_certificate
    for oid_str in ("1.3.6.1.4.1.57264.1.8", "1.3.6.1.4.1.57264.1.1"):
        try:
            ext = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid_str)).value
        except x509.ExtensionNotFound:
            continue
        raw: Any = ext.value if hasattr(ext, "value") else ext
        decoded = _decode_fulcio_issuer(raw)
        if decoded:
            return decoded
    return ""


def _build_signer_digest_from_cert(bundle: Bundle) -> str:
    """The cert's Build Signer Digest (OID .1.10, DER UTF8String) when present, else empty."""
    try:
        ext = bundle.signing_certificate.extensions.get_extension_for_oid(
            x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.10")
        ).value
    except x509.ExtensionNotFound:
        return ""
    raw: Any = ext.value if hasattr(ext, "value") else ext
    return _decode_fulcio_issuer(raw)


def _extract_log_data(bundle: Bundle) -> tuple[str, str, str, str]:
    """Best-effort extraction of (log_key_id, log_index, integrated_time, entry_kind).

    The Rekor inclusion proof lives inside the bundle's
    ``verification_material``. Field names track ``sigstore-python``'s
    parsed bundle shape but are wrapped in try/except so future upstream
    shape shifts degrade to empty strings instead of raising.
    """
    log_key_id = ""
    log_index = ""
    integrated_time = ""
    entry_kind = ""

    inner = _log_entry_inner(bundle)
    if inner is not None:
        try:
            log_index_val = getattr(inner, "log_index", None)
            if log_index_val is not None:
                log_index = str(log_index_val)
            integrated_val = getattr(inner, "integrated_time", None)
            if integrated_val is not None:
                # sigstore-python's protobuf carries integrated_time as an int
                # (seconds-since-epoch); normalize to ISO. Tolerate a pre-formatted string.
                if isinstance(integrated_val, int | float):
                    integrated_time = (
                        datetime.fromtimestamp(int(integrated_val), tz=UTC).isoformat().replace("+00:00", "Z")
                    )
                else:
                    integrated_time = str(integrated_val)
            log_id_obj = getattr(inner, "log_id", None)
            if log_id_obj is not None:
                key_id = getattr(log_id_obj, "key_id", None)
                if isinstance(key_id, bytes):
                    log_key_id = key_id.hex()
                elif key_id is not None:
                    log_key_id = str(key_id)
            kind_val = getattr(inner, "kind_version", None)
            if kind_val is not None:
                entry_kind = getattr(kind_val, "kind", "") or ""
        except AttributeError, ValueError, TypeError:
            pass

    return log_key_id, log_index, integrated_time, entry_kind


def _translate_policy(p: GitHubWorkflowPolicy) -> sigstore_policy.VerificationPolicy:
    """Convert a TAP-side policy descriptor into the equivalent sigstore-python policy.

    Spec: req-sigstore-core-policy-1, req-sigstore-core-policy-2.
    """
    predicates: list[sigstore_policy.VerificationPolicy] = [
        sigstore_policy.OIDCIssuer(p.oidc_issuer),
        sigstore_policy.GitHubWorkflowRepository(p.github_repository),
    ]
    if p.workflow_identity_uri:
        predicates.append(sigstore_policy.Identity(identity=p.workflow_identity_uri, issuer=p.oidc_issuer))
    if p.workflow_ref:
        predicates.append(sigstore_policy.GitHubWorkflowRef(p.workflow_ref))
    if p.workflow_sha:
        predicates.append(sigstore_policy.GitHubWorkflowSHA(p.workflow_sha))
    if p.build_signer_digest:
        predicates.append(sigstore_policy.OIDCBuildSignerDigest(p.build_signer_digest))
    return sigstore_policy.AllOf(predicates)


def _log_entry_inner(bundle: Bundle) -> Any:
    """Return the protobuf-backed inner of the bundle's transparency-log entry.

    sigstore-python 4.x wraps the Rekor entry in a ``TransparencyLogEntry``
    whose fields (``log_index``, ``integrated_time``, ``log_id``,
    ``kind_version``, ``inclusion_proof``) live on a ``._inner`` pydantic
    model rather than on the wrapper directly (pre-4.x exposed them on the
    wrapper). Reaching into ``._inner`` is the upstream-containment seam this
    module exists to own: if sigstore-python shifts the shape again, this one
    function changes. Returns ``None`` when no entry is present.
    """
    try:
        entry = bundle.log_entry
    except Exception:  # noqa: BLE001  # bundle may not expose log_entry at all
        return None
    if entry is None:
        return None
    return getattr(entry, "_inner", entry)


def _has_rekor_proof(bundle: Bundle) -> bool:
    """True iff the bundle carries a Rekor transparency-log inclusion proof.

    Spec: req-sigstore-core-verify-5 (Rekor-Backed Only).
    """
    inner = _log_entry_inner(bundle)
    if inner is None:
        return False
    return getattr(inner, "log_index", None) is not None


def verify_bundle(
    body: bytes,
    bundle_bytes: bytes,
    *,
    policy: VerificationPolicy,
    run_context: RunContext,
) -> VerificationResult:
    """Verify a Sigstore signature bundle against the given policy.

    Spec: req-sigstore-core-verify (canonical function),
    req-sigstore-core-verify-3 (never raises on verification failure),
    req-sigstore-core-verify-4 (failure code surfaced),
    req-sigstore-core-verify-5 (Rekor-backed only),
    req-sigstore-core-verify-9 (TUF cache in the run's scratch).

    Args:
        body: The artifact bytes being verified (the signed content).
        bundle_bytes: The Sigstore bundle JSON bytes (the .bundle file contents).
        policy: A TAP-side policy descriptor — currently only ``GitHubWorkflowPolicy``.
        run_context: The calling run's context (``ctx``). The first verification in a worker
            fetches the TUF trust root into that run's ``ctx.scratch_env()``.

    Returns:
        A ``VerificationResult``. A parseable-but-failed bundle never raises;
        ``signature_verified`` is set to ``False`` with ``failure_code`` populated.

    Raises:
        TypeError: ``run_context`` is not a run context (a caller error).
    """
    run = _checked_run_context(run_context)
    verified_at = _utc_now_iso()
    result = VerificationResult(signature_verified=None, verified_at=verified_at)

    # Parse the bundle. Parse failure is a distinct outcome from verification
    # failure: signature_verified stays None.
    try:
        bundle = Bundle.from_json(bundle_bytes)
    except (InvalidBundle, ValueError, KeyError) as exc:
        result.failure_code = "bundle_parse"
        result.failure_detail = str(exc) or type(exc).__name__
        return result

    result.parsed_bundle = bundle
    result.signed_by = _signed_by_from_cert(bundle)
    result.signing_issuer = _signing_issuer_from_cert(bundle)
    log_key_id, log_index, integrated_time, entry_kind = _extract_log_data(bundle)
    result.log_key_id = log_key_id
    result.rekor_log_index = log_index
    result.integrated_time = integrated_time
    result.entry_kind = entry_kind
    # v0 only encounters the public-good Rekor instance; rekor_log_url is the
    # display origin, not part of identity.
    result.rekor_log_url = PUBLIC_GOOD_REKOR_URL

    # Rekor-only fence: bundles without a transparency-log inclusion proof
    # (e.g. RFC3161 timestamp-only) fail v0 verification.
    if not _has_rekor_proof(bundle):
        result.signature_verified = False
        result.failure_code = "no_rekor_proof"
        result.failure_detail = (
            "bundle parsed but contains no Rekor inclusion proof; RFC3161 timestamp-only verification is deferred"
        )
        return result

    try:
        sigstore_pol = _translate_policy(policy)
        _get_verifier(run).verify_artifact(body, bundle=bundle, policy=sigstore_pol)
    except Exception as exc:  # noqa: BLE001  # see req-sigstore-core-verify-3
        result.signature_verified = False
        result.failure_code = _classify_failure(exc)
        result.failure_detail = str(exc) or type(exc).__name__
        return result

    result.signature_verified = True
    return result


def _classify_failure(exc: BaseException) -> str:
    """Map a sigstore-python verification exception to a v0 failure_code tag.

    The mapping is best-effort: sigstore-python's exception hierarchy is
    not part of TAP's stable surface, so we match by class name strings.
    Unknown exceptions land in ``unexpected``.
    """
    name = type(exc).__name__
    if "Policy" in name or "Identity" in name:
        return "policy_mismatch"
    if "Cert" in name or "Chain" in name:
        return "cert_chain"
    if "Rekor" in name or "Inclusion" in name or "Transparency" in name:
        return "rekor_proof"
    if "Signature" in name:
        return "signature"
    return "unexpected"


# Substrings of sigstore-python's plain ``VerificationError`` messages, mapped to
# failure codes. sigstore-python raises one exception class for nearly every
# failure, so the class-name match in ``_classify_failure`` cannot tell them
# apart. Matched against the lower-cased message, first hit wins.
_DSSE_MESSAGE_CODES: tuple[tuple[str, str], ...] = (
    ("invalid log entry", "rekor_proof"),
    ("log entry", "rekor_proof"),
    ("sct", "cert_chain"),
    ("certificate", "cert_chain"),
    ("signing cert", "cert_chain"),
    ("not enough sources of verified time", "rekor_proof"),
    ("signature", "signature"),
)


def _classify_dsse_failure(exc: BaseException) -> str:
    """Failure code for an exception raised by ``Verifier.verify_dsse``."""
    code = _classify_failure(exc)
    if code != "unexpected" or type(exc).__name__ != "VerificationError":
        return code
    message = str(exc).lower()
    for needle, mapped in _DSSE_MESSAGE_CODES:
        if needle in message:
            return mapped
    return code


def verify_dsse_bundle(
    bundle_bytes: bytes,
    *,
    policy: VerificationPolicy,
    run_context: RunContext,
    expected_payload_type: str | None = IN_TOTO_PAYLOAD_TYPE,
) -> DsseVerificationResult:
    """Verify a Sigstore bundle carrying a DSSE envelope and return its payload.

    Spec: req-sigstore-core-dsse (canonical DSSE function),
    req-sigstore-core-dsse-3 (never raises on verification failure),
    req-sigstore-core-dsse-4 (failure code surfaced),
    req-sigstore-core-dsse-5 (Rekor-backed only),
    req-sigstore-core-dsse-6 (policy parity), req-sigstore-core-dsse-7 (payloadType),
    req-sigstore-core-dsse-11 (TUF cache in the run's scratch).

    Unlike ``verify_bundle`` there is no ``body`` argument: the signed content IS
    the envelope payload, which this function returns once the signature, cert
    chain, Rekor inclusion proof, log-entry consistency and policy all hold.

    Args:
        bundle_bytes: The Sigstore bundle JSON bytes (v0.3 with ``dsseEnvelope``).
        policy: A TAP-side policy descriptor (``GitHubWorkflowPolicy``).
        run_context: The calling run's context (``ctx``), as for ``verify_bundle``.
        expected_payload_type: The DSSE ``payloadType`` the caller will accept
            (default: in-toto). ``None`` disables the check; sigstore-python itself
            does not validate it, and the type is signed (it is part of the DSSE PAE).

    Returns:
        A ``DsseVerificationResult``; never raises on a parseable bundle.

    Raises:
        TypeError: ``run_context`` is not a run context (a caller error).
    """
    run = _checked_run_context(run_context)
    result = DsseVerificationResult(signature_verified=None, verified_at=_utc_now_iso())

    try:
        bundle = Bundle.from_json(bundle_bytes)
    except (InvalidBundle, ValueError, KeyError) as exc:
        result.failure_code = "bundle_parse"
        result.failure_detail = str(exc) or type(exc).__name__
        return result

    result.parsed_bundle = bundle
    result.signed_by = _signed_by_from_cert(bundle)
    result.signing_issuer = _signing_issuer_from_cert(bundle)
    result.build_signer_digest = _build_signer_digest_from_cert(bundle)
    log_key_id, log_index, integrated_time, entry_kind = _extract_log_data(bundle)
    result.log_key_id = log_key_id
    result.rekor_log_index = log_index
    result.integrated_time = integrated_time
    result.entry_kind = entry_kind
    result.rekor_log_url = PUBLIC_GOOD_REKOR_URL

    if getattr(bundle, "_dsse_envelope", None) is None:
        result.signature_verified = False
        result.failure_code = "no_dsse_envelope"
        result.failure_detail = "bundle parsed but carries a message signature, not a DSSE envelope; use verify_bundle"
        return result

    if not _has_rekor_proof(bundle):
        result.signature_verified = False
        result.failure_code = "no_rekor_proof"
        result.failure_detail = (
            "bundle parsed but contains no Rekor inclusion proof; RFC3161 timestamp-only verification is deferred"
        )
        return result

    try:
        sigstore_pol = _translate_policy(policy)
        # Check the policy against the cert first so an identity mismatch is
        # reported as policy_mismatch rather than whatever sigstore-python's
        # generic VerificationError text happens to say. verify_dsse re-applies
        # it, so this is a classification aid, not a second source of truth.
        try:
            sigstore_pol.verify(bundle.signing_certificate)
        except Exception as exc:  # noqa: BLE001  # see req-sigstore-core-dsse-3
            result.signature_verified = False
            result.failure_code = "policy_mismatch"
            result.failure_detail = str(exc) or type(exc).__name__
            return result
        payload_type, payload = _get_verifier(run).verify_dsse(bundle, sigstore_pol)
    except Exception as exc:  # noqa: BLE001  # see req-sigstore-core-dsse-3
        result.signature_verified = False
        result.failure_code = _classify_dsse_failure(exc)
        result.failure_detail = str(exc) or type(exc).__name__
        return result

    if expected_payload_type is not None and payload_type != expected_payload_type:
        result.signature_verified = False
        result.failure_code = "payload_type_mismatch"
        result.failure_detail = f"envelope payloadType {payload_type!r} is not the expected {expected_payload_type!r}"
        return result

    result.signature_verified = True
    result.payload_type = payload_type
    result.payload = bytes(payload)
    return result
