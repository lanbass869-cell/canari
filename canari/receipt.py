# -*- coding: utf-8 -*-
"""receipt.py - project a Canari attestation into the registry security-scan receipt.

Shape source: modelcontextprotocol/registry #1404, the converged v1 proposal
(an optional `io.modelcontextprotocol.registry/security-scan` extension under
`_meta`). Field names are copied from that thread on purpose: a consumer that
implements #1404 must be able to read us without knowing Canari exists.

The one rule that matters for honesty is the render invariant the thread keeps
repeating: a client must not show "clean" unless the receipt binds to the
current artifact digest. We enforce it here instead of trusting the reader -
`clean` is only emitted when we really hashed bytes. A record that only proves
"the name exists in a registry" is `inconclusive`, never `clean`.
"""
import json

SCANNER = "canari"
PROFILE = "registry-1404/v1"

# #1404 enum values. We produce a signed record ourselves, so we are a third party
# relative to the publisher: third-party-attested is the honest value.
ATTESTATION_KIND = "third-party-attested"

# How strongly does this registry bind a coordinate to one set of bytes? Three tiers,
# each verified against that registry's own code or policy on 2026-11-25:
#   immutable          the bytes behind (name, version) can never change
#   version-removable  the version can be unpublished and re-created later
#   name-recreatable   the whole package can be removed, then re-created
#   unknown            not documented and not measured
# See docs/research/immutability-matrix-20261125.md for the evidence per ecosystem.
IMMUTABILITY = {
    # Keys must be the exact subject.registry strings written by the ingest layer.
    # Real bundles say "dsh-registry" (5,548 of them on disk on 2026-11-25), never
    # "dsh" - the old key was dead and every dsh receipt silently fell through to
    # the unknown default. "dsh" is kept only for callers that already used it.
    "pypi": "immutable",
    "mcp-registry": "immutable",
    "npm": "name-recreatable",
    "dsh-registry": "unknown",
    "dsh": "unknown",
}

# Canari verdict -> receipt verdict.
VERDICT_MAP = {
    "pass": "clean",
    "pass-with-findings": "findings",
    "fail": "unsafe",
    "error": "error",
    "unsupported": "inconclusive",
}

# Scope: what the checks actually covered.
SCOPE_ARTIFACT = "artifact_bytes"
SCOPE_ENDPOINT = "endpoint_only"
SCOPE_METADATA = "metadata_only"


def _s(value):
    return value if isinstance(value, str) else ""


def scope_of(payload):
    """What did this record actually cover?

    artifact_bytes  - we hashed the package bytes ourselves (L2.1 / L3.1)
    endpoint_only   - only the live endpoint was observed
    metadata_only   - registry listing / metadata checks only
    """
    ids = {c.get("id") for c in (payload.get("checks") or [])}
    if ids & {"L2.1_ARTIFACT_HASH", "L3.1_STATIC_SCAN"}:
        return SCOPE_ARTIFACT
    if ids & {"L2.7_PLUGIN_SECURITY_REF", "L2.8_PLUGIN_INSTALL_REF"}:
        return SCOPE_ENDPOINT
    return SCOPE_METADATA


def _has_digest(payload):
    sha = _s((payload.get("subject") or {}).get("artifact_sha256"))
    if not sha or set(sha) == {"0"}:
        return False
    return len(sha) == 64


def receipt_from_payload(payload, bundle=None, policy="default"):
    """One receipt dict in the #1404 shape.

    `bundle` (the full {envelope, payload}) is carried through as `attestation`
    so a reader can verify offline without a second request.
    """
    subject = payload.get("subject") or {}
    verdict = _s(payload.get("verdict"))
    scope = scope_of(payload)

    mapped = VERDICT_MAP.get(verdict, "inconclusive")
    # The render invariant, enforced at the producer.
    if mapped == "clean" and not (_has_digest(payload) and scope == SCOPE_ARTIFACT):
        mapped = "inconclusive"

    ref = "%s:%s" % (subject.get("registry", "?"), subject.get("name", "?"))
    if subject.get("version"):
        ref += "@" + str(subject["version"])

    receipt = {
        "scanner": SCANNER,
        "scanner_version": _scanver(),
        "rule_set_ref": _s(payload.get("scenario_sha256")),
        "policy_profile": policy,
        "scanned_artifact_ref": ref,
        "scanned_artifact_digest": "sha256:" + _s(subject.get("artifact_sha256"))
                                   if _has_digest(payload) else None,
        "scan_scope": scope,
        "verdict": mapped,
        "scanned_at": _s(payload.get("generated_at")),
        "freshness_expires_at": _s(payload.get("expires_at")),
        "evidence_ref": ",".join(payload.get("evidence_refs") or []) or None,
        "evidence_digest": _payload_digest(payload),
        "attestation": ATTESTATION_KIND,
        # What does pinning this version actually guarantee? A consumer cannot tell from
        # a package.json or a requirements.txt, so the receipt has to say it.
        "registry_immutability": IMMUTABILITY.get(subject.get("registry") or "", "unknown"),
    }
    if scope != SCOPE_ARTIFACT:
        # Make the gap machine-readable instead of leaving it to prose
        # (the #1273 thread asked for exactly this).
        receipt["scope_excludes_handler_validation"] = True
        receipt["inconclusive_reason"] = ("no artifact bytes hashed; only %s checks ran"
                                          % scope)
    if bundle:
        receipt["attestation_envelope"] = bundle
        receipt["attestation_envelope_encoding"] = "dsse-envelope+in-toto-statement/v1"
    return receipt


def _scanver():
    try:
        from canari import __version__
        return __version__
    except Exception:
        return "unknown"


def _payload_digest(payload):
    import hashlib
    blob = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def registry_meta(receipts):
    """The `_meta` block a publisher pastes into server.json."""
    return {"io.modelcontextprotocol.registry/security-scan": {
        "profile": PROFILE, "receipts": receipts}}
