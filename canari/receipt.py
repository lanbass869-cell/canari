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
import re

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


def _content_digest(payload):
    """The content address this record actually binds to, or None.

    #1404 requires `scanned_artifact_digest` and refuses to represent a receipt
    without one - the whole point being that a verdict must join to exact
    bytes. So there are only two honest cases here:

      sha256  we downloaded the artifact and hashed it       -> "sha256:<hex>"
      git     the registry declares a source commit we read  -> "git:<sha1>"

    Anything else returns None, and receipt_from_payload() then returns None
    too. A registry listing with no bytes and no commit is not representable in
    this extension, and dressing it up as one would be exactly the inflation
    the proposal exists to prevent.
    """
    subject = payload.get("subject") or {}
    sha = _s(subject.get("artifact_sha256"))
    if len(sha) == 64 and set(sha) != {"0"}:
        try:
            int(sha, 16)
            return "sha256", sha.lower()
        except ValueError:
            pass
    for c in (payload.get("checks") or []):
        ref = _s(c.get("evidence_ref"))
        m = re.search(r"commit=([0-9a-fA-F]{40})", ref)
        if m:
            return "git", m.group(1).lower()
    return None


# What each scan actually evaluated, in #1404's vocabulary (open strings).
SCOPE_ARTIFACT = "package"
SCOPE_SOURCE = "source"
SCOPE_ENDPOINT = "endpoint"
SCOPE_METADATA = "registry-metadata"

# #1404 enum values.
VERDICT_MAP = {
    "pass": "clean",
    "pass-with-findings": "findings",
    "fail": "findings",          # severity carries the difference; see below
    "error": "inconclusive",
    "unsupported": "inconclusive",
}

# Which of the five machine-readable reasons fits when we cannot conclude.
REASON_MAP = {
    "error": "evidence_unavailable",
    "unsupported": "scope_excludes_handler_validation",
}


def scope_of(payload):
    """Which surfaces did this record actually evaluate?"""
    ids = {c.get("id") for c in (payload.get("checks") or [])}
    out = []
    if ids & {"L2.1_ARTIFACT_HASH", "L3.1_STATIC_SCAN"}:
        out.append(SCOPE_ARTIFACT)
    if ids & {"L0.2_DECLARED_COMMIT"}:
        out.append(SCOPE_SOURCE)
    if ids & {"L2.7_PLUGIN_SECURITY_REF", "L2.8_PLUGIN_INSTALL_REF"}:
        out.append(SCOPE_ENDPOINT)
    if not out:
        out.append(SCOPE_METADATA)
    return out


def receipt_from_payload(payload, bundle=None, policy="default"):
    """One receipt in the shape of modelcontextprotocol/registry #1404.

    Returns None when the record binds to no content digest: the proposal makes
    `scanned_artifact_digest` required precisely so a verdict cannot float free
    of the bytes it describes, and emitting a placeholder would defeat it.

    Differences from our own attestation vocabulary are carried as extra
    fields (`canari_verdict`, `severity`), which the schema allows because the
    receipt object is open.
    """
    subject = payload.get("subject") or {}
    digest = _content_digest(payload)
    if digest is None:
        return None
    algo, hexdigest = digest

    verdict = _s(payload.get("verdict"))
    mapped = VERDICT_MAP.get(verdict, "inconclusive")
    scope = scope_of(payload)

    ref = "%s:%s" % (subject.get("registry", "?"), subject.get("name", "?"))
    if subject.get("version"):
        ref += "@" + str(subject["version"])

    receipt = {
        "scanner": SCANNER,
        "scanner_version": _scanver(),
        "rule_set_ref": _s(payload.get("scenario_sha256")),
        "policy_profile": policy,
        "scanned_artifact_ref": ref,
        "scanned_artifact_digest": "%s:%s" % (algo, hexdigest),
        "scan_scope": scope,
        "verdict": mapped,
        "scanned_at": _s(payload.get("generated_at")),
        "freshness_expires_at": _s(payload.get("expires_at")),
        # The field is `format: uri`; a comma-joined list of evidence labels is
        # not a URI. Address the evidence set by digest instead.
        "evidence_ref": "urn:canari:evidence:" + _evidence_addr(payload),
        "evidence_digest": _payload_digest(payload),
        "attestation": ATTESTATION_KIND,
        "registry_immutability": IMMUTABILITY.get(subject.get("registry") or "", "unknown"),
        "canari_verdict": verdict,
    }
    if verdict == "fail":
        receipt["severity"] = "unsafe"
    if mapped == "inconclusive":
        receipt["inconclusive_reason"] = REASON_MAP.get(verdict, "evidence_unavailable")
    if bundle:
        receipt["attestation_envelope"] = bundle
        receipt["attestation_envelope_encoding"] = "dsse-envelope+in-toto-statement/v1"
    return receipt


def _evidence_addr(payload):
    """Stable address for the evidence set (not a claim about the artifact)."""
    import hashlib
    items = sorted(_s(x) for x in (payload.get("evidence_refs") or []))
    return hashlib.sha256("\n".join(items).encode("utf-8")).hexdigest()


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
    """The `_meta` block a publisher pastes into server.json.

    #1404 defines the value as a plain ARRAY of receipts, not a wrapper object
    with a profile and a receipts list. Validated against the PR's own
    server.schema.json in tests/test_receipt_1404.py.
    """
    return {"io.modelcontextprotocol.registry/security-scan":
            [r for r in receipts if r]}
