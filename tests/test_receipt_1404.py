# -*- coding: utf-8 -*-
"""The receipt must be readable by a stranger, and must never lie about "clean".

Shape: registry #1404. The invariant that thread keeps repeating is that a
client must not render `clean` unless the receipt binds to the current artifact
digest. We enforce it at the producer, so a reader that trusts the field cannot
be misled by us.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.receipt import receipt_from_payload, registry_meta, VERDICT_MAP

SHA = "a" * 64
REQUIRED = ["scanner", "scanner_version", "rule_set_ref", "policy_profile",
            "scanned_artifact_ref", "scanned_artifact_digest", "scan_scope",
            "verdict", "scanned_at", "freshness_expires_at", "evidence_ref",
            "evidence_digest", "attestation"]


def payload(verdict="pass", sha=SHA, checks=None, **subj):
    subject = {"name": "demo", "version": "1.0.0", "registry": "npm",
               "artifact_sha256": sha}
    subject.update(subj)
    return {
        "subject": subject,
        "verdict": verdict,
        "scenario_sha256": "b" * 64,
        "generated_at": "2026-11-24T00:00:00Z",
        "expires_at": "2026-12-08T00:00:00Z",
        "evidence_refs": ["npm-packument:demo"],
        "checks": checks if checks is not None else [
            {"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "t"},
            {"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t"},
        ],
    }


def test_all_required_fields_are_present_and_named():
    r = receipt_from_payload(payload(), bundle={"envelope": {}, "payload": {}})
    for field in REQUIRED:
        assert field in r, field
    # no stray Canari-isms that a #1404 reader would not know
    assert r["scanner"] == "canari"
    assert r["scan_scope"] == "artifact_bytes"


def test_clean_requires_a_real_digest():
    r = receipt_from_payload(payload(sha="0" * 64,
                                     checks=[{"id": "L1.1_REGISTRY_PRESENT",
                                              "verdict": "pass", "tool": "t"}]))
    assert r["verdict"] == "inconclusive", r
    assert r["scanned_artifact_digest"] is None
    assert r["scope_excludes_handler_validation"] is True
    assert r["inconclusive_reason"]


def test_clean_requires_artifact_scope():
    """A pass built on metadata only must not read as clean."""
    r = receipt_from_payload(payload(checks=[{"id": "L1.1_REGISTRY_PRESENT",
                                              "verdict": "pass", "tool": "t"}]))
    assert r["scan_scope"] == "metadata_only"
    assert r["verdict"] == "inconclusive"


def test_verdict_mapping():
    cases = {
        "pass": "clean",
        "pass-with-findings": "findings",
        "fail": "unsafe",
        "error": "error",
        "unsupported": "inconclusive",
    }
    for src, want in cases.items():
        got = receipt_from_payload(payload(verdict=src))["verdict"]
        assert got == want, (src, got)


def test_unsupported_without_digest_is_inconclusive():
    r = receipt_from_payload(payload(verdict="unsupported", sha="0" * 64,
                                     checks=[{"id": "L2.0_ARTIFACT_UNVERIFIED",
                                              "verdict": "unsupported", "tool": "t"}]))
    assert r["verdict"] == "inconclusive"
    assert r["scanned_artifact_digest"] is None


def test_meta_block_uses_the_reverse_dns_namespace():
    r = receipt_from_payload(payload())
    meta = registry_meta([r])
    key = "io.modelcontextprotocol.registry/security-scan"
    assert key in meta
    assert meta[key]["receipts"][0]["verdict"] == "clean"


def test_attestation_is_carried_verbatim():
    bundle = {"envelope": {"payload": "x"}, "payload": {"verdict": "pass"}}
    r = receipt_from_payload(payload(), bundle=bundle)
    assert r["attestation"] in ("publisher-asserted", "registry-attested", "third-party-attested")
    assert r["attestation_envelope"] == bundle


def test_registry_immutability_is_stated_per_ecosystem():
    # The tier comes from docs/research/immutability-matrix-20261125.md, where each
    # value is backed by that registry's own code or published policy.
    # ★2026-11-25: the keys are the exact strings the ingest layer writes. Real
    # dsh bundles say "dsh-registry"; asserting only "dsh" let a dead mapping pass
    # while all 5,548 dsh receipts fell through to the unknown default.
    expected = {
        "pypi": "immutable",
        "mcp-registry": "immutable",
        "npm": "name-recreatable",
        "dsh-registry": "unknown",
        "dsh": "unknown",
    }
    for registry, tier in expected.items():
        r = receipt_from_payload(payload(registry=registry))
        assert r["registry_immutability"] == tier, (registry, r["registry_immutability"])


def test_an_unknown_registry_is_not_assumed_immutable():
    r = receipt_from_payload(payload(registry="some-future-registry"))
    assert r["registry_immutability"] == "unknown"
