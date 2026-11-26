# -*- coding: utf-8 -*-
"""The receipt must be the shape modelcontextprotocol/registry #1404 actually defines.

This file replaces an earlier version that asserted our own idea of the shape.
Measured 2026-11-26 against the PR's own draft schema
(docs/reference/server-json/draft/server.schema.json at 9c9b76e1, copied into
tests/fixtures/pr1404-server.schema.json):

  - the _meta value is a plain ARRAY of receipts, not {profile, receipts}
  - scan_scope is a non-empty ARRAY
  - scanned_artifact_digest is REQUIRED and must match ^[a-z0-9]+:[a-f0-9]+$
  - verdict is one of clean / warnings / findings / inconclusive
  - an inconclusive verdict requires one of five machine-readable reasons
  - evidence_ref has format: uri, so "a,b" is invalid

Every one of those was violated by the previous emitter, so "a consumer that
implements #1404 can read us" was false. Now it is checked against the schema.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import jsonschema

from canari.receipt import receipt_from_payload, registry_meta, VERDICT_MAP

SCHEMA = os.path.join(HERE, "tests", "fixtures", "pr1404-server.schema.json")
DOC = {"$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
       "name": "com.example/demo", "description": "demo", "version": "1.0.0"}


def payload(verdict="pass", sha="a" * 64, checks=None, **subj):
    subject = {"name": "demo", "version": "1.0.0", "registry": "npm",
               "artifact_sha256": sha}
    subject.update(subj)
    return {"subject": subject, "verdict": verdict, "scenario_sha256": "b" * 64,
            "generated_at": "2026-11-24T00:00:00Z",
            "expires_at": "2026-12-08T00:00:00Z",
            "evidence_refs": ["npm-packument:demo"],
            "checks": checks if checks is not None else [
                {"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t"}]}


def validate(receipts):
    doc = dict(DOC)
    doc["_meta"] = registry_meta(receipts)
    jsonschema.validate(doc, json.load(open(SCHEMA, encoding="utf-8")))


def test_every_verdict_produces_a_valid_receipt():
    for raw in ("pass", "pass-with-findings", "fail", "error", "unsupported"):
        r = receipt_from_payload(payload(verdict=raw))
        assert r is not None, raw
        validate([r])


def test_the_scope_is_an_array_of_strings():
    r = receipt_from_payload(payload())
    assert isinstance(r["scan_scope"], list) and r["scan_scope"]
    assert all(isinstance(x, str) for x in r["scan_scope"])


def test_the_digest_is_algorithm_colon_hex():
    r = receipt_from_payload(payload())
    algo, _, hexpart = r["scanned_artifact_digest"].partition(":")
    assert algo == "sha256" and len(hexpart) == 64


def test_a_record_without_a_digest_is_not_representable():
    """Required field: a receipt that floats free of bytes is exactly what the
    proposal forbids, so we decline to emit one rather than fill a placeholder."""
    r = receipt_from_payload(payload(sha="0" * 64,
                                     checks=[{"id": "L1.1_REGISTRY_PRESENT",
                                              "verdict": "pass", "tool": "t"}]))
    assert r is None


def test_a_declared_commit_is_a_usable_content_address():
    p = payload(sha="0" * 64, checks=[
        {"id": "L0.2_DECLARED_COMMIT", "verdict": "pass", "tool": "t",
         "evidence_ref": "dsh-so:commit=" + "c" * 40}])
    p["subject"]["registry"] = "dsh-registry"
    r = receipt_from_payload(p)
    assert r["scanned_artifact_digest"] == "git:" + "c" * 40
    validate([r])


def test_inconclusive_carries_one_of_the_five_reasons():
    for raw in ("error", "unsupported"):
        r = receipt_from_payload(payload(verdict=raw))
        assert r["verdict"] == "inconclusive"
        assert r["inconclusive_reason"] in (
            "artifact_digest_mismatch", "unsupported_package_type",
            "scope_excludes_handler_validation", "evidence_unavailable", "stale_scan")


def test_evidence_ref_is_a_uri():
    r = receipt_from_payload(payload())
    assert r["evidence_ref"].startswith("urn:canari:evidence:")


def test_fail_keeps_its_severity_in_an_extension_field():
    r = receipt_from_payload(payload(verdict="fail"))
    assert r["verdict"] == "findings"       # the only enum slot for a bad result
    assert r["severity"] == "unsafe"        # so the strength is not lost
    assert r["canari_verdict"] == "fail"


def test_meta_is_an_array_and_drops_unrepresentable_entries():
    good = receipt_from_payload(payload())
    bad = receipt_from_payload(payload(sha="0" * 64,
                                       checks=[{"id": "L1.1_REGISTRY_PRESENT",
                                                "verdict": "pass", "tool": "t"}]))
    block = registry_meta([good, bad])
    assert isinstance(block["io.modelcontextprotocol.registry/security-scan"], list)
    assert len(block["io.modelcontextprotocol.registry/security-scan"]) == 1


def test_the_attestation_is_carried_verbatim():
    bundle = {"envelope": {"payload": "x"}, "payload": {"verdict": "pass"}}
    r = receipt_from_payload(payload(), bundle=bundle)
    assert r["attestation_envelope"] == bundle
    validate([r])