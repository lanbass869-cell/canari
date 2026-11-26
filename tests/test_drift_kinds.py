# -*- coding: utf-8 -*-
"""Only some same-version differences are "silent changes", and most are not ours.

Measured on drift-20261126: 200 rows were reported as silent changes under a
fixed version. Every one of them was our instrument moving, not an artifact:
193 npm rows went not_applicable -> pass once a metadata baseline existed, 6 mcp
rows went null -> pass when L1.2 was added, and 1 dsh row went unsupported ->
pass when upstream published a security record. A paper that reported "200
silent changes" from that file would have been wrong by 100%.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.drift import _change_kind, compute_drift
from canari.signing import load_or_generate_keypair, sign_attestation


def _att(name, checks, sha="a" * 64, at="2026-11-20T00:00:00Z"):
    return {"subject": {"name": name, "version": "1.0.0", "registry": "npm",
                        "artifact_sha256": sha},
            "verdict": "pass", "scenario_sha256": "b" * 64,
            "generated_at": at, "expires_at": "2099-01-01T00:00:00Z",
            "evidence_refs": ["x"],
            "checks": [{"id": k, "verdict": v, "tool": "t"} for k, v in checks.items()]}


def _store(tmp_path, pairs):
    store = tmp_path / "store"
    att = store / "attestations"
    att.mkdir(parents=True)
    signer, _p, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    for i, p in enumerate(pairs):
        (att / ("g%d.bundle.json" % i)).write_text(
            json.dumps(sign_attestation(p, signer)), encoding="utf-8")
    return store


def test_kind_classification():
    assert _change_kind(None, "pass") == "instrument_added"
    assert _change_kind("not_applicable", "pass") == "instrument_matured"
    assert _change_kind("unsupported", "pass") == "evidence_appeared"
    assert _change_kind("pass", "fail") == "verdict_moved"


def test_a_baseline_appearing_is_not_a_silent_change(tmp_path):
    store = _store(tmp_path, [
        _att("pkg", {"L2.5_METADATA_ANOMALY": "not_applicable",
                     "L2.1_ARTIFACT_HASH": "pass"}, at="2026-11-20T00:00:00Z"),
        _att("pkg", {"L2.5_METADATA_ANOMALY": "pass",
                     "L2.1_ARTIFACT_HASH": "pass"}, at="2026-11-21T00:00:00Z")])
    rep = compute_drift(str(store))
    assert rep["silent_changes"] == []
    assert len(rep["instrument_changes"]) == 1
    assert rep["instrument_changes"][0]["change_kinds"]["L2.5_METADATA_ANOMALY"] == "instrument_matured"


def test_a_check_going_pass_to_fail_is_a_silent_change(tmp_path):
    store = _store(tmp_path, [
        _att("pkg", {"L2.1_ARTIFACT_HASH": "pass"}, at="2026-11-20T00:00:00Z"),
        _att("pkg", {"L2.1_ARTIFACT_HASH": "fail"}, at="2026-11-21T00:00:00Z")])
    rep = compute_drift(str(store))
    assert len(rep["silent_changes"]) == 1
    assert rep["silent_changes"][0]["change_kinds"]["L2.1_ARTIFACT_HASH"] == "verdict_moved"


def test_a_changed_hash_is_still_a_silent_change(tmp_path):
    store = _store(tmp_path, [
        _att("pkg", {"L2.1_ARTIFACT_HASH": "pass"}, sha="a" * 64, at="2026-11-20T00:00:00Z"),
        _att("pkg", {"L2.1_ARTIFACT_HASH": "pass"}, sha="c" * 64, at="2026-11-21T00:00:00Z")])
    rep = compute_drift(str(store))
    assert len(rep["silent_changes"]) == 1
    assert rep["silent_changes"][0]["hash_changed"] is True