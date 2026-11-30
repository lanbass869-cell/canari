# -*- coding: utf-8 -*-
"""The record names its ruler: policy and build digests, and what they buy."""
import copy
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canari import policy
from canari.baseline import _record_verdict


def test_policy_digest_is_stable():
    assert policy.policy_digest() == policy.policy_digest()
    assert policy.policy_digest().startswith("sha256:")


def test_policy_digest_moves_with_the_fold():
    other = copy.deepcopy(policy.VERDICT_POLICY)
    other["unresolved_statuses"] = ["unsupported", "error"]   # drop "skip"
    assert policy.policy_digest(other) != policy.policy_digest()


def test_build_digest_moves_with_the_emitters(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.py").write_text("y = 2\n")
    mods = ("a.py", "b.py")
    first = policy.build_digest(str(tmp_path), mods)
    (tmp_path / "b.py").write_text("y = 3\n")
    assert policy.build_digest(str(tmp_path), mods) != first
    # line endings are a checkout artefact, not a rule
    (tmp_path / "b.py").write_bytes(b"y = 3\r\n")
    assert policy.build_digest(str(tmp_path), mods) == policy.build_digest(str(tmp_path), mods)


def test_missing_module_is_not_silently_skipped(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    with_missing = policy.build_digest(str(tmp_path), ("a.py", "gone.py"))
    without = policy.build_digest(str(tmp_path), ("a.py",))
    assert with_missing != without


@pytest.mark.parametrize("checks,sha,want", [
    ([], "a" * 64, "pass"),
    ([], "", "fail"),
    ([{"verdict": "fail"}], "a" * 64, "fail"),
    ([{"verdict": "error"}], "a" * 64, "error"),
    ([{"verdict": "skip"}], "a" * 64, "unsupported"),
    ([{"verdict": "unsupported"}], "a" * 64, "unsupported"),
    ([{"verdict": "not_applicable"}], "a" * 64, "pass"),
    ([{"verdict": "pass", "evidence_ref": "finding:x"}], "a" * 64, "pass-with-findings"),
    ([{"verdict": "not_applicable", "evidence_ref": "finding:x"}], "a" * 64,
     "pass-with-findings"),
])
def test_fold_keeps_its_history(checks, sha, want):
    assert policy.recompute_verdict(checks, sha) == want
    # the wrapper on baseline must agree: one implementation, not two
    assert _record_verdict(checks, sha) == want


def _record(**over):
    rec = {
        "subject": {"artifact_sha256": "a" * 64},
        "checks": [{"verdict": "pass"}],
        "verdict": "pass",
        "checker": policy.checker_block("automation", "canari-m1", ["canari-m1/0.1"]),
    }
    rec.update(over)
    return rec


def test_attribution_reproduces_a_current_record():
    assert policy.attribution(_record()) == "reproduced"


def test_attribution_names_an_old_record_as_unattributable():
    rec = _record()
    del rec["checker"]["policy_digest"]
    assert policy.attribution(rec) == "unattributable"


def test_attribution_separates_fold_from_build():
    rec = _record()
    rec["checker"]["policy_digest"] = "sha256:" + "0" * 64
    assert policy.attribution(rec) == "different_fold"
    rec = _record()
    rec["checker"]["build_digest"] = "sha256:" + "0" * 64
    assert policy.attribution(rec) == "different_build"


def test_attribution_catches_a_verdict_that_does_not_follow_from_checks():
    assert policy.attribution(_record(verdict="fail")) == "mismatch"


def test_checker_block_carries_both_digests():
    block = policy.checker_block("automation", "canari-m1", ["t/0.1"])
    assert block["id"] == "canari-m1" and block["tools"] == ["t/0.1"]
    assert block["policy_digest"].startswith("sha256:")
    assert block["build_digest"].startswith("sha256:")


def test_digests_survive_signing_and_verification():
    """The field is only useful if it comes out of the envelope intact."""
    from canari.signing import generate_keypair, sign_attestation, verify_signed
    signer, pub = generate_keypair()
    att = {
        "_type": "https://agentcheck.dev/attestation/v0.1",
        "subject": {"name": "policy-test", "version": "1.0.0",
                    "registry": "npm", "artifact_sha256": "a" * 64},
        "host": {"class": "mcp", "host_version": "test-1"},
        "scenario_sha256": "b" * 64,
        "checks": [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "t/0.1"}],
        "verdict": "pass",
        "checker": policy.checker_block("automation", "canari-m1", ["canari-m1/0.1"]),
        "evidence_completeness": {"dropped_logs": 0, "missing_observers": [],
                                  "truncated_fields": []},
        "generated_at": "2026-11-30T00:00:00Z",
        "signature": {"envelope": "DSSE", "keyid": "", "sig": "",
                      "payload_type": "https://agentcheck.dev/attestation/v0.1"},
    }
    signed = sign_attestation(att, signer)
    ok, payload, err = verify_signed(signed["envelope"], pub.to_dict())
    assert ok, err
    assert payload["checker"]["policy_digest"] == policy.policy_digest()
    assert payload["checker"]["build_digest"] == policy.build_digest()
    assert policy.attribution(payload) == "reproduced"
