# -*- coding: utf-8 -*-
"""A check with nothing to evaluate must not veto the whole record.

canari-mcp 0.1.5 shipped 893 attestations whose only non-pass row was
L2.5_METADATA_ANOMALY = skip ("first scan of this component; no baseline to
compare"). Because _record_verdict treats skip as unresolved, every one of those
records came out "unsupported" and the gate answered BLOCK for all 893.

That is not a data problem and not a freshness problem: it is the difference
between "we tried and could not check" (skip) and "there is nothing here to
check" (not applicable). A first scan has no baseline, so nothing is missing.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.baseline import _record_verdict

SHA = "a" * 64


def row(verdict, evidence=None, cid="L2.1_ARTIFACT_HASH"):
    r = {"id": cid, "verdict": verdict}
    if evidence:
        r["evidence_ref"] = evidence
    return r


def base():
    return [row("pass"), row("pass", cid="L1.1_REGISTRY_PRESENT")]


def test_not_applicable_does_not_veto():
    checks = base() + [row("not_applicable", "first scan; no baseline",
                           cid="L2.5_METADATA_ANOMALY")]
    assert _record_verdict(checks, SHA) == "pass"


def test_skip_still_vetoes():
    checks = base() + [row("skip", "empty corpus", cid="L2.6_TYPOSQUATTING")]
    assert _record_verdict(checks, SHA) == "unsupported"


def test_unsupported_still_vetoes():
    checks = base() + [row("unsupported", "cadence not evaluated", cid="L2.4_RELEASE_CADENCE")]
    assert _record_verdict(checks, SHA) == "unsupported"


def test_error_still_vetoes():
    checks = base() + [row("error", "boom", cid="L2.6_TYPOSQUATTING")]
    assert _record_verdict(checks, SHA) == "error"


def test_fail_beats_not_applicable():
    checks = base() + [row("fail", cid="L2.1_ARTIFACT_HASH"),
                       row("not_applicable", "no baseline", cid="L2.5_METADATA_ANOMALY")]
    assert _record_verdict(checks, SHA) == "fail"


def test_finding_with_not_applicable_is_pass_with_findings():
    checks = base() + [row("pass", "finding: maintainer count changed",
                           cid="L2.5_METADATA_ANOMALY")]
    assert _record_verdict(checks, SHA) == "pass-with-findings"


def test_missing_artifact_hash_is_still_fail():
    assert _record_verdict(base(), None) == "fail"


def test_the_exact_row_that_broke_0_1_5_now_passes():
    """The literal check set from the shipped 0.1.5 bundles."""
    checks = [
        row("pass", cid="L1.1_REGISTRY_PRESENT"),
        row("pass", cid="L2.1_ARTIFACT_HASH"),
        row("pass", cid="L2.4_RELEASE_CADENCE"),
        row("not_applicable", "first scan of this component; no baseline to compare",
            cid="L2.5_METADATA_ANOMALY"),
        row("pass", cid="L2.6_TYPOSQUATTING"),
    ]
    assert _record_verdict(checks, SHA) == "pass"
