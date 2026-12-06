# -*- coding: utf-8 -*-
"""The store audit, and the ratchet that keeps it honest.

Two things are being tested: that each invariant fires on a bundle built to
violate it, and that the shipped store's only violations are the ones the
baseline admits. If the store gains a new class of defect, or the baseline
outlives its excuse, this file fails.
"""
import datetime
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import store_audit as sa

SNAPSHOT = os.path.join(HERE, "canari", "_snapshot", "attestations")
BASELINE = os.path.join(HERE, "audit-baseline.json")


def _bundle(tmp_path, **kw):
    payload = {
        "subject": {"name": kw.get("name", "x"), "registry": kw.get("registry", "npm"),
                    "artifact_sha256": kw.get("sha", "a" * 64)},
        "host": {"class": kw.get("host_class", "mcp"), "host_version": "1"},
        "checks": kw.get("checks", []),
        "verdict": kw.get("verdict", "pass"),
        "generated_at": kw.get("generated_at", "2026-12-01T00:00:00Z"),
        "expires_at": kw.get("expires_at", "2026-12-15T00:00:00Z"),
    }
    p = tmp_path / ("%s.bundle.json" % kw.get("fname", kw.get("name", "x")))
    p.write_text(json.dumps({"envelope": {}, "payload": payload}), encoding="utf-8")
    return str(tmp_path)


def test_fail_on_unknown_evidence_is_caught(tmp_path):
    store = _bundle(tmp_path, name="u", verdict="fail", checks=[
        {"id": "L2.8", "verdict": "fail",
         "evidence_ref": "installTest: level=L5 verdict=unknown state=unknown"}])
    v = sa.audit(store)
    assert [x["rule"] for x in v] == ["FAIL-ON-UNKNOWN"]


def test_unknown_state_also_counts_as_no_conclusion(tmp_path):
    store = _bundle(tmp_path, name="s", verdict="fail", checks=[
        {"id": "L2.8", "verdict": "fail",
         "evidence_ref": "installTest: verdict=unknown state=stale"}])
    assert [x["rule"] for x in sa.audit(store)] == ["FAIL-ON-UNKNOWN"]


def test_fail_verdict_needs_a_failing_check(tmp_path):
    store = _bundle(tmp_path, name="f", verdict="fail",
                    checks=[{"id": "L1", "verdict": "pass", "evidence_ref": "ok"}])
    assert "FAIL-WITHOUT-FAILING-CHECK" in [x["rule"] for x in sa.audit(store)]


def test_pass_verdict_cannot_hide_a_failing_check(tmp_path):
    store = _bundle(tmp_path, name="p", verdict="pass",
                    checks=[{"id": "L1", "verdict": "fail", "evidence_ref": "bad"}])
    assert "PASS-WITH-FAILING-CHECK" in [x["rule"] for x in sa.audit(store)]


def test_enum_and_digest_and_timestamp_rules(tmp_path):
    store = _bundle(tmp_path, name="e", host_class="mcp-server", sha="abc")
    rules = [x["rule"] for x in sa.audit(store)]
    assert "BAD-HOST-CLASS" in rules and "BAD-ARTIFACT-SHA" in rules


def test_expires_before_generated_is_caught(tmp_path):
    store = _bundle(tmp_path, name="t", generated_at="2026-12-10T00:00:00Z",
                    expires_at="2026-12-01T00:00:00Z")
    assert "EXPIRES-BEFORE-GENERATED" in [x["rule"] for x in sa.audit(store)]


def test_baseline_covers_then_expires(tmp_path):
    store = _bundle(tmp_path, name="b", verdict="fail", checks=[
        {"id": "L2.8", "verdict": "fail", "evidence_ref": "verdict=unknown"}])
    v = sa.audit(store)
    base = [{"rule": "FAIL-ON-UNKNOWN", "registry": "npm", "component": "b",
             "expires_on": "2026-12-09"}]
    un, cov, notes = sa.apply_baseline(v, base, today=datetime.date(2026, 12, 6))
    assert not un and len(cov) == 1 and not notes
    un, cov, notes = sa.apply_baseline(v, base, today=datetime.date(2026, 12, 10))
    # an expired excuse stops covering: the violation is uncovered again, and the
    # note says why the file no longer helps
    assert len(un) == 1 and not cov
    assert [n["rule"] for n in notes] == ["BASELINE-EXPIRED"]


def test_stale_baseline_entry_is_reported(tmp_path):
    store = _bundle(tmp_path, name="clean")
    base = [{"rule": "FAIL-ON-UNKNOWN", "registry": "npm", "component": "gone",
             "expires_on": "2099-01-01"}]
    un, cov, notes = sa.apply_baseline(sa.audit(store), base,
                                       today=datetime.date(2026, 12, 6))
    assert [n["rule"] for n in notes] == ["BASELINE-STALE"]


def test_shipped_store_has_no_unbaselined_violations():
    if not os.path.isdir(SNAPSHOT):
        return
    violations = sa.audit(SNAPSHOT)
    with io.open(BASELINE, encoding="utf-8") as f:
        baseline = json.load(f)["entries"]
    uncovered, covered, notes = sa.apply_baseline(violations, baseline)
    assert not uncovered, "new store violations: %s" % uncovered[:3]
    assert not notes, "baseline problems: %s" % notes[:3]
    assert len(covered) == len(baseline) or not covered

def test_latest_only_ignores_superseded_records(tmp_path):
    # The ledger keeps corrected history. Auditing all of it would re-report
    # every record we already fixed, forever; --latest-only audits the view a
    # consumer actually reads.
    _bundle(tmp_path, name="same", fname="old", verdict="fail",
            generated_at="2026-11-01T00:00:00Z",
            checks=[{"id": "L2.8", "verdict": "fail", "evidence_ref": "verdict=unknown"}])
    store = _bundle(tmp_path, name="same", fname="new", verdict="pass",
                    generated_at="2026-12-01T00:00:00Z",
                    checks=[{"id": "L1", "verdict": "pass", "evidence_ref": "ok"}])
    assert len(sa.audit(store)) >= 1
    assert sa.audit(store, latest_only=True) == []


def test_audit_of_an_empty_dir_is_an_error_not_a_pass(tmp_path):
    assert sa.main(["--store", str(tmp_path), "--baseline", ""]) == 2

def test_stale_baseline_does_not_fail_the_run(tmp_path):
    # This is the state the very next daily scan lands in: the fixed code stops
    # producing the bad records, so every baseline line goes stale at once. That
    # must be housekeeping, not a failed scan -- the scan is what fixes the data.
    _bundle(tmp_path, name="clean")
    base = tmp_path / "baseline.json"
    base.write_text(json.dumps({"entries": [
        {"rule": "FAIL-ON-UNKNOWN", "registry": "npm", "component": "gone",
         "expires_on": "2099-01-01"}]}), encoding="utf-8")
    assert sa.main(["--store", str(tmp_path), "--baseline", str(base)]) == 0


def test_expired_baseline_fails_the_run(tmp_path):
    _bundle(tmp_path, name="b", verdict="fail", checks=[
        {"id": "L2.8", "verdict": "fail", "evidence_ref": "verdict=unknown"}])
    base = tmp_path / "baseline.json"
    base.write_text(json.dumps({"entries": [
        {"rule": "FAIL-ON-UNKNOWN", "registry": "npm", "component": "b",
         "expires_on": "2020-01-01"}]}), encoding="utf-8")
    assert sa.main(["--store", str(tmp_path), "--baseline", str(base)]) == 1

def test_a_corrupt_bundle_is_a_finding_not_a_crash(tmp_path):
    # A store holding a truncated file is exactly the state a reader would trip
    # over. The audit used to raise JSONDecodeError out of the CLI.
    (tmp_path / "broken.bundle.json").write_text('{"payload": {', encoding="utf-8")
    v = sa.audit(str(tmp_path))
    assert [x["rule"] for x in v] == ["UNREADABLE-BUNDLE"]
    assert "JSONDecodeError" in v[0]["reason"]
    assert sa.main(["--store", str(tmp_path), "--baseline", ""]) == 1
