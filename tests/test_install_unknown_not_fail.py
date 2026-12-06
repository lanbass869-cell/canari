# -*- coding: utf-8 -*-
"""dsh.so reports installTest verdict=unknown when its own test does not conclude.

The feed mapped any non-"passed" install verdict to fail, so 14 components in the
2026-12-06 snapshot carried verdict=fail on the strength of a record whose own
evidence string said "verdict=unknown state=unknown". Unknown is not evidence of
a bad package; it is the absence of evidence, which is what "unsupported" means
everywhere else in this project.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import canari.baseline as bl


@pytest.fixture()
def quiet(monkeypatch):
    monkeypatch.setattr(bl, "enumerate_top", lambda limit=50, dedupe=True: [])
    monkeypatch.setattr(bl, "pypi_enumerate", lambda limit=500, cache_path=None: [])
    monkeypatch.setattr(bl, "mcp_registry_enumerate", lambda limit=500: [])
    monkeypatch.setattr(bl, "_runner_source_digest", lambda: "d" * 64)
    return monkeypatch


def _verdicts(tmp_path):
    out = {}
    for f in tmp_path.joinpath("attestations").glob("dsh_*.bundle.json"):
        p = json.loads(f.read_text(encoding="utf-8"))["payload"]
        out[p["subject"]["name"]] = p
    return out


def test_unknown_install_verdict_is_not_a_failure(quiet, tmp_path):
    quiet.setattr(bl, "dsh_enumerate", lambda limit=500, with_security=True: [
        {"name": "inconclusive", "version": "1", "install_verdict": "unknown",
         "security_critical": 0, "security_files_scanned": 2, "security_scanner": "s"}])
    bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=0, dsh_limit=5,
                 out_dir=str(tmp_path))
    att = _verdicts(tmp_path)["inconclusive"]
    assert att["verdict"] != "fail"
    l28 = [c for c in att["checks"] if c["id"] == "L2.8_PLUGIN_INSTALL_REF"][0]
    assert l28["verdict"] == "unsupported"
    assert "inconclusive" in l28["evidence_ref"]
    # the raw upstream conclusion is still in the record: nothing is hidden
    assert "verdict=unknown" in l28["evidence_ref"]


def test_affirmative_failure_is_still_a_failure(quiet, tmp_path):
    quiet.setattr(bl, "dsh_enumerate", lambda limit=500, with_security=True: [
        {"name": "broken", "version": "1", "install_verdict": "failed"}])
    bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=0, dsh_limit=5,
                 out_dir=str(tmp_path))
    assert _verdicts(tmp_path)["broken"]["verdict"] == "fail"


def test_static_scan_critical_still_fails(quiet, tmp_path):
    quiet.setattr(bl, "dsh_enumerate", lambda limit=500, with_security=True: [
        {"name": "crit", "version": "1", "install_verdict": "passed",
         "security_critical": 2, "security_files_scanned": 5}])
    bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=0, dsh_limit=5,
                 out_dir=str(tmp_path))
    att = _verdicts(tmp_path)["crit"]
    assert att["verdict"] == "fail"
    crit = [c for c in att["checks"] if c["id"] == "L2.7_PLUGIN_SECURITY_REF"][0]
    assert crit["verdict"] == "fail"
