# -*- coding: utf-8 -*-
"""A declared commit is a pointer, not an evaluation.

Measured on the 2026-12-06 snapshot: 45 dsh records were `pass-with-findings`
because L0.2_DECLARED_COMMIT passed, while the install test and the security
record were both missing and the artifact byte digest was, by design, absent.
Nothing about the plugin had been evaluated. They are `unsupported` now.

The 285 records where the install test passed and the static scan was clean stay
`pass-with-findings`: something was evaluated, and the caveat is that we still
did not hash the bytes.
"""
import json
import sys
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import canari.baseline as bl
import pytest


@pytest.fixture()
def quiet(monkeypatch, tmp_path):
    monkeypatch.setattr(bl, "enumerate_top", lambda limit=50, dedupe=True: [])
    monkeypatch.setattr(bl, "pypi_enumerate", lambda limit=500, cache_path=None: [])
    monkeypatch.setattr(bl, "mcp_registry_enumerate", lambda limit=500: [])
    monkeypatch.setattr(bl, "_runner_source_digest", lambda: "d" * 64)
    return monkeypatch


def _verdict(tmp_path, dsh_entries):
    bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=0, dsh_limit=10,
                 out_dir=str(tmp_path))
    out = {}
    for f in tmp_path.joinpath("attestations").glob("dsh_*.bundle.json"):
        p = json.loads(f.read_text(encoding="utf-8"))["payload"]
        out[p["subject"]["name"]] = p["verdict"]
    return out


def test_commit_alone_is_not_an_evaluation(quiet, tmp_path):
    quiet.setattr(bl, "dsh_enumerate", lambda limit=500, with_security=True: [
        {"name": "commit-only", "version": "1", "install_verdict": "",
         "source_commit": "a" * 40}])
    assert _verdict(tmp_path, None)["commit-only"] == "unsupported"


def test_clean_install_and_clean_scan_stays_pass_with_findings(quiet, tmp_path):
    quiet.setattr(bl, "dsh_enumerate", lambda limit=500, with_security=True: [
        {"name": "scanned", "version": "1", "install_verdict": "passed",
         "security_critical": 0, "security_files_scanned": 3,
         "security_scanner": "dsh-static", "source_commit": "b" * 40}])
    assert _verdict(tmp_path, None)["scanned"] == "pass-with-findings"
