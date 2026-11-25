# -*- coding: utf-8 -*-
"""A deleted project must not look like an unscanned one.

PyPI answers 404 for a project that no longer exists (measured 2026-11-25: nine
names still present in a 15-day-old simple index all return 404). The pypi loop
used to record those in the dead-letter log and move on, so the ledger could not
distinguish "gone" from "never looked at".

The narrow rule this pins: only 404 becomes a tombstone. A timeout or a 5xx is
network weather, and turning it into "this project was deleted" would be a worse
error than silence.
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import canari.baseline as bl


def _isolate(monkeypatch, pkgs):
    monkeypatch.setattr(bl, "pypi_by_names", lambda names: list(pkgs))
    monkeypatch.setattr(bl, "enumerate_top", lambda *a, **k: [])
    monkeypatch.setattr(bl, "mcp_registry_enumerate", lambda *a, **k: [])
    monkeypatch.setattr(bl, "dsh_enumerate", lambda *a, **k: [])


def test_a_404_is_recorded_as_a_tombstone(tmp_path, monkeypatch):
    _isolate(monkeypatch, [{"name": "gone-pkg", "registry": "pypi",
                            "error": "pypi json: HTTP Error 404: Not Found"}])
    r = bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=0, dsh_limit=0,
                     pypi_names=["gone-pkg"], out_dir=str(tmp_path))
    assert r["total"] == 1
    bundle = json.load(open(r["results"][0]["bundle"], encoding="utf-8"))
    p = bundle["payload"]
    assert p["verdict"] == "unsupported"
    ids = {c["id"]: (c["verdict"], c.get("evidence_ref", "")) for c in p["checks"]}
    assert ids["L1.1_REGISTRY_PRESENT"][0] == "unsupported"
    assert "404" in ids["L1.1_REGISTRY_PRESENT"][1]


def test_a_timeout_is_not_a_tombstone(tmp_path, monkeypatch):
    _isolate(monkeypatch, [{"name": "slow-pkg", "registry": "pypi",
                            "error": "pypi json: The read operation timed out"}])
    r = bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=0, dsh_limit=0,
                     pypi_names=["slow-pkg"], out_dir=str(tmp_path))
    assert r["total"] == 0
    assert glob.glob(str(tmp_path / "attestations" / "*.bundle.json")) == []