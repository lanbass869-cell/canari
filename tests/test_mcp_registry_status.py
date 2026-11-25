# -*- coding: utf-8 -*-
"""The registry states a status per entry, and we were dropping it.

Measured 2026-11-25 over 1,200 records: 989 active, 211 deprecated (17.6%). Our
MCP records carried only "present + artifact unverified", so a deprecated server
and an active one produced identical bundles.

Mapping chosen here:
  active      -> pass, evidence "registry status: active"
  deprecated  -> pass + evidence "finding: ..." (a maintenance signal from
                 upstream, not our security verdict; the record becomes
                 pass-with-findings once bytes are bound)
  deleted     -> fail (the registry says it is gone)
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import canari.baseline as bl


def _scan(tmp_path, monkeypatch, pkgs):
    monkeypatch.setattr(bl, "mcp_registry_enumerate", lambda limit=500: list(pkgs))
    monkeypatch.setattr(bl, "enumerate_top", lambda *a, **k: [])
    monkeypatch.setattr(bl, "pypi_enumerate", lambda *a, **k: [])
    monkeypatch.setattr(bl, "dsh_enumerate", lambda *a, **k: [])
    r = bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=10, dsh_limit=0,
                     out_dir=str(tmp_path))
    bundle = json.load(open(r["results"][0]["bundle"], encoding="utf-8"))
    return r, bundle["payload"]


def _checks(payload):
    return {c["id"]: c for c in payload["checks"]}


def test_deprecated_is_a_finding(tmp_path, monkeypatch):
    r, p = _scan(tmp_path, monkeypatch, [{
        "name": "old/server", "version": "1.0.0", "status": "deprecated",
        "status_changed_at": "2026-10-01T00:00:00Z"}])
    c = _checks(p)["L1.2_REGISTRY_STATUS"]
    assert c["verdict"] == "pass"
    assert c["evidence_ref"].startswith("finding:")
    assert "deprecated" in c["evidence_ref"] and "2026-10-01" in c["evidence_ref"]


def test_active_is_not_a_finding(tmp_path, monkeypatch):
    r, p = _scan(tmp_path, monkeypatch, [{
        "name": "new/server", "version": "2.0.0", "status": "active"}])
    c = _checks(p)["L1.2_REGISTRY_STATUS"]
    assert c["verdict"] == "pass"
    assert not c["evidence_ref"].startswith("finding:")


def test_deleted_fails(tmp_path, monkeypatch):
    r, p = _scan(tmp_path, monkeypatch, [{
        "name": "gone/server", "version": "1.0.0", "status": "deleted"}])
    assert p["verdict"] == "fail"
    assert _checks(p)["L1.2_REGISTRY_STATUS"]["verdict"] == "fail"


def test_package_coordinates_are_carried_as_evidence(tmp_path, monkeypatch):
    r, p = _scan(tmp_path, monkeypatch, [{
        "name": "pkg/server", "version": "1.0.0", "status": "active",
        "packages": [{"registry": "npm", "identifier": "@scope/pkg", "version": "1.0.0"}]}])
    ref = _checks(p)["L2.0_ARTIFACT_UNVERIFIED"]["evidence_ref"]
    assert "npm:@scope/pkg@1.0.0" in ref, ref
    assert "not fetched" in ref