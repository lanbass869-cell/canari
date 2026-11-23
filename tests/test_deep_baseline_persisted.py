# -*- coding: utf-8 -*-
"""The deep-scan baseline must survive the end of deep_scan_with_metadata.

deep_scan_with_metadata() loads StateStore before calling run_multi(). run_multi()
opens its own StateStore and saves when it returns, so the outer handle is a stale
pre-run snapshot. Saving it again at the end of deep_scan_with_metadata rolled the
deep baselines back: measured 2026-11-23, 0 of 893 published records had a
maintainers/homepage baseline, so L2.5_METADATA_ANOMALY could never compare and
every record degraded to skip -> unsupported -> gate BLOCK.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import baseline as bl
from canari.state import StateStore


def test_deep_baseline_survives_the_metadata_phase(tmp_path, monkeypatch):
    def fake_run_multi(**kw):
        s = StateStore(os.path.join(kw["out_dir"], "state.json"))
        s.set_component("npm:demo-pkg", "1.0.0", "a" * 64, "d" * 64,
                        meta={"maintainers": ["alice"], "homepage": "https://x"})
        s.save()
        return {"total": 1, "errors": 0, "by_registry": {"npm": 1}, "results": []}

    monkeypatch.setattr(bl, "run_multi", fake_run_multi)
    monkeypatch.setattr(bl, "metadata_scan", lambda reg, limit=5000, out_dir=None: [])

    bl.deep_scan_with_metadata(npm_deep=1, pypi_deep=1, npm_meta=1,
                               pypi_meta=1, dsh_meta=1, out_dir=str(tmp_path))

    comp = StateStore(os.path.join(str(tmp_path), "state.json"))._data.get("components", {})
    assert "npm:demo-pkg" in comp, "deep-scan state entry was rolled back"
    assert comp["npm:demo-pkg"]["meta"]["maintainers"] == ["alice"]


def test_metadata_tier_entries_still_land(tmp_path, monkeypatch):
    """The fix must not stop tier-2 metadata rows from being written."""
    monkeypatch.setattr(bl, "run_multi", lambda **kw: {
        "total": 0, "errors": 0, "by_registry": {}, "results": []})
    monkeypatch.setattr(bl, "metadata_scan", lambda reg, limit=5000, out_dir=None: [
        {"name": "some-pkg", "version": "2.0.0", "registry": reg,
         "date": "", "maintainers": [], "links": {}}] if reg == "npm" else [])

    bl.deep_scan_with_metadata(npm_deep=1, pypi_deep=1, npm_meta=1,
                               pypi_meta=1, dsh_meta=1, out_dir=str(tmp_path))

    comp = StateStore(os.path.join(str(tmp_path), "state.json"))._data.get("components", {})
    assert "some-pkg" in comp, comp.keys()
    assert comp["some-pkg"]["meta"]["tier"] == "meta"
