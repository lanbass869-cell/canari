# -*- coding: utf-8 -*-
"""The per-scan metrics line must contain the numbers the paper needs."""
import importlib.util
import json
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "lm", os.path.join(HERE, "scripts", "ledger_metrics.py"))
lm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lm)


def test_collect_reports_both_kinds_of_binding(tmp_path):
    d = str(tmp_path)
    good = {"payload": {"subject": {"registry": "npm", "name": "x", "version": "1.0.0",
                                    "artifact_sha256": "a" * 64},
                        "generated_at": "2026-11-25T00:00:00Z", "evidence_refs": [], "checks": []}}
    dsh = {"payload": {"subject": {"registry": "dsh-registry", "name": "y", "version": "2.0.0",
                                   "artifact_sha256": "0" * 64},
                       "generated_at": "2026-11-25T00:00:00Z",
                       "evidence_refs": ["dsh-so:commit=" + "b" * 40], "checks": []}}
    for name, body in (("a.bundle.json", good), ("b.bundle.json", dsh)):
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            json.dump(body, fh)
    out = lm.collect(d)
    assert out["bundles"] == 2
    assert out["component_versions"] == 2
    # pinned_and_bound means "seen at least twice with one digest", so a single
    # observation cannot count towards it.
    assert out["pinned_and_bound"] == 0
    assert out["by_registry"]["npm"]["bound"] == 1
    assert out["by_registry"]["dsh-registry"]["commit"] == 1
    assert out["commit_series"] == 1
    assert out["commit_changes"] == 0
