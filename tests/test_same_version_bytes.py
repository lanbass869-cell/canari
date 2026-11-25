# -*- coding: utf-8 -*-
"""The measurement instrument must separate digest-binding from commit-binding."""
import importlib.util
import json
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "svb", os.path.join(HERE, "scripts", "same_version_bytes.py"))
svb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(svb)

GOOD = "a" * 64
COMMIT = "b" * 40


def _bundle(registry, name, version, sha, evidence=None):
    return {"payload": {"subject": {"registry": registry, "name": name,
                                    "version": version, "artifact_sha256": sha},
                        "evidence_refs": evidence or []}}


def test_digest_and_commit_binding_are_counted_separately(tmp_path):
    d = tmp_path
    for fname, body in [
        ("a.bundle.json", _bundle("npm", "x", "1.0.0", GOOD)),
        ("b.bundle.json", _bundle("dsh-registry", "y", "2.0.0", "0" * 64,
                                  ["dsh-so:commit=" + COMMIT])),
        ("c.bundle.json", _bundle("mcp-registry", "z", "3.0.0", "0" * 64)),
    ]:
        (d / fname).write_text(json.dumps(body), encoding="utf-8")

    files, per_version, commits, errors = svb.scan(str(d))
    assert len(files) == 3
    assert errors == 0
    rows = svb.summarise_by_registry(per_version, commits)
    assert rows["npm"]["bound"] == 1
    assert rows["npm"]["commit"] == 0
    assert rows["dsh-registry"]["bound"] == 0
    assert rows["dsh-registry"]["commit"] == 1
    assert rows["mcp-registry"]["bound"] == 0
    assert rows["mcp-registry"]["commit"] == 0


def test_the_zero_sentinel_is_not_a_digest(tmp_path):
    (tmp_path / "a.bundle.json").write_text(
        json.dumps(_bundle("npm", "x", "1.0.0", "0" * 64)), encoding="utf-8")
    _, per_version, commits, _ = svb.scan(str(tmp_path))
    rows = svb.summarise_by_registry(per_version, commits)
    assert rows["npm"]["versions"] == 1
    assert rows["npm"]["bound"] == 0
