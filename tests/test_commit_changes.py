# -*- coding: utf-8 -*-
"""The commit-change detector must fire on a re-pointed version and stay quiet otherwise."""
import importlib.util
import json
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "cc", os.path.join(HERE, "scripts", "commit_changes.py"))
cc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cc)

A = "a" * 40
B = "b" * 40


def _bundle(registry, name, version, at, commit):
    refs = []
    if commit:
        refs.append("dsh-so:commit=" + commit)
    return {"payload": {"subject": {"registry": registry, "name": name, "version": version},
                        "generated_at": at, "evidence_refs": refs, "checks": []}}


def _write(d, fname, body):
    with open(os.path.join(d, fname), "w", encoding="utf-8") as fh:
        json.dump(body, fh)


def test_a_repointed_version_is_detected(tmp_path):
    d = str(tmp_path)
    _write(d, "1.bundle.json", _bundle("dsh-registry", "x", "1.0.0", "2026-11-25T00:00:00Z", A))
    _write(d, "2.bundle.json", _bundle("dsh-registry", "x", "1.0.0", "2026-11-26T00:00:00Z", A))
    _write(d, "3.bundle.json", _bundle("dsh-registry", "x", "1.0.0", "2026-11-27T00:00:00Z", B))
    _, series, errors = cc.scan(d)
    assert errors == 0
    changed = cc.find_changes(series)
    assert len(changed) == 1
    assert changed[0][0] == ("dsh-registry", "x", "1.0.0")


def test_a_stable_version_is_quiet(tmp_path):
    d = str(tmp_path)
    _write(d, "1.bundle.json", _bundle("dsh-registry", "y", "2.0.0", "2026-11-25T00:00:00Z", A))
    _write(d, "2.bundle.json", _bundle("dsh-registry", "y", "2.0.0", "2026-11-26T00:00:00Z", A))
    _, series, _ = cc.scan(d)
    assert cc.find_changes(series) == []


def test_records_without_a_commit_are_ignored(tmp_path):
    d = str(tmp_path)
    _write(d, "1.bundle.json", _bundle("mcp-registry", "z", "3.0.0", "2026-11-25T00:00:00Z", None))
    _, series, _ = cc.scan(d)
    assert series == {}
