# -*- coding: utf-8 -*-
"""`--published` is the shortest path from "do you know this package?" to an answer.

It fills in the project's public index and evidence base, so the user does not
have to copy two URLs. The URLs stay overridable (env), and an explicit
--population/--evidence still wins.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import population
from canari.receipt_cli import main


def test_published_refs_are_a_pair_of_urls():
    idx, ev = population.published_refs()
    assert idx.startswith("https://") and idx.endswith(".jsonl.gz")
    assert ev.startswith("https://")


def test_published_can_be_overridden_by_env(monkeypatch):
    monkeypatch.setenv("CANARI_PUBLISHED_INDEX", "https://example.invalid/i.jsonl.gz")
    import importlib
    importlib.reload(population)
    try:
        assert population.published_refs()[0] == "https://example.invalid/i.jsonl.gz"
    finally:
        monkeypatch.delenv("CANARI_PUBLISHED_INDEX", raising=False)
        importlib.reload(population)


def test_cli_uses_the_published_pair(monkeypatch, capsys):
    calls = {}

    def fake_load(src):
        calls["index"] = src
        return {"format": population.FORMAT, "count": 1}, {
            ("npm", "a"): {"registry": "npm", "name": "a", "version": "1.0.0",
                           "receipt": {"scanner": "canari", "verdict": "clean"},
                           "bundle_name": "a.bundle.json", "bundle_sha256": "0" * 64}}

    def fake_fetch(base, row):
        calls["evidence"] = base
        return {"envelope": {}, "payload": {}}

    monkeypatch.setattr(population, "load", fake_load)
    monkeypatch.setattr(population, "fetch_evidence", fake_fetch)
    rc = main(["--registry", "npm", "--name", "a", "--published", "--json"])
    assert rc == 0
    idx, ev = population.published_refs()
    assert calls == {"index": idx, "evidence": ev}
    got = json.loads(capsys.readouterr().out)
    assert got["attestation_envelope"] == {"envelope": {}, "payload": {}}


def test_published_still_requires_a_coordinate(capsys):
    assert main(["--published"]) == 2
    assert "--registry and --name" in capsys.readouterr().err