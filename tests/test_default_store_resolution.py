# -*- coding: utf-8 -*-
"""A fresh install must be usable without arguments.

canari-mcp resolved a default store (env -> ./out -> bundled snapshot) but every
other CLI defaulted to the literal "out". So `pip install canari-mcp` followed by
`canari-gate --registry pypi --name X` in a neutral directory answered "no
attestation" from an empty ./out: the package looked broken out of the box.
Measured 2026-11-24 before the fix.
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import consumer


def test_env_var_wins(tmp_path, monkeypatch):
    monkeypatch.setenv("CANARI_STORE", str(tmp_path))
    assert consumer.default_store() == str(tmp_path)


def test_relative_out_wins_over_bundled(tmp_path, monkeypatch):
    monkeypatch.delenv("CANARI_STORE", raising=False)
    (tmp_path / "out" / "attestations").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    assert consumer.default_store() == "out"


def test_falls_back_to_bundled_snapshot(tmp_path, monkeypatch):
    monkeypatch.delenv("CANARI_STORE", raising=False)
    monkeypatch.chdir(tmp_path)          # no ./out here
    got = consumer.default_store()
    assert os.path.isdir(os.path.join(got, "attestations")), got
    assert os.path.basename(got) == "_snapshot", got
    assert os.path.basename(os.path.dirname(got)) == "canari", got


def test_bundled_snapshot_has_a_usable_key(tmp_path, monkeypatch):
    monkeypatch.delenv("CANARI_STORE", raising=False)
    monkeypatch.chdir(tmp_path)
    store = consumer.default_store()
    key = consumer.default_key(store)
    assert key and os.path.isfile(key), key
