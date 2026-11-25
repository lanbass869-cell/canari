# -*- coding: utf-8 -*-
"""A targeted re-scan must start from names we know are missing.

The enumerator's output is a name list, and that list can be stale: measured
2026-11-25, the local PyPI index cache was 370 h old and a project PyPI answers
404 for was still being counted. pypi_by_names bypasses the list entirely, and
these tests pin the two behaviours the scan depends on: real digests get carried
through (so L2.1 is a real check rather than a fail), and a vanished project is
recorded as an error entry instead of disappearing.
"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import canari.baseline as bl
from canari import npm_enum


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Opener:
    def __init__(self, payload=None, fail=False):
        self.payload = payload
        self.fail = fail

    def open(self, req, timeout=0):
        if self.fail:
            raise OSError("HTTP Error 404: Not Found")
        return _Resp(json.dumps(self.payload).encode("utf-8"))


def test_versions_and_digests_come_back_with_the_json(monkeypatch):
    doc = {"info": {"version": "1.2.3", "summary": "s", "author": "a",
                    "home_page": "https://example.invalid"},
           "urls": [{"digests": {"sha256": "a" * 64}, "url": "https://x/y.tar.gz"}]}
    monkeypatch.setattr(npm_enum, "_opener", lambda: _Opener(doc))
    out = npm_enum.pypi_by_names(["demo"])
    assert out[0]["version"] == "1.2.3"
    assert out[0]["artifact_sha256"] == "a" * 64
    assert out[0]["_json"]["info"]["version"] == "1.2.3", "no second fetch needed"


def test_a_vanished_project_is_an_error_entry(monkeypatch):
    monkeypatch.setattr(npm_enum, "_opener", lambda: _Opener(fail=True))
    out = npm_enum.pypi_by_names(["mcp-server-zoom"])
    assert "error" in out[0] and out[0]["name"] == "mcp-server-zoom"


def test_run_multi_scans_an_explicit_list(tmp_path, monkeypatch):
    pkg = {"name": "named-pkg", "version": "2.0.0",
           "registry": "pypi", "artifact_sha256": "b" * 64,
           "_json": {"info": {"version": "2.0.0"},
                     "urls": [{"digests": {"sha256": "b" * 64}}],
                     "releases": {"2.0.0": []}}}
    monkeypatch.setattr(bl, "pypi_by_names", lambda names: [dict(pkg)])
    monkeypatch.setattr(bl, "enumerate_top", lambda *a, **k: [])
    monkeypatch.setattr(bl, "mcp_registry_enumerate", lambda *a, **k: [])
    monkeypatch.setattr(bl, "dsh_enumerate", lambda *a, **k: [])
    r = bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=0, dsh_limit=0,
                     pypi_names=["named-pkg"], out_dir=str(tmp_path))
    assert r["total"] == 1
    bundle = json.load(open(r["results"][0]["bundle"], encoding="utf-8"))
    ids = {c["id"]: c["verdict"] for c in bundle["payload"]["checks"]}
    assert ids["L2.1_ARTIFACT_HASH"] == "pass"
    assert bundle["payload"]["subject"]["artifact_sha256"] == "b" * 64