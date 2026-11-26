# -*- coding: utf-8 -*-
"""Coverage of npm's MCP namespace, and the rotation that makes it reachable.

Measured 2026-11-25: 3,147 npm packages carry the `modelcontextprotocol`
keyword; our npm ledger of 249 overlapped on 14. The daily deep tier always
started at the head of a ranking, so "200 packages a day" could never reach the
tail no matter how many days passed.

These tests pin the two halves: enumeration keeps the download ranking, and the
rotation advances so that consecutive runs do not scan the same window.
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
    def __init__(self, pages):
        self.pages = pages
        self.calls = 0

    def open(self, req, timeout=0):
        d = {"objects": self.pages[min(self.calls, len(self.pages) - 1)]}
        self.calls += 1
        return _Resp(json.dumps(d).encode("utf-8"))


def _obj(name, weekly):
    return {"package": {"name": name, "version": "1.0.0"},
            "downloads": {"weekly": weekly, "monthly": weekly * 4},
            "updated": "2026-11-01T00:00:00Z"}


def test_enumeration_keeps_the_download_ranking(monkeypatch):
    monkeypatch.setattr(npm_enum, "_opener", lambda: _Opener([
        [_obj("low", 5), _obj("high", 100)]]))
    rows = npm_enum.npm_mcp_enumerate(page_size=2)
    assert [r["name"] for r in rows] == ["high", "low"]
    assert rows[0]["weekly_downloads"] == 100


def test_the_rotation_advances_between_runs(tmp_path, monkeypatch):
    inventory = [{"name": "pkg%d" % i, "version": "1.0.0"} for i in range(10)]
    monkeypatch.setattr(npm_enum, "npm_mcp_enumerate", lambda **k: list(inventory))
    monkeypatch.setattr(bl, "run_multi", lambda **k: {"deep_scan": {}, "total": 0})
    monkeypatch.setattr(bl, "metadata_scan", lambda *a, **k: [])
    monkeypatch.setenv("CANARI_ROTATION_STATE", str(tmp_path / "rot.json"))
    seen = []

    def fake_run_multi(**kw):
        seen.append([r["name"] for r in (kw.get("npm_rows") or [])])
        return {"total": len(kw.get("npm_rows") or []), "errors": 0, "results": [],
                "by_registry": {}, "feed": str(tmp_path / "f.json")}
    monkeypatch.setattr(bl, "run_multi", fake_run_multi)

    bl.deep_scan_with_metadata(npm_deep=4, pypi_deep=0, npm_meta=0, pypi_meta=0,
                               dsh_meta=0, out_dir=str(tmp_path), npm_full=True)
    bl.deep_scan_with_metadata(npm_deep=4, pypi_deep=0, npm_meta=0, pypi_meta=0,
                               dsh_meta=0, out_dir=str(tmp_path), npm_full=True)
    assert seen[0] == ["pkg0", "pkg1", "pkg2", "pkg3"]
    assert seen[1] == ["pkg4", "pkg5", "pkg6", "pkg7"]
    st = json.load(open(tmp_path / "rot.json", encoding="utf-8"))
    assert st["offset"] == 8


def test_rotation_wraps_around_the_end(tmp_path, monkeypatch):
    inventory = [{"name": "pkg%d" % i, "version": "1.0.0"} for i in range(6)]
    monkeypatch.setattr(npm_enum, "npm_mcp_enumerate", lambda **k: list(inventory))
    monkeypatch.setenv("CANARI_ROTATION_STATE", str(tmp_path / "rot.json"))
    (tmp_path / "rot.json").write_text(json.dumps({"offset": 4}), encoding="utf-8")
    got = {}

    def fake_run_multi(**kw):
        got["names"] = [r["name"] for r in kw.get("npm_rows") or []]
        return {"total": len(got["names"]), "errors": 0, "results": [],
                "by_registry": {}, "feed": str(tmp_path / "f.json")}
    monkeypatch.setattr(bl, "run_multi", fake_run_multi)
    monkeypatch.setattr(bl, "metadata_scan", lambda *a, **k: [])
    bl.deep_scan_with_metadata(npm_deep=4, pypi_deep=0, npm_meta=0, pypi_meta=0,
                               dsh_meta=0, out_dir=str(tmp_path), npm_full=True)
    assert got["names"] == ["pkg4", "pkg5", "pkg0", "pkg1"]

def test_a_short_page_does_not_end_the_walk(monkeypatch):
    """CI truncated the inventory at 2,500 because one page came back short.

    The same query yields 3,147 names here, so a short page was silently
    changing the denominator of every coverage number.
    """
    pages = [
        {"objects": [_obj("a", 10)], "total": 3},
        {"objects": [_obj("b", 5)], "total": 3},
        {"objects": [_obj("c", 1)], "total": 3},
    ]
    state = {"i": 0}

    class Op:
        def open(self, req, timeout=0):
            i = min(state["i"], len(pages) - 1)
            state["i"] += 1
            return _Resp(json.dumps(pages[i]).encode("utf-8"))

    op = Op()
    monkeypatch.setattr(npm_enum, "_opener", lambda: op)
    rows = npm_enum.npm_mcp_enumerate(page_size=1)
    assert [r["name"] for r in rows] == ["a", "b", "c"]
