# -*- coding: utf-8 -*-
"""Resumable walk of the official registry.

The registry caps page size at 100 (200 -> HTTP 422, measured 2026-11-25) and
returns a cursor, so covering 22k servers means either one long walk or none.
mcp_registry_sync hands the cursor back, which is what makes a chunked backfill
possible at all; without it every attempt restarts at page 1.
"""
import io
import json

from canari import npm_enum


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _SeqOpener:
    """Serves pages in order; the last one repeats if asked again."""

    def __init__(self, pages):
        self.pages = list(pages)
        self.calls = 0

    def open(self, req, timeout=0):
        i = min(self.calls, len(self.pages) - 1)
        self.calls += 1
        return _Resp(json.dumps(self.pages[i]).encode("utf-8"))


def _page(name, version, status, cursor, packages=None):
    return {"servers": [{"server": {"name": name, "version": version,
                                    "packages": packages or []},
                         "_meta": {"io.modelcontextprotocol.registry/official":
                                   {"status": status,
                                    "statusChangedAt": "2026-11-01T00:00:00Z"}}}],
            "metadata": {"nextCursor": cursor}}


def test_status_and_coordinates_are_captured(monkeypatch):
    op = _SeqOpener([
        _page("a/b", "1.0.0", "deprecated", "cur1",
              packages=[{"registryType": "npm", "identifier": "@x/y", "version": "1.0.0"}]),
        _page("c/d", "2.0.0", "active", "")])
    monkeypatch.setattr(npm_enum, "_opener", lambda: op)
    recs, st = npm_enum.mcp_registry_sync()
    assert st["done"] is True and st["pages"] == 2
    assert recs[0]["status"] == "deprecated"
    assert recs[0]["packages"][0]["identifier"] == "@x/y"
    assert recs[1]["status"] == "active"


def test_a_capped_walk_returns_a_cursor_to_resume_from(monkeypatch):
    op = _SeqOpener([_page("a/b", "1.0.0", "active", "cur1"),
                     _page("c/d", "1.0.0", "active", "cur2")])
    monkeypatch.setattr(npm_enum, "_opener", lambda: op)
    recs, st = npm_enum.mcp_registry_sync(max_pages=1)
    assert st["done"] is False and st["cursor"] == "cur1"
    assert len(recs) == 1


def test_a_network_failure_keeps_what_was_read(monkeypatch):
    class Boom:
        def __init__(self):
            self.calls = 0

        def open(self, req, timeout=0):
            self.calls += 1
            if self.calls == 1:
                return _Resp(json.dumps(_page("a/b", "1.0.0", "active", "cur1")).encode())
            raise OSError("connection reset")
    boom = Boom()
    monkeypatch.setattr(npm_enum, "_opener", lambda: boom)
    recs, st = npm_enum.mcp_registry_sync()
    assert len(recs) == 1 and st["done"] is False and "connection reset" in st["error"]