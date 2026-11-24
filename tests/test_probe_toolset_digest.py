# -*- coding: utf-8 -*-
"""The endpoint probe must digest the COMPLETE tool list, or say it could not.

A digest of the first page looks stable while the rest of the list changes, and
the digest spec gives a partial read no digest at all (TSD-PAGE). These tests
drive probe_endpoint through a fake transport so no network is involved.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import mcp_probe
from canari.capsule_emit import build_parity_capsule


def _rpc(result):
    return json.dumps({"jsonrpc": "2.0", "id": 1, "result": result})


def fake_transport(pages, fail_at=None):
    """Return a _post replacement that serves one initialize then `pages` of tools."""
    state = {"n": 0}

    def _post(url, payload, timeout, headers=None):
        method = payload.get("method")
        if method == "initialize":
            return 200, _rpc({"protocolVersion": "2025-06-18",
                              "serverInfo": {"name": "fake", "version": "1"}}), None
        if method == "notifications/initialized":
            return 202, "", None
        if method == "tools/list":
            idx = state["n"]
            state["n"] += 1
            if fail_at is not None and idx == fail_at:
                return None, None, "TimeoutError: boom"
            page = pages[idx] if idx < len(pages) else {"tools": []}
            return 200, _rpc(page), None
        return 200, "{}", None
    return _post


def test_single_page_digest(monkeypatch):
    monkeypatch.setattr(mcp_probe, "_post", fake_transport(
        [{"tools": [{"name": "a", "inputSchema": {}}]}]))
    out = mcp_probe.probe_endpoint("https://example.invalid/mcp")
    assert out["outcome"] == "alive"
    assert out["toolset_pages"] == 1
    d = out["toolset_digest"]
    assert d["profile"] == "mcp-tool-set-digest/1"
    assert d["contract"].startswith("sha256-")
    assert out["tool_count"] == 1


def test_pagination_is_followed_to_the_end(monkeypatch):
    monkeypatch.setattr(mcp_probe, "_post", fake_transport([
        {"tools": [{"name": "a", "inputSchema": {}}], "nextCursor": "c1"},
        {"tools": [{"name": "b", "inputSchema": {}}], "nextCursor": "c2"},
        {"tools": [{"name": "c", "inputSchema": {}}]},
    ]))
    out = mcp_probe.probe_endpoint("https://example.invalid/mcp")
    assert out["toolset_pages"] == 3
    assert out["tool_names"] == ["a", "b", "c"]

    # The digest must be the same as hashing the joined list in one shot.
    from canari.toolset_digest import both
    joined = [{"name": "a", "inputSchema": {}}, {"name": "b", "inputSchema": {}},
              {"name": "c", "inputSchema": {}}]
    assert out["toolset_digest"]["contract"] == both(joined)["contract"]["digest"]


def test_truncated_read_has_no_digest(monkeypatch):
    """A page failure must not leave a digest behind."""
    monkeypatch.setattr(mcp_probe, "_post", fake_transport(
        [{"tools": [{"name": "a"}], "nextCursor": "c1"}], fail_at=1))
    out = mcp_probe.probe_endpoint("https://example.invalid/mcp")
    assert out["outcome"] == "partial"
    assert out["toolset_digest"] is None
    assert out["toolset_error"] == "TSD-PAGE"


def test_repeated_cursor_is_not_a_digest(monkeypatch):
    monkeypatch.setattr(mcp_probe, "_post", fake_transport([
        {"tools": [{"name": "a"}], "nextCursor": "c1"},
        {"tools": [{"name": "b"}], "nextCursor": "c1"},
    ]))
    out = mcp_probe.probe_endpoint("https://example.invalid/mcp")
    assert out["outcome"] == "partial"
    assert out["toolset_digest"] is None


def test_capsule_carries_the_digest_and_states_its_limit(monkeypatch):
    monkeypatch.setattr(mcp_probe, "_post", fake_transport(
        [{"tools": [{"name": "a", "inputSchema": {}}]}]))
    probe = mcp_probe.probe_endpoint("https://example.invalid/mcp")
    entry = {"server": {"name": "com.example/fake", "version": "1.0.0",
                        "remotes": [{"type": "streamable-http",
                                     "url": "https://example.invalid/mcp"}]}}
    doc = build_parity_capsule(entry, probe)
    assert doc["measurement_state"] == "CONSISTENT"
    assert doc["observed"]["toolset_digest"]["contract"].startswith("sha256-")
    assert doc["sources"]["toolset"] == doc["observed"]["toolset_digest"]["contract"]
    assert any("handler-side validation" in l for l in doc["limitations"])


def test_capsule_records_a_digest_error_without_a_digest(monkeypatch):
    monkeypatch.setattr(mcp_probe, "_post", fake_transport(
        [{"tools": [{"name": "a"}], "nextCursor": "c1"}], fail_at=1))
    probe = mcp_probe.probe_endpoint("https://example.invalid/mcp")
    entry = {"server": {"name": "com.example/fake", "version": "1.0.0",
                        "remotes": [{"type": "streamable-http",
                                     "url": "https://example.invalid/mcp"}]}}
    doc = build_parity_capsule(entry, probe)
    assert "toolset_digest" not in doc["observed"]
    assert doc["sources"]["toolset"] is None
