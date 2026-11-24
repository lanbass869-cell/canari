# -*- coding: utf-8 -*-
"""Conformance against the published mcp-tool-set-digest/1 vectors.

Vendored fixture: tests/fixtures/mcp_tool_set_digest_vectors.json, taken
unmodified from github.com/alexar76/mcp-tool-set-digest (vectors/vectors.json),
92 vectors at the revision this implementation targets. Kept in-tree so the
suite runs offline and a spec change shows up as a fixture diff, not as a
silent drift.

Why implement someone else's spec at all: it already has three reference
implementations and two independent producers cross-checking each other on live
servers (registry #82). Inventing a fourth format would isolate Canari from
every consumer that reads this one.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.toolset_digest import both, canonical, _es_number

VECTORS = json.load(open(os.path.join(HERE, "tests", "fixtures",
                                      "mcp_tool_set_digest_vectors.json"),
                         encoding="utf-8"))["vectors"]


def _ids():
    return [v["id"] for v in VECTORS]


@pytest.mark.parametrize("vector", VECTORS, ids=_ids())
def test_vector(vector):
    got = both(vector["tools"])
    for kind in ("contract", "extras"):
        expected = vector.get(kind) or {}
        actual = got[kind]
        if "error" in expected:
            assert actual.get("error") == expected["error"], (kind, actual)
            continue
        if expected.get("digest") is None:
            assert actual.get("digest") is None, (kind, actual)
            continue
        assert actual.get("digest") == expected["digest"], (kind, actual)
        assert actual.get("canonical") == expected["canonical"], (kind, actual)


def test_vector_count_is_pinned():
    """If the upstream vectors grow, this fails so someone re-runs the suite."""
    assert len(VECTORS) == 92


def test_empty_set_digest_matches_the_spec_example():
    r = both("[]")
    assert r["contract"]["digest"] == "sha256-T1PNoYwrqgwDVLtfmj7L5e0Sq02OEbqHPC8RFhICuUU="
    assert r["extras"]["digest"] is None


def test_section_8_example():
    """SPEC.md section 8 states both digests for this one-tool list."""
    tools = json.dumps([{
        "name": "read_file", "title": "Read file",
        "description": "Read a file from disk.",
        "inputSchema": {"type": "object",
                        "properties": {"path": {"type": "string"}},
                        "required": ["path"]},
        "annotations": {"readOnlyHint": True}}])
    r = both(tools)
    assert r["contract"]["digest"] == "sha256-pUO5TdOtj4yR/mh2VDcu4y6axwVix4xgwST6cFkdd3g="
    assert r["extras"]["digest"] == "sha256-Kmdz0r/Y+YnXALUVpJTXG8TUbKQhoFKQ7CeEpIw+1Oc="
    assert r["extras"]["canonical"] == (
        '{"tools":{"read_file":{"annotations":{"readOnlyHint":true},"title":"Read file"}}}')


@pytest.mark.parametrize("value,expected", [
    (1.0, "1"), (-0.0, "0"), (1e2, "100"), (0.5, "0.5"),
    (1e21, "1e+21"), (1e-7, "1e-7"), (0.000001, "0.000001"),
    (9007199254740993, "9007199254740992"),
])
def test_es_number_format(value, expected):
    assert _es_number(value) == expected


def test_utf16_ordering_is_not_code_point_ordering():
    """D83D DE00 < E000 by code unit, so the emoji sorts before U+E000.

    Comparing canonical UTF-8 bytes would NOT show this (UTF-8 orders by code
    point), which is exactly why the spec forbids code-point sorting.
    """
    from canari.toolset_digest import ordered, _utf16_key

    a = {"name": "\ue000", "description": "", "inputSchema": {}}
    b = {"name": "\U0001F600", "description": "", "inputSchema": {}}
    assert _utf16_key("\U0001F600") < _utf16_key("\ue000")
    assert ordered([b, a]) == [a, b] or ordered([a, b]) == [b, a]
    assert [e["name"] for e in ordered([a, b])] == ["\U0001F600", "\ue000"]
