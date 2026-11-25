# -*- coding: utf-8 -*-
"""receipt_lookup: the published index behind an MCP tool.

An agent in Claude/Cursor should not need a local ledger to ask "do you know
this package?". This tool reads the same public index the CLI does, and can
fetch + verify the evidence when asked.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import mcp_server, population


ROW = {"registry": "npm", "name": "demo", "version": "1.0.0",
       "receipt": {"scanner": "canari", "verdict": "clean",
                   "scanned_artifact_ref": "npm:demo@1.0.0"},
       "bundle_name": "demo.bundle.json", "bundle_sha256": "0" * 64}


def _fake(monkeypatch, index):
    monkeypatch.setattr(population, "load", lambda src: ({"count": len(index)}, index))


def test_a_hit_returns_the_receipt(monkeypatch):
    _fake(monkeypatch, {("npm", "demo"): ROW})
    got = mcp_server._tool_receipt_lookup({"registry": "npm", "name": "demo"}, None, None)
    assert got["found"] is True
    assert got["receipt"]["verdict"] == "clean"
    assert got["receipt"]["attestation_envelope_digest"] == "sha256:" + "0" * 64


def test_a_miss_says_so_without_pretending(monkeypatch):
    _fake(monkeypatch, {})
    got = mcp_server._tool_receipt_lookup({"registry": "npm", "name": "absent"}, None, None)
    assert got["found"] is False
    assert "npm:absent" in got["reason"]


def test_a_version_mismatch_is_reported(monkeypatch):
    _fake(monkeypatch, {("npm", "demo"): ROW})
    got = mcp_server._tool_receipt_lookup({"registry": "npm", "name": "demo",
                                           "version": "2.0.0"}, None, None)
    assert got["found"] is False and "1.0.0" in got["reason"]


def test_evidence_is_fetched_and_checked(monkeypatch):
    _fake(monkeypatch, {("npm", "demo"): ROW})
    monkeypatch.setattr(population, "fetch_evidence", lambda base, row: {"envelope": {}})
    got = mcp_server._tool_receipt_lookup({"registry": "npm", "name": "demo",
                                           "evidence": True}, None, None)
    assert got["receipt"]["attestation_envelope"] == {"envelope": {}}
    assert "attestation_envelope_digest" not in got["receipt"]


def test_an_evidence_failure_still_returns_the_receipt(monkeypatch):
    _fake(monkeypatch, {("npm", "demo"): ROW})

    def boom(base, row):
        raise ValueError("digest mismatch")
    monkeypatch.setattr(population, "fetch_evidence", boom)
    got = mcp_server._tool_receipt_lookup({"registry": "npm", "name": "demo",
                                           "evidence": True}, None, None)
    assert got["found"] is True
    assert "digest mismatch" in got["evidence_error"]