# -*- coding: utf-8 -*-
"""The two tools have to compose, or the "no local store" flow dead-ends.

receipt_lookup(evidence=true) hands an agent a signed bundle. verify_bundle used
to accept only a path and to require a key_path, so the agent had to write the
object to a temp file and find the key itself -- after the server had just used
that key. Both are now unnecessary: verify_bundle takes the object inline and
falls back to the store's own public_key.json.
"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import mcp_server as m

SNAP = os.path.join(HERE, "canari", "_snapshot")
KEY = os.path.join(SNAP, "public_key.json")


def _a_bundle():
    d = os.path.join(SNAP, "attestations")
    name = sorted(os.listdir(d))[0]
    with io.open(os.path.join(d, name), encoding="utf-8") as f:
        return json.load(f)


def _call(args, key=KEY):
    r = m._handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "verify_bundle", "arguments": args}}, None, key)
    return json.loads(r["result"]["content"][0]["text"])


def test_inline_bundle_verifies_with_the_store_key():
    out = _call({"bundle": _a_bundle()})
    assert out["ok"] is True, out
    assert out["signature_ok"] is True


def test_inline_bundle_still_detects_tampering():
    b = _a_bundle()
    env = b["envelope"]
    payload = bytearray(env["payload"].encode())
    payload[10] = ord("A") if payload[10] != ord("A") else ord("B")
    env["payload"] = payload.decode()
    out = _call({"bundle": b})
    assert out["ok"] is False and out["signature_ok"] is False


def test_path_still_works():
    d = os.path.join(SNAP, "attestations")
    p = os.path.join(d, sorted(os.listdir(d))[0])
    out = _call({"bundle_path": p})
    assert out["ok"] is True, out


def test_missing_both_is_a_clear_error():
    out = _call({})
    assert out["ok"] is False
    assert "pass bundle" in out["error"]


def test_schema_no_longer_requires_a_key_path():
    tool = [t for t in m.TOOLS if t["name"] == "verify_bundle"][0]
    assert tool["inputSchema"]["required"] == []
    assert "bundle" in tool["inputSchema"]["properties"]
    assert "bundle_path" in tool["inputSchema"]["properties"]
