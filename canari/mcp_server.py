# -*- coding: utf-8 -*-
"""mcp_server.py - canari-mcp: expose the ledger to any MCP host (dsh, Codex,
Claude, ...) over stdio JSON-RPC 2.0. Zero dependencies (stdlib only).

Tools:
  gate_check     - resolve a component's newest attestation and run the gate
  verify_bundle  - offline signature+schema verification of one bundle
  store_summary  - coverage/verdict counts + latest drift headline

Usage: canari-mcp [--store DIR] [--key PATH]

With no --store the server reads the snapshot bundled in the wheel (the newest
signed attestation per component, built by scripts/build_snapshot.py). Without
that, a fresh `pip install canari-mcp` would answer "no attestation" for every
component, because the full ledger lives in the repo, not in the wheel.
"""
import argparse
import json
import os
import sys

from canari.consumer import (check_component, default_key, default_store,
                            iter_bundles, list_components)
from canari.drift import compute_drift

PROTOCOL_VERSION = "2025-06-18"
from canari import __version__ as _VERSION

SERVER_INFO = {"name": "canari", "version": _VERSION}

TOOLS = [
    {"name": "gate_check",
     "description": "Look up a component (registry+name[,version]) in the signed "
                    "attestation ledger and return the install-gate decision "
                    "(ALLOW/BLOCK/REVIEW) with reasons.",
     "inputSchema": {"type": "object",
                     "properties": {"registry": {"type": "string",
                                                 "enum": ["npm", "pypi", "mcp-registry", "dsh-registry"]},
                                    "name": {"type": "string"},
                                    "version": {"type": "string"},
                                    "policy": {"type": "string",
                                               "description": "default|strict|release-gate|lax|paranoid"}},
                     "required": ["registry", "name"]}},
    {"name": "verify_bundle",
     "description": "Offline verification of one canari bundle: DSSE/Ed25519 "
                    "signature + schema + per-check breakdown. Takes the bundle "
                    "inline (what receipt_lookup returns) or a path to one.",
     "inputSchema": {"type": "object",
                     "properties": {"bundle": {"type": "object",
                                               "description": "the bundle object, "
                                                              "e.g. receipt.attestation_envelope"},
                                    "bundle_path": {"type": "string"},
                                    "key_path": {"type": "string",
                                                 "description": "omit to use the key "
                                                                "that belongs to the store"}},
                     "required": []}},
    {"name": "store_summary",
     "description": "Coverage summary of the local ledger store plus the latest "
                    "drift headline (verdict flips / silent changes).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "receipt_lookup",
     "description": "Ask the project's PUBLISHED index about a component "
                    "(registry+name[,version]) - no local store needed. Returns the "
                    "#1404 receipt shape; evidence is fetched and both digests "
                    "checked when evidence=true.",
     "inputSchema": {"type": "object",
                     "properties": {"registry": {"type": "string",
                                                 "enum": ["npm", "pypi",
                                                          "mcp-registry", "dsh-registry"]},
                                    "name": {"type": "string"},
                                    "version": {"type": "string"},
                                    "evidence": {"type": "boolean",
                                                 "description": "also fetch and verify the bundle"}},
                     "required": ["registry", "name"]}},
]


def _tool_gate_check(args, store, key):
    res = check_component(store, args.get("registry", ""), args.get("name", ""),
                          version=args.get("version"), key_path=key,
                          policy=args.get("policy", "default"))
    return res


def _tool_verify_bundle(args, store, key):
    from canari.schema import validate_attestation
    from canari.signing import verify_signed
    # Inline or path. An agent that just called receipt_lookup(evidence=true) is
    # holding the bundle; requiring it to write a temp file first is the kind of
    # friction that leaves a tool unused.
    if isinstance(args.get("bundle"), dict):
        b = args["bundle"]
    elif args.get("bundle_path"):
        try:
            with open(args["bundle_path"], "r", encoding="utf-8") as f:
                b = json.load(f)
        except Exception as e:
            return {"ok": False, "error": "cannot read bundle: %s" % e}
    else:
        return {"ok": False,
                "error": "pass bundle (the object) or bundle_path (a file)"}
    kp = args.get("key_path") or key
    if not kp:
        return {"ok": False,
                "error": "no key_path given and the store has no public_key.json"}
    try:
        with open(kp, "r", encoding="utf-8") as f:
            pub = json.load(f)
    except Exception as e:
        return {"ok": False, "error": "cannot read key: %s" % e}
    ok, payload, err = verify_signed(b.get("envelope"), pub)
    schema_errs = validate_attestation(payload) if ok else []
    return {"ok": bool(ok) and not schema_errs, "signature_ok": ok,
            "signature_error": err, "schema_errors": schema_errs,
            "verdict": (payload or {}).get("verdict"),
            "subject": (payload or {}).get("subject", {})}


def store_freshness(store, now=None):
    """How current is this store? Returns counts a caller can act on.

    Why this exists: canari-mcp 0.1.4 shipped a snapshot whose newest
    attestation was from 2026-11-06, and with a 14-day TTL every gate_check
    answered "stale: attestation expired" from 2026-11-20 onwards. Nothing in
    the response said the whole store had aged out, so a working product looked
    like a broken one. Attestations carry their own expires_at; this summarises
    them instead of leaving each caller to discover it one lookup at a time.
    """
    from datetime import datetime, timedelta, timezone
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    soon = now + timedelta(days=2)
    newest = ""
    earliest_exp = ""
    latest_exp = ""
    total = expired = expiring = 0
    for _fp, payload in iter_bundles(store):
        total += 1
        pred = payload.get("predicate") or {}
        gen = pred.get("generated_at") or payload.get("generated_at") or ""
        if gen > newest:
            newest = gen
        exp = pred.get("expires_at") or payload.get("expires_at") or ""
        if exp:
            if not earliest_exp or exp < earliest_exp:
                earliest_exp = exp
            if exp > latest_exp:
                latest_exp = exp
        if not exp:
            continue
        try:
            exp_txt = exp.replace("Z", "+00:00")
            exp_dt = datetime.fromisoformat(exp_txt)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if exp_dt < now:
            expired += 1
        elif exp_dt < soon:
            expiring += 1
    age = None
    if newest:
        try:
            age = round((now - datetime.fromisoformat(
                newest.replace("Z", "+00:00"))).total_seconds() / 86400.0, 1)
        except ValueError:
            age = None
    return {"snapshot_generated_at": newest or None,
            "snapshot_age_days": age,
            "earliest_expires_at": earliest_exp or None,
            "latest_expires_at": latest_exp or None,
            "attestations": total,
            "expired": expired,
            "expiring_within_2_days": expiring,
            "store_current": bool(total and expired == 0)}


def _tool_store_summary(args, store, key):
    comps = list_components(store)
    by_reg = {}
    by_verdict = {}
    for c in comps:
        by_reg[c["registry"]] = by_reg.get(c["registry"], 0) + 1
        by_verdict[c["verdict"]] = by_verdict.get(c["verdict"], 0) + 1
    rep = compute_drift(store)
    return {"components": len(comps), "by_registry": by_reg, "by_verdict": by_verdict,
            "freshness": store_freshness(store),
            "drift": {"compared": rep["compared"],
                      "verdict_flips": len(rep["verdict_flips"]),
                      "silent_changes": len(rep["silent_changes"]),
                      "findings_added": len(rep["findings_added"]),
                      "findings_removed": len(rep["findings_removed"])}}


def _tool_receipt_lookup(args, store, key):
    from canari import population
    idx_url, ev_url = population.published_refs()
    try:
        _header, index = population.load(idx_url)
    except Exception as e:
        return {"found": False, "error": "cannot read published index: %s" % e}
    row = index.get((args.get("registry", ""), args.get("name", "")))
    if row is None:
        return {"found": False,
                "reason": "no record for %s:%s in the published index"
                          % (args.get("registry"), args.get("name"))}
    if args.get("version") and row.get("version") != args["version"]:
        return {"found": False,
                "reason": "published record is %s, not %s"
                          % (row.get("version"), args["version"])}
    out = population.lookup(index, args["registry"], args["name"], args.get("version"))
    if args.get("evidence"):
        try:
            out["attestation_envelope"] = population.fetch_evidence(ev_url, row)
            out.pop("attestation_envelope_digest", None)
        except Exception as e:
            return {"found": True, "receipt": out, "evidence_error": str(e)}
    return {"found": True, "receipt": out}


def _handle(msg, store, key):
    method = msg.get("method", "")
    mid = msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"protocolVersion": PROTOCOL_VERSION,
                           "capabilities": {"tools": {}},
                           "serverInfo": SERVER_INFO}}
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params", {}) or {}
        name = params.get("name", "")
        args = params.get("arguments", {}) or {}
        try:
            if name == "gate_check":
                res = _tool_gate_check(args, store, key)
            elif name == "verify_bundle":
                res = _tool_verify_bundle(args, store, key)
            elif name == "store_summary":
                res = _tool_store_summary(args, store, key)
            elif name == "receipt_lookup":
                res = _tool_receipt_lookup(args, store, key)
            else:
                return {"jsonrpc": "2.0", "id": mid,
                        "error": {"code": -32602, "message": "unknown tool: %s" % name}}
            return {"jsonrpc": "2.0", "id": mid,
                    "result": {"content": [{"type": "text",
                                            "text": json.dumps(res, ensure_ascii=False, indent=1)}],
                               "isError": False}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": mid,
                    "result": {"content": [{"type": "text", "text": "tool error: %s" % e}],
                               "isError": True}}
    return {"jsonrpc": "2.0", "id": mid,
            "error": {"code": -32601, "message": "method not found: %s" % method}}


def serve(stdin=None, stdout=None, store="out", key=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        resp = _handle(msg, store, key)
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="canari-mcp",
                                 description="Expose the canari ledger to MCP hosts over stdio.")
    ap.add_argument("--store", default=None,
                    help="ledger directory (default: ./out, else the bundled snapshot)")
    ap.add_argument("--key", default=None, help="default public key JSON for verification")
    a = ap.parse_args(argv)
    store = a.store or default_store()
    key = a.key if a.key is not None else default_key(store)
    serve(store=store, key=key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
