# -*- coding: utf-8 -*-
"""consumer.py - consumer-side lookup: component -> latest attestation -> gate decision.

This is the missing "product" layer between the ledger and a host that installs
components: given (registry, name[, version]) resolve the newest signed
attestation in the store and evaluate the install gate against it.
"""
import json
import os

from canari.gate import evaluate_gate


def iter_bundles(store_dir):
    """Yield (path, payload) for every readable bundle in <store>/attestations."""
    att_dir = os.path.join(store_dir, "attestations")
    if not os.path.isdir(att_dir):
        return
    for fn in sorted(os.listdir(att_dir)):
        if not fn.endswith(".bundle.json"):
            continue
        fp = os.path.join(att_dir, fn)
        try:
            with open(fp, "r", encoding="utf-8") as f:
                bundle = json.load(f)
            # BUG-102/F2: enumerate/list UIs report the SIGNED payload. A file
            # with no DSSE envelope has nothing signed, so it is not part of
            # the ledger - skip it rather than advertising its unsigned mirror.
            from canari.signing import read_signed_payload
            if not isinstance(bundle, dict) or not isinstance(bundle.get("envelope"), dict):
                continue
            payload, _err = read_signed_payload(bundle)
            if payload is None:
                continue
            yield fp, payload
        except Exception:
            continue


class StoreIndex:
    """One pass over <store>/attestations, reused for many lookups.

    Every lookup used to re-read and re-parse every bundle. On the shipped
    snapshot (2,859 bundles) a 15-dependency manifest took minutes; with one
    index it takes seconds. Read-only, keyed by (registry, name).
    """

    def __init__(self, store_dir):
        self._by_key = {}
        for fp, p in iter_bundles(store_dir):
            s = p.get("subject", {})
            key = (s.get("registry"), s.get("name"))
            self._by_key.setdefault(key, []).append(
                (p.get("generated_at", ""), os.path.getmtime(fp), fp, p))
        for rows in self._by_key.values():
            rows.sort(key=lambda x: (x[0], x[1]))

    def bundles_for(self, registry, name):
        return [(fp, p) for _, _, fp, p in self._by_key.get((registry, name), [])]


def component_bundles(store_dir, registry, name, index=None):
    """All bundles for one component, oldest -> newest (generated_at, then mtime)."""
    if index is not None:
        return index.bundles_for(registry, name)
    out = []
    for fp, p in iter_bundles(store_dir):
        s = p.get("subject", {})
        if s.get("registry") != registry or s.get("name") != name:
            continue
        out.append((p.get("generated_at", ""), os.path.getmtime(fp), fp, p))
    out.sort(key=lambda x: (x[0], x[1]))
    return [(fp, p) for _, _, fp, p in out]


def latest_attestation(store_dir, registry, name, version=None, index=None):
    """Newest bundle for a component (optionally pinned to a version).
    Returns (path, payload) or None."""
    cands = [(fp, p) for fp, p in component_bundles(store_dir, registry, name, index=index)
             if version is None or p.get("subject", {}).get("version") == version]
    return cands[-1] if cands else None


def resolve_key(store_dir, key_path=None):
    """Public key that belongs to this store.

    ★2026-11-13 (F1): a decision is only meaningful when the signature behind it
    can be checked. Callers used to obtain ALLOW by simply omitting key_path.
    The store normally ships `public_key.json` next to `attestations/`, so we
    auto-discover it instead of silently skipping verification. Returns None
    only when no key exists at all - and then the gate fails closed.
    """
    if key_path:
        return key_path
    if not store_dir:
        return None
    cand = os.path.join(store_dir, "public_key.json")
    return cand if os.path.isfile(cand) else None


def check_component(store_dir, registry, name, version=None, key_path=None,
                    key_registry_path=None, policy="default", policy_file=None,
                    identity_claim_path=None, head_path=None, require_head=False,
                    index=None):
    """Resolve the latest attestation and run the install gate.

    Returns a plain dict (JSON-serializable) so CLI/MCP/other hosts share the
    exact same decision path:
      {found, decision, reasons, policy, verdict, subject, generated_at, bundle}
    """
    # The per-record signatures say nothing about the SET of records: delete the
    # newest one and every survivor still verifies. Verify the signed store head
    # first (2026-11-29: four rollback mutations each flipped BLOCK to ALLOW).
    head_ok, head_state, head_reason = _verify_store_head(
        store_dir, key_path=key_path, head_path=head_path, require_head=require_head)
    if not head_ok:
        return {"found": False, "decision": "BLOCK",
                "reasons": [head_reason or "store head check failed"],
                "policy": policy, "verdict": "", "subject": "",
                "generated_at": "", "bundle": None, "store_head": head_state}

    hit = latest_attestation(store_dir, registry, name, version=version, index=index)
    if hit is None:
        return {"found": False, "decision": "BLOCK",
                "reasons": ["no attestation for %s:%s%s in store" % (
                    registry, name, ("@" + version) if version else "")],
                "policy": policy, "verdict": "", "subject": "", "generated_at": "",
                "bundle": None, "store_head": head_state}
    fp, payload = hit
    dec = evaluate_gate(fp, key_path=resolve_key(store_dir, key_path),
                        key_registry_path=key_registry_path,
                        policy_name=policy, policy_file=policy_file,
                        identity_claim_path=identity_claim_path)
    s = payload.get("subject", {})
    return {"found": True, "decision": dec.decision, "reasons": dec.reasons,
            "policy": dec.policy, "verdict": dec.verdict,
            "subject": "%s@%s (%s)" % (s.get("name", "?"), s.get("version", "?"),
                                       s.get("registry", "?")),
            "generated_at": payload.get("generated_at", ""),
            "bundle": fp, "store_head": head_state}


def list_components(store_dir):
    """Latest attestation per (registry, name) - sorted, deduped."""
    seen = {}
    for fp, p in iter_bundles(store_dir):
        s = p.get("subject", {})
        key = (s.get("registry", "?"), s.get("name", "?"))
        gen = p.get("generated_at", "")
        if key not in seen or gen >= seen[key][0]:
            seen[key] = (gen, p.get("verdict", ""), s.get("version", ""), fp)
    return [{"registry": k[0], "name": k[1], "generated_at": v[0],
             "verdict": v[1], "version": v[2], "bundle": v[3]}
            for k, v in sorted(seen.items())]


def default_store():
    """Store to query when the caller does not name one.

    Order matters:
      1. $CANARI_STORE          explicit operator/CI override
      2. ./out                  running inside a checkout: full ledger history
      3. bundled _snapshot      installed wheel: newest attestation per component

    ★2026-11-24: only the MCP server used to do this. Every CLI defaulted to the
    literal string "out", so a fresh `pip install canari-mcp` followed by
    `canari-gate --registry pypi --name X` answered "no attestation" from an
    empty ./out - the package looked broken out of the box. The fallback belongs
    in one place that the CLIs and the server share.
    """
    env = os.environ.get("CANARI_STORE")
    if env:
        return env
    if os.path.isdir(os.path.join("out", "attestations")):
        return "out"
    here = os.path.dirname(os.path.abspath(__file__))
    snap = os.path.join(here, "_snapshot")
    if os.path.isdir(os.path.join(snap, "attestations")):
        return snap
    return "out"


def default_key(store):
    """Public key that belongs to the store being queried, if one is present."""
    if not store:
        return None
    p = os.path.join(store, "public_key.json")
    return p if os.path.isfile(p) else None

def _verify_store_head(store_dir, key_path=None, head_path=None, require_head=False):
    """Return (ok, state, reason).

    state is "verified" | "absent" | "failed" | "required-missing".
    A store with no head still answers, but the caller is told that omission
    cannot be detected (see canari/store_head.py for why that matters).
    """
    from canari import store_head as sh
    head = None
    if head_path:
        try:
            with open(head_path, "r", encoding="utf-8") as f:
                head = json.load(f)
        except Exception as e:
            return False, "failed", "store head unreadable: %s" % str(e)[:120]
    else:
        head, err = sh.load_head(store_dir)
        if head is None:
            if require_head:
                return False, "required-missing", (
                    "require_head is set but %s: the set of records cannot be "
                    "pinned, so a rollback would be undetectable" % err)
            return True, "absent", err
    kp = key_path if key_path else resolve_key(store_dir, key_path)
    if not kp or not os.path.isfile(kp):
        return False, "failed", ("store head present but no public key to verify it "
                                 "(the head cannot be trusted)")
    try:
        with open(kp, "r", encoding="utf-8") as f:
            pub = json.load(f)
    except Exception as e:
        return False, "failed", "public key unreadable: %s" % str(e)[:120]
    ok, reason = sh.verify_head(store_dir, head, pub)
    return ok, ("verified" if ok else "failed"), reason
