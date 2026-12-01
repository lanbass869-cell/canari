# -*- coding: utf-8 -*-
"""gate_cli.py - canari-gate: resolve a component in the store and decide.

Usage:
  canari-gate --store out --registry npm --name express
  canari-gate --store out --registry pypi --name mcp-server-fetch --policy strict --json
  canari-gate --store out --list
  canari-gate --manifest requirements.txt --fail-on block,unknown

Exit codes: 0 ALLOW, 5 BLOCK, 6 REVIEW, 3 usage/lookup error.
"""
import argparse
import json
import sys

from canari.consumer import check_component, default_store, list_components


MANIFEST_STATES = ("allow", "block", "review", "unknown")


def _parse_fail_on(spec):
    out = set()
    for tok in (spec or "").split(","):
        tok = tok.strip().lower()
        if not tok:
            continue
        if tok not in MANIFEST_STATES:
            raise SystemExit(
                "--fail-on: unknown state %r (choose from %s)" % (tok, ", ".join(MANIFEST_STATES)))
        out.add(tok)
    return out


def _gate_manifest(a, fail_on):
    """Gate every dependency in a manifest. One pass over the store, many lookups."""
    from canari.consumer import StoreIndex
    from canari.manifest import parse_manifest

    deps = parse_manifest(a.manifest)
    if not deps:
        # A gate that checks zero dependencies and exits 0 is worse than no gate:
        # it reports success for work it did not do.
        print("manifest %s yielded no dependencies - refusing to report success" % a.manifest)
        return 5

    index = StoreIndex(a.store)
    rows = []
    for registry, name, version in deps:
        res = check_component(
            a.store, registry, name, version=version, key_path=a.key,
            key_registry_path=a.key_registry, policy=a.policy,
            policy_file=a.policy_file, identity_claim_path=a.identity_claim,
            head_path=a.head, require_head=a.require_head, index=index)
        # Three outcomes, not two: a broken store is not the same as "this
        # component is not covered". Collapsing them would let a tampered
        # ledger look like a gap in coverage.
        if res["found"]:
            state = res["decision"]
        elif res.get("store_head") == "failed":
            state = "BLOCK"
        else:
            state = "UNKNOWN"
        rows.append({
            "registry": registry,
            "name": name,
            "version": version,
            "state": state,
            "store_head": res.get("store_head", ""),
            "verdict": res.get("verdict") or "",
            "reasons": res.get("reasons") or [],
        })

    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
    else:
        for r in rows:
            subject = r["name"] + (("@" + r["version"]) if r["version"] else "")
            why = r["verdict"] or (r["reasons"][0] if r["reasons"] else "")
            print("%-8s %-12s %-44s %s" % (r["state"], r["registry"], subject, why))
        broken = [r for r in rows if r.get("store_head") == "failed"]
        if broken:
            print("!! the store head did not verify, so no row can be trusted: %s"
                  % (broken[0]["reasons"][0] if broken[0]["reasons"] else "head mismatch"))
        counts = {}
        for r in rows:
            k = r["state"].lower()
            counts[k] = counts.get(k, 0) + 1
        print("-- %d checked: %s" % (
            len(rows), " ".join("%s=%d" % (k, counts[k]) for k in sorted(counts))))

    failed = [r for r in rows if r["state"].lower() in fail_on]
    return 5 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="canari-gate",
        description="Resolve a component's latest signed attestation and run the install gate.")
    ap.add_argument("--store", default=None,
                    help="attestation store dir (default: , ./out, else the bundled snapshot)")
    ap.add_argument("--registry", default=None, help="npm | pypi | mcp-registry | dsh-registry")
    ap.add_argument("--name", default=None, help="component name")
    ap.add_argument("--version", default=None, help="pin an exact version")
    ap.add_argument("--policy", default="default",
                    help="gate policy (default/strict/release-gate/lax/paranoid)")
    ap.add_argument("--policy-file", default=None, help="JSON policy file")
    ap.add_argument("--key", default=None, help="public key JSON (enables signature verification)")
    ap.add_argument("--key-registry", default=None, help="key_registry.json for lifecycle checks")
    ap.add_argument("--identity-claim", default=None,
                    help="signed identity claim to require (see canari-identity sign)")
    ap.add_argument("--head", default=None,
                    help="signed store head to verify (default: <store>/store_head.json if present)")
    ap.add_argument("--require-head", action="store_true",
                    help="fail closed when the store has no signed head (rollback is undetectable)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--list", action="store_true", help="list all components in the store")
    ap.add_argument("--manifest", default=None,
                    help="requirements*.txt or package.json: gate every dependency")
    ap.add_argument("--fail-on", default="block",
                    help="which manifest states fail the run: block,review,unknown")
    a = ap.parse_args(argv)
    a.store = a.store or default_store()

    if a.manifest:
        return _gate_manifest(a, _parse_fail_on(a.fail_on))

    if a.list:
        comps = list_components(a.store)
        if a.json:
            print(json.dumps(comps, ensure_ascii=False, indent=1))
        else:
            for c in comps:
                print("%-14s %-44s %-10s %s" % (c["registry"], c["name"],
                                                c["version"] or "-", c["verdict"]))
            print("-- %d components" % len(comps))
        return 0

    if not a.registry or not a.name:
        ap.error("--registry and --name are required (or use --list)")

    res = check_component(a.store, a.registry, a.name, version=a.version,
                          key_path=a.key, key_registry_path=a.key_registry,
                          policy=a.policy, policy_file=a.policy_file,
                          identity_claim_path=a.identity_claim,
                          head_path=a.head, require_head=a.require_head)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        print("component: %s" % (res["subject"] or "%s:%s" % (a.registry, a.name)))
        print("attested:  %s" % (res["generated_at"] or "-"))
        print("verdict:   %s" % (res["verdict"] or "-"))
        print("gate:      %s (policy=%s, store_head=%s)"
              % (res["decision"], res["policy"], res.get("store_head", "absent")))
        for r in res["reasons"]:
            print("  - %s" % r)
    if not res["found"]:
        return 3
    return {"ALLOW": 0, "BLOCK": 5, "REVIEW": 6}.get(res["decision"], 3)


if __name__ == "__main__":
    sys.exit(main())
