# -*- coding: utf-8 -*-
"""osv_crosscheck.py - do our passing verdicts mean "no known vulnerabilities"?

    python scripts/osv_crosscheck.py --store dataset --out docs/metrics/osv-crosscheck.json

The paper says a verdict is about the checks it names, not about everything a
reader might hope for. This script turns that sentence into a number: it takes
every npm component-version our ledger has a record for, asks the public OSV
database about it, and reports how often a `pass` coexists with a published
advisory.

That is not a criticism of the scanner and not a claim that OSV is complete --
it is the size of the gap between two different questions, which is exactly what
the scope field exists to expose. Free API, no key, batched.
"""
import argparse
import collections
import json
import os
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from canari.signing import read_signed_payload  # noqa: E402

BATCH = 500
API = "https://api.osv.dev/v1/querybatch"


def collect(store):
    """Latest verdict per (name, version) for npm, plus how many records agree."""
    seen = {}
    for fp in sorted(__import__("glob").glob(os.path.join(store, "attestations", "*.bundle.json"))):
        b = json.load(open(fp, encoding="utf-8"))
        payload, _err = read_signed_payload(b)
        if not payload:
            continue
        s = payload.get("subject") or {}
        if s.get("registry") != "npm":
            continue
        name, ver = s.get("name"), s.get("version")
        if not name or not ver:
            continue
        key = (name, ver)
        gen = payload.get("generated_at", "")
        if key not in seen or gen >= seen[key]["generated_at"]:
            seen[key] = {"name": name, "version": ver,
                          "verdict": payload.get("verdict", "?"),
                          "generated_at": gen}
    return seen


def query(pairs):
    out = []
    for i in range(0, len(pairs), BATCH):
        chunk = pairs[i:i + BATCH]
        body = json.dumps({"queries": [
            {"package": {"name": n, "ecosystem": "npm"}, "version": v}
            for n, v in chunk]}).encode()
        req = urllib.request.Request(API, data=body, method="POST",
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": "canari-osv-crosscheck/1"})
        with urllib.request.urlopen(req, timeout=90) as r:
            data = json.loads(r.read().decode())
        for (n, v), res in zip(chunk, data.get("results", [])):
            vulns = res.get("vulns") or []
            out.append({"name": n, "version": v, "vulns": len(vulns),
                        "ids": [x.get("id") for x in vulns][:5]})
        time.sleep(1.0)                    # be a good citizen
        print("  queried %d/%d" % (min(i + BATCH, len(pairs)), len(pairs)))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "metrics",
                                                  "osv-crosscheck.json"))
    a = ap.parse_args(argv)
    seen = collect(a.store)
    pairs = sorted(seen.keys())
    print("npm component-versions in ledger:", len(pairs))
    res = query(pairs)
    by_pair = {(r["name"], r["version"]): r for r in res}

    per_verdict = collections.defaultdict(lambda: {"n": 0, "with_vulns": 0})
    total_with = 0
    for (n, v), meta in seen.items():
        hit = by_pair.get((n, v), {})
        nv = hit.get("vulns", 0)
        bucket = per_verdict[meta["verdict"]]
        bucket["n"] += 1
        if nv:
            bucket["with_vulns"] += 1
            total_with += 1

    summary = {
        "queried": len(pairs),
        "with_any_advisory": total_with,
        "share_with_any_advisory_pct": round(100.0 * total_with / len(pairs), 1) if pairs else 0.0,
        "by_verdict": {k: {"n": v["n"], "with_vulns": v["with_vulns"],
                            "pct": round(100.0 * v["with_vulns"] / v["n"], 1) if v["n"] else 0.0}
                        for k, v in sorted(per_verdict.items())},
        "examples": [r for r in res if r["vulns"]][:5],
    }
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"summary": summary, "detail": res}, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
