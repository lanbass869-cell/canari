# -*- coding: utf-8 -*-
"""verdict_consistency.py - does each recorded verdict follow today's rule?

    python scripts/verdict_consistency.py --store dataset [--json]

The scanner derives a verdict from the checks with a documented rule
(canari/baseline.py::_verdict): any fail -> fail, any error -> error, any
unsupported/skip -> unsupported, any finding evidence -> pass-with-findings,
otherwise pass.

That rule has changed at least once. Signed records are never rewritten, so the
corpus legitimately contains records produced under the older rule. This script
measures how many, which is both a quality number for the ledger and a
demonstration of the property the paper claims: history is preserved, not
normalised.

Only byte-bound records are considered: the rule above is the byte path. Records
without an artifact digest are classified by a different path (meta-only scans)
and comparing them against this rule would be a category error -- the first
version of this script did exactly that and produced a meaningless 40%.
"""
import argparse
import collections
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from canari.signing import read_signed_payload  # noqa: E402

UNRESOLVED = {"unsupported", "skip"}


def derive(checks):
    vs = [c.get("verdict") for c in checks]
    if "fail" in vs:
        return "fail"
    if "error" in vs:
        return "error"
    if any(v in UNRESOLVED for v in vs):
        return "unsupported"
    if any((c.get("evidence_ref") or "").startswith("finding:") for c in checks):
        return "pass-with-findings"
    return "pass"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "metrics",
                                                  "verdict-consistency.json"))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    total = 0
    mism = collections.Counter()
    by_date = collections.Counter()
    for fp in glob.glob(os.path.join(a.store, "attestations", "*.bundle.json")):
        b = json.load(open(fp, encoding="utf-8"))
        p, _e = read_signed_payload(b)
        if not p:
            continue
        subj = p.get("subject") or {}
        sha = (subj.get("artifact_sha256") or "").lower()
        if not sha or set(sha) == {"0"}:
            continue                     # meta-only path; different rule
        total += 1
        want = derive(p.get("checks") or [])
        got = p.get("verdict")
        if want != got:
            mism[(got, want)] += 1
            by_date[(p.get("generated_at") or "")[:10]] += 1

    bad = sum(mism.values())
    out = {"byte_bound_records": total, "mismatched": bad,
           "mismatched_pct": round(100.0 * bad / total, 2) if total else 0.0,
           "pairs": {"%s->%s" % k: v for k, v in mism.most_common()},
           "by_scan_date": dict(sorted(by_date.items()))}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
        f.write("\n")
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=1))
    else:
        print("byte-bound records %d, mismatched %d (%.2f%%)"
              % (total, bad, out["mismatched_pct"]))
        print("pairs: %s" % out["pairs"])
        print("by date: %s" % out["by_scan_date"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
