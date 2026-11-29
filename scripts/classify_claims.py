# -*- coding: utf-8 -*-
"""classify_claims.py - what kind of claim does each record make?

Three axes, each already present or derivable:

  scope         bytes | entry | endpoint      (what the checks ran on)
  immutability  immutable | version-removable | name-recreatable | unknown
  verdict       pass | pass-with-findings | unsupported | fail | error

Their product is not uniform in strength, and that is the point: a `pass` on
bytes in an immutable registry is a durable claim, the same word on a listing in
a registry that documents nothing is a much weaker one. This script assigns each
record a claim tier and counts the corpus.

Records written before 2026-11-29 do not carry scope/immutability as fields, so
they are classified from the registry using the same rules the writer now uses
(canari.baseline._scope_for / _immutability_for). The report says which source
was used for each record.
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

TIERS = {
    ("bytes", "immutable"): "A durable",
    ("bytes", "version-removable"): "B perishable",
    ("bytes", "name-recreatable"): "B perishable",
    ("bytes", "unknown"): "D unknown",
    ("entry", "immutable"): "C listing",
    ("entry", "version-removable"): "C listing",
    ("entry", "name-recreatable"): "C listing",
    ("entry", "unknown"): "C listing",
    ("endpoint", "immutable"): "C listing",
    ("endpoint", "version-removable"): "C listing",
    ("endpoint", "name-recreatable"): "C listing",
    ("endpoint", "unknown"): "C listing",
}


def classify(payload):
    from canari.baseline import _immutability_for, _scope_for
    subj = payload.get("subject") or {}
    reg = subj.get("registry", "?")
    sha = subj.get("artifact_sha256") or ""
    scope = payload.get("scope") or _scope_for(reg, sha)
    imm = payload.get("immutability") or _immutability_for(reg)
    from_field = bool(payload.get("scope") and payload.get("immutability"))
    verdict = payload.get("verdict", "?")
    tier = TIERS.get((scope, imm), "?")
    return scope, imm, verdict, tier, from_field


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "metrics",
                                                  "claim-taxonomy.json"))
    a = ap.parse_args(argv)
    cells = collections.Counter()
    tiers = collections.Counter()
    tier_by_verdict = collections.defaultdict(collections.Counter)
    from_field = 0
    total = 0
    for fp in glob.glob(os.path.join(a.store, "attestations", "*.bundle.json")):
        b = json.load(open(fp, encoding="utf-8"))
        p, _e = read_signed_payload(b)
        if not p:
            continue
        total += 1
        scope, imm, verdict, tier, ff = classify(p)
        cells[(scope, imm)] += 1
        tiers[tier] += 1
        tier_by_verdict[tier][verdict] += 1
        from_field += 1 if ff else 0
    out = {
        "records": total,
        "classified_from_field": from_field,
        "classified_from_registry": total - from_field,
        "tiers": {k: {"n": v, "pct": round(100.0 * v / total, 1)}
                  for k, v in tiers.most_common()},
        "cells": {"%s | %s" % k: v for k, v in cells.most_common()},
        "tier_by_verdict": {t: dict(c) for t, c in tier_by_verdict.items()},
    }
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print(json.dumps({k: out[k] for k in ("records", "classified_from_field", "tiers")},
                     ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
