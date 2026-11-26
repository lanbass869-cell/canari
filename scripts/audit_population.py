# -*- coding: utf-8 -*-
"""audit_population.py - verify every record in a population artifact.

    python scripts/audit_population.py --index dist/pop.jsonl.gz \
        --evidence dist/unpacked --key dist/unpacked/public_key.json

The release notes claim every bundle is signed and every row matches its
bundle. That is a claim about 16,256 files, so it gets checked 16,256 times,
not once. Exits non-zero if any single record fails any check.

Checks per row (all four must hold):
  1. file sha256 == row.bundle_sha256
  2. DSSE signature verifies against the supplied public key
  3. payload digest == row.receipt.evidence_digest
  4. subject (registry, name, version) == the row's
"""
import argparse
import hashlib
import json
import os
import sys
import time
from collections import Counter

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import population
from canari.receipt import _payload_digest
from canari.signing import verify_signed


def audit(index_path, evidence_base, key_path, limit=None):
    header, index = population.load(index_path)
    with open(key_path, "r", encoding="utf-8") as f:
        key = json.load(f)

    problems = []
    expired = 0
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    checked = 0
    for (reg, name), row in sorted(index.items()):
        if limit and checked >= limit:
            break
        checked += 1
        try:
            raw = population._open_evidence(evidence_base, row["bundle_name"])
        except OSError as e:
            problems.append((reg, name, "unreadable: %s" % e))
            continue
        if hashlib.sha256(raw).hexdigest() != row["bundle_sha256"]:
            problems.append((reg, name, "file digest mismatch"))
            continue
        try:
            bundle = json.loads(raw.decode("utf-8"))
        except ValueError as e:
            problems.append((reg, name, "not json: %s" % e))
            continue
        ok, payload, err = verify_signed(bundle.get("envelope") or {}, key)
        if not ok:
            problems.append((reg, name, "signature: %s" % err))
            continue
        # The row's payload digest is carried independently of the #1404
        # receipt, because a record with no content digest has no receipt but
        # must still bind to its bundle.
        again = _payload_digest(payload)
        if again != row.get("evidence_digest"):
            problems.append((reg, name, "payload digest mismatch"))
            continue
        s = payload.get("subject") or {}
        if (s.get("registry"), s.get("name"), s.get("version")) != (
                reg, name, row["version"]):
            problems.append((reg, name, "subject mismatch"))
            continue
        if row.get("expires_at") and row["expires_at"] < now:
            expired += 1

    return {"checked": checked, "problems": problems, "expired": expired,
            "header": header}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="audit-population")
    ap.add_argument("--index", required=True)
    ap.add_argument("--evidence", required=True, help="dir or base URL of the bundles")
    ap.add_argument("--key", required=True, help="public_key.json")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    r = audit(a.index, a.evidence, a.key, limit=a.limit)
    out = {"checked": r["checked"], "failed": len(r["problems"]),
           "expired": r["expired"],
           "counts": (r["header"] or {}).get("counts", {}),
           "first_failures": r["problems"][:10]}
    if a.json:
        print(json.dumps(out, ensure_ascii=False))
    else:
        print("checked %d | failed %d | expired %d | %s" % (
            out["checked"], out["failed"], out["expired"],
            Counter(v for _, _, v in r["problems"]).most_common() or "no failures"))
        for reg, name, why in out["first_failures"]:
            print("  FAIL %s:%s %s" % (reg, name, why))
    return 0 if not r["problems"] else 1


if __name__ == "__main__":
    sys.exit(main())