# -*- coding: utf-8 -*-
"""verify_rule_fixture.py - replay both folds on the portable fixture.

Takes the file export_rule_fixture.py writes and reports what
replay_attribution.py reports on the full corpus, with no corpus and no store:

    both folds agree          19,408
    current fold only            829
    earlier fold only          1,819
    neither                        0

Exit code is 0 only when the fixture is self-consistent (every record is
reproduced by at least one fold) and the four numbers match the published table.
"""
import argparse
import collections
import gzip
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from canari.baseline import _record_verdict as current_fold  # noqa: E402

EXPECTED = {"both": 19408, "current only": 829, "earlier only": 1819, "neither": 0}


def earlier_fold(checks, sha):
    """The fold before 8c52b038: bytes downloaded = pass, findings downgrade."""
    if not sha:
        return "fail"
    if any((c.get("evidence_ref") or "").startswith("finding:") for c in checks):
        return "pass-with-findings"
    return "pass"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="verify-rule-fixture")
    ap.add_argument("--fixture", default=os.path.join(
        ROOT, "docs", "metrics", "rule-attribution-fixture.jsonl.gz"))
    a = ap.parse_args(argv)
    counts = collections.Counter({"both": 0, "current only": 0,
                                  "earlier only": 0, "neither": 0})
    rows = 0
    with gzip.open(a.fixture, "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            rows += 1
            recorded = r["verdict"]
            checks = r.get("checks") or []
            sha = r.get("sha256") or ""
            old = earlier_fold(checks, sha) == recorded
            new = current_fold(checks, sha) == recorded
            if old and new:
                key = "both"
            elif new:
                key = "current only"
            elif old:
                key = "earlier only"
            else:
                key = "neither"
            counts[key] += 1
    out = {"rows": rows, "counts": dict(counts), "expected": EXPECTED,
           "matches_published_table": dict(counts) == EXPECTED}
    print(json.dumps(out, indent=1))
    return 0 if out["matches_published_table"] else 1


if __name__ == "__main__":
    sys.exit(main())
