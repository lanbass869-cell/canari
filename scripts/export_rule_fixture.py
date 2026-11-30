# -*- coding: utf-8 -*-
"""export_rule_fixture.py - a portable slice for the attribution claim.

The claim in the paper is that a signed verdict cannot be attributed from the
record, and that it can be attributed once the rule table is known. Making that
checkable by someone who does not want a 34,632-record corpus: this writes the
minimal fields of every byte-bound record in the paper's window to one gzipped
JSONL file, which verify_rule_fixture.py replays.

    python scripts/export_rule_fixture.py
    python scripts/verify_rule_fixture.py --fixture docs/metrics/rule-attribution-fixture.jsonl.gz

Only public fields are kept: registry, name, version, artifact digest, verdict,
generated_at, and the per-check (id, verdict, evidence_ref). No maintainer
addresses, no repository URLs, no signatures.
"""
import argparse
import datetime as dt
import glob
import gzip
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from canari.signing import read_signed_payload  # noqa: E402

DEFAULT_UNTIL = "2026-11-28T23:59:59Z"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="export-rule-fixture")
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--until", default=DEFAULT_UNTIL)
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "metrics",
                                                  "rule-attribution-fixture.jsonl.gz"))
    a = ap.parse_args(argv)
    until = dt.datetime.fromisoformat(a.until.replace("Z", "+00:00"))

    rows = 0
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with gzip.open(a.out, "wt", encoding="utf-8", newline="\n") as out:
        for fp in sorted(glob.glob(os.path.join(a.store, "attestations", "*.bundle.json"))):
            b = json.load(open(fp, encoding="utf-8"))
            p, _e = read_signed_payload(b)
            if not p:
                continue
            s = p.get("subject") or {}
            sha = str(s.get("artifact_sha256") or "").lower()
            if not sha or set(sha) == {"0"}:
                continue
            at = dt.datetime.fromisoformat(p.get("generated_at", "").replace("Z", "+00:00"))
            if at > until:
                continue
            checks = [{"id": c.get("id"), "verdict": c.get("verdict"),
                       "evidence_ref": c.get("evidence_ref")}
                      for c in (p.get("checks") or [])]
            out.write(json.dumps({
                "registry": s.get("registry"), "name": s.get("name"),
                "version": s.get("version"), "sha256": sha,
                "verdict": p.get("verdict"),
                "generated_at": p.get("generated_at"),
                "checks": checks,
            }, ensure_ascii=False, sort_keys=True) + "\n")
            rows += 1
    size = os.path.getsize(a.out)
    print(json.dumps({"rows": rows, "out": a.out,
                      "mb": round(size / 1024 / 1024, 2)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
