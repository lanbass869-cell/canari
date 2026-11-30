# -*- coding: utf-8 -*-
"""replay_attribution.py - can a signed verdict be reproduced after the fact?

verdict_churn.py shows that 872 component-versions were not always scored the
same and that none of the changes is attributable from the record's checker
label. This script asks the next question: is the change attributable from the
*inputs* the record already carries?

Two rule versions produced the corpus:

  v0  before 8c52b038 (2026-11-18): a record passed if its bytes downloaded,
      whatever the individual checks said -- only a "finding:" could downgrade
      it to pass-with-findings.

  v1  from 8c52b038 on: the verdict follows the weakest check
      (fail > error > unsupported/skip > finding > pass).

Both are pure functions of (checks, artifact_sha256), and both inputs are in
every record, so every signed verdict can be replayed. If a record reproduces
under exactly one version, that version explains it; if it reproduces under
neither, the record came from a code path these two rules do not describe.

    python scripts/replay_attribution.py

Output: docs/metrics/replay-attribution.json
"""
import argparse
import collections
import datetime as dt
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from canari.baseline import _record_verdict as v1_verdict  # noqa: E402
from canari.policy import attribution, checker_block  # noqa: E402
from canari.signing import read_signed_payload  # noqa: E402

RULE_CHANGE = "2026-11-18"   # 8c52b038
DEFAULT_UNTIL = "2026-11-28T23:59:59Z"


def v0_verdict(checks, sha):
    """The rule before 8c52b038: bytes downloaded = pass, findings downgrade."""
    if not sha:
        return "fail"
    if any((c.get("evidence_ref") or "").startswith("finding:") for c in checks):
        return "pass-with-findings"
    return "pass"


def parse_ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="replay-attribution")
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--until", default=DEFAULT_UNTIL)
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "metrics",
                                                  "replay-attribution.json"))
    a = ap.parse_args(argv)
    until = parse_ts(a.until)
    cut = dt.datetime.fromisoformat(RULE_CHANGE).replace(tzinfo=dt.timezone.utc)

    # Seed all four outcomes so a zero ("neither") shows up as a zero rather
    # than as a missing key that a reader has to infer.
    counts = collections.Counter({"both": 0, "v0 only": 0, "v1 only": 0, "neither": 0})
    # What a verifier can say about each record *as published*, without our git
    # history: nothing, unless the record names its ruler.
    status = collections.Counter()
    by_era = collections.defaultdict(collections.Counter)
    examples = []
    for fp in glob.glob(os.path.join(a.store, "attestations", "*.bundle.json")):
        b = json.load(open(fp, encoding="utf-8"))
        p, _e = read_signed_payload(b)
        if not p:
            continue
        s = p.get("subject") or {}
        if not s.get("name") or not s.get("version"):
            continue
        at = parse_ts(p.get("generated_at"))
        if at > until:
            continue
        sha = str(s.get("artifact_sha256") or "").lower()
        if not sha or set(sha) == {"0"}:
            continue          # byte-bound records only
        checks = p.get("checks") or []
        recorded = p.get("verdict")
        v0 = v0_verdict(checks, sha)
        v1 = v1_verdict(checks, sha)
        status[attribution(p)] += 1
        m0, m1 = (recorded == v0), (recorded == v1)
        key = {(True, True): "both", (True, False): "v0 only",
               (False, True): "v1 only", (False, False): "neither"}[(m0, m1)]
        counts[key] += 1
        era = "before_2026-11-18" if at < cut else "on_or_after_2026-11-18"
        by_era[era][key] += 1
        if key == "neither" and len(examples) < 10:
            examples.append({"registry": s.get("registry"), "name": s.get("name"),
                             "version": s.get("version"),
                             "generated_at": p.get("generated_at"),
                             "recorded": recorded, "v0": v0, "v1": v1,
                             "checks": [(c.get("id"), c.get("verdict")) for c in checks]})

    # The claim verdict_churn.py could not make: of the records that today's rule
    # does not reproduce, how many does the earlier rule reproduce?
    disagree = counts["v0 only"] + counts["neither"]
    out = {
        "records": sum(counts.values()),
        "rule_change": RULE_CHANGE,
        "window_until": a.until,
        "match": dict(counts),
        "unattributed": counts["neither"],
        "v0_only_of_disagreements": counts["v0 only"],
        "disagreements_with_current_rule": disagree,
        "replay_attribution_rate_pct": (
            round(100.0 * counts["v0 only"] / disagree, 1) if disagree else 0.0),
        "attribution_as_published": dict(status),
        "by_era": {k: dict(v) for k, v in by_era.items()},
        "unattributed_examples": examples,
    }
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
