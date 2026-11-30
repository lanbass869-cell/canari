# -*- coding: utf-8 -*-
"""verdict_churn.py - does a verdict reproduce itself over time?

The question nobody asks about a scanner: given the same component-version,
scanned repeatedly over weeks, does it return the same answer? A signed ledger
is the instrument that makes the question answerable, because it keeps every
answer with a timestamp instead of overwriting the last one.

This script reports, over the published corpus:

  churn            component-versions whose verdict was not always the same
  transient        of those, the ones that came back to their first verdict
  persistent       of those, the ones that ended somewhere else
  attributable     how many of the changes can be pinned to the checker
                   (by comparing the recorded checker identity) -- the number
                   this script exists to show is zero

It also counts coordinates whose bytes changed under a fixed version, which is
the other way a claim can stop being true without anyone editing the record.

    python scripts/verdict_churn.py

Output: docs/metrics/verdict-churn.json plus a summary on stdout.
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
from canari.signing import read_signed_payload  # noqa: E402

# The verdict rule changed on 2026-11-18 (8c52b038: weakest-link aggregation
# replaces "pass if the bytes downloaded"). A second change on 2026-11-23
# (7d76558b) altered which status a first-scan anomaly check reports, so the
# same rule maps different checks to different verdicts. Records on both sides
# of either date carry the same checker label, which is the demonstration that
# a label is not a version. The scans stopped between 11-14 and 11-22, so the
# pre/post split falls on the same records whichever of the two dates is used.
DEFAULT_RULE_CHANGE = "2026-11-18"
# The paper's corpus window. The store keeps growing, so a count without a
# window is not reproducible; the default pins the window the paper cites.
DEFAULT_UNTIL = "2026-11-28T23:59:59Z"


def parse_ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def collect(store, until=None):
    by_coord = collections.defaultdict(list)
    for fp in glob.glob(os.path.join(store, "attestations", "*.bundle.json")):
        b = json.load(open(fp, encoding="utf-8"))
        p, _e = read_signed_payload(b)
        if not p:
            continue
        s = p.get("subject") or {}
        if not s.get("name") or not s.get("version"):
            continue
        at = parse_ts(p.get("generated_at"))
        if until is not None and at > until:
            continue
        ck = p.get("checker") or {}
        ident = (ck.get("kind"), ck.get("id"), tuple(ck.get("tools") or []))
        pol = ck.get("policy_digest") or ""
        by_coord[(s.get("registry"), s.get("name"), s.get("version"))].append({
            "at": at,
            "verdict": p.get("verdict"),
            "sha": str(s.get("artifact_sha256") or "").lower(),
            "ident": ident,
            "policy": pol,
        })
    return by_coord


def summarise(by_coord, rule_change):
    rc = dt.datetime.fromisoformat(rule_change).replace(tzinfo=dt.timezone.utc)
    churned = {k: sorted(v, key=lambda x: x["at"])
               for k, v in by_coord.items()
               if len({x["verdict"] for x in v}) > 1}
    transient = persistent = 0
    same_ident = 0
    same_policy_label = 0
    spans = 0
    same_era = 0
    transitions = collections.Counter()
    for v in churned.values():
        if v[0]["verdict"] == v[-1]["verdict"]:
            transient += 1
        else:
            persistent += 1
        if len({x["ident"] for x in v}) == 1:
            same_ident += 1
        if len({x["policy"] for x in v}) == 1:
            same_policy_label += 1
        pre = any(x["at"] < rc for x in v)
        post = any(x["at"] >= rc for x in v)
        if pre and post:
            spans += 1
        else:
            same_era += 1
        transitions["%s->%s" % (v[0]["verdict"], v[-1]["verdict"])] += 1

    # Byte mutation is independent of verdict churn: a package can keep the same
    # verdict while its bytes change, and that is the quieter failure.
    bytes_changed = 0
    examples = []
    for k, v in by_coord.items():
        real = {x["sha"] for x in v if x["sha"] and set(x["sha"]) != {"0"}}
        if len(real) > 1:
            bytes_changed += 1
            examples.append({"registry": k[0], "name": k[1], "version": k[2],
                             "distinct_digests": sorted(x[:16] for x in real)})

    n = len(by_coord)
    rescanned = sum(1 for v in by_coord.values() if len(v) > 1)
    return {
        "component_versions": n,
        "component_versions_rescanned": rescanned,
        "churned": len(churned),
        "churned_pct_of_rescanned": (
            round(100.0 * len(churned) / rescanned, 1) if rescanned else 0.0),
        "transient_back_to_first": transient,
        "persistent_change": persistent,
        "checker_identity_unchanged": same_ident,
        "policy_digest_unchanged_or_absent": same_policy_label,
        "spans_rule_change": spans,
        "same_rule_era": same_era,
        "bytes_changed_under_fixed_version": bytes_changed,
        "bytes_changed_examples": examples,
        "rule_change_date": rule_change,
        "transitions": dict(transitions.most_common(12)),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(prog="verdict-churn")
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--rule-change", default=DEFAULT_RULE_CHANGE)
    ap.add_argument("--until", default=DEFAULT_UNTIL,
                    help="last record timestamp to include (default: paper window)")
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "metrics",
                                                  "verdict-churn.json"))
    a = ap.parse_args(argv)
    until = parse_ts(a.until) if a.until else None
    out = summarise(collect(a.store, until), a.rule_change)
    out["window_until"] = a.until
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
