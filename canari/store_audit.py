# -*- coding: utf-8 -*-
"""store_audit.py - structural and semantic invariants over a whole store.

Why this exists. On 2026-12-06 the feed reported 14 components as `fail` because
an upstream install test said `verdict=unknown`. Every structural check passed:
the overall verdict agreed with a failing check, the schema was valid, the
signature was good. The record was still wrong, because the evidence said
"unknown" and the label said "bad".

A per-bundle schema check cannot catch that; it needs a rule about what the
evidence is allowed to mean. These are those rules, applied to every bundle in a
store at once, so the class of defect fails the build instead of shipping.

Exit codes: 0 clean (or only unexpired baselined violations), 1 violations, 2 IO.
"""
import argparse
import datetime
import glob
import json
import os
import sys

# The schema's enum, kept here so a store can be audited without a schema file.
HOST_CLASSES = ("mcp", "agent-skill", "dsh-plugin", "generic", "dataset")
VERDICTS = ("pass", "pass-with-findings", "fail", "unsupported", "error")

# Evidence text that means "the upstream did not conclude". A check may not turn
# any of these into a failure: no conclusion is not a negative conclusion.
INCONCLUSIVE = ("verdict=unknown", "inconclusive", "state=unknown")


def _read_all(store):
    """Return (readable, unreadable) -- a broken file is a finding, not a crash.

    recursive: `dataset/` keeps bundles in dataset/attestations/, and a
    non-recursive glob audited zero files there and reported success. A check
    that inspects nothing must never look like a check that passed.
    """
    readable, unreadable = [], []
    for path in sorted(glob.glob(os.path.join(store, "**", "*.bundle.json"), recursive=True)):
        try:
            with open(path, "r", encoding="utf-8") as f:
                doc = json.load(f)
        except Exception as e:
            unreadable.append((os.path.basename(path), "%s: %s" % (type(e).__name__, e)))
            continue
        payload = doc.get("payload") if isinstance(doc, dict) else None
        if isinstance(payload, dict):
            readable.append((os.path.basename(path), payload))
        else:
            unreadable.append((os.path.basename(path), "no payload object"))
    return readable, unreadable


def _iter_payloads(store):
    for item in _read_all(store)[0]:
        yield item


def _has_any_bundle(store):
    return bool(glob.glob(os.path.join(store, "**", "*.bundle.json"), recursive=True))


def _is_hex64(text):
    return isinstance(text, str) and len(text) == 64 and all(
        c in "0123456789abcdef" for c in text.lower())


def latest_per_component(store):
    """Only the newest bundle per (registry, name).

    The full dataset is an append-only ledger: it keeps every verdict we ever
    published, including ones that were later corrected. Auditing all of it
    re-reports superseded records forever. What a consumer actually reads is the
    newest bundle per component, so that is what "is the store sane" means.
    """
    best = {}
    for fname, p in _iter_payloads(store):
        subj = p.get("subject") or {}
        key = (subj.get("registry"), subj.get("name"))
        stamp = p.get("generated_at") or ""
        if key not in best or stamp >= best[key][0]:
            best[key] = (stamp, fname, p)
    return [(fname, p) for _, fname, p in best.values()]


def audit(store, latest_only=False):
    """Return a list of violations, each a dict with rule/reason/target."""
    out = []
    readable, unreadable = _read_all(store)
    for fname, err in unreadable:
        out.append({"rule": "UNREADABLE-BUNDLE", "registry": "?", "component": fname,
                    "check": None, "reason": err, "bundle": fname})
    source = (latest_per_component(store) if latest_only
              else [item for item in readable])
    for fname, p in source:
        subj = p.get("subject") or {}
        name = subj.get("name") or fname
        registry = subj.get("registry") or "?"
        checks = [c for c in (p.get("checks") or []) if isinstance(c, dict)]
        verdict = p.get("verdict")
        cv = [c.get("verdict") for c in checks]

        def add(rule, reason, check=None):
            out.append({"rule": rule, "registry": registry, "component": name,
                        "check": check, "reason": reason, "bundle": fname})

        for c in checks:
            ev = str(c.get("evidence_ref") or "")
            low = ev.lower()
            if c.get("verdict") == "fail" and any(k in low for k in INCONCLUSIVE):
                add("FAIL-ON-UNKNOWN",
                    "check reported fail on evidence that says the upstream did not "
                    "conclude: %s" % ev[:160], c.get("id"))
        if verdict == "fail" and "fail" not in cv:
            add("FAIL-WITHOUT-FAILING-CHECK", "overall verdict is fail but no check fails")
        if verdict == "pass" and "fail" in cv:
            add("PASS-WITH-FAILING-CHECK", "overall verdict is pass but a check fails")
        if verdict not in VERDICTS:
            add("UNKNOWN-VERDICT", "verdict %r is not in the schema enum" % (verdict,))
        hc = (p.get("host") or {}).get("class")
        if hc not in HOST_CLASSES:
            add("BAD-HOST-CLASS", "host.class %r is not in the schema enum" % (hc,))
        if not _is_hex64(subj.get("artifact_sha256")):
            add("BAD-ARTIFACT-SHA", "artifact_sha256 is not 64 hex characters")
        g, e = p.get("generated_at"), p.get("expires_at")
        try:
            gd = datetime.datetime.strptime(g, "%Y-%m-%dT%H:%M:%SZ")
            ed = datetime.datetime.strptime(e, "%Y-%m-%dT%H:%M:%SZ")
            if ed <= gd:
                add("EXPIRES-BEFORE-GENERATED", "expires_at %s <= generated_at %s" % (e, g))
        except (TypeError, ValueError):
            add("BAD-TIMESTAMP", "generated_at/expires_at missing or malformed")
    return out


def load_baseline(path):
    if not path or not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    return doc.get("entries") or []


def _key(rule, registry, component):
    return (rule, registry, component)


def apply_baseline(violations, baseline, today=None):
    """Split violations into (uncovered, covered, expired_excuses).

    A baselined violation is tolerated only until the entry's expires_on date.
    An entry whose violation has gone away is reported as stale so the excuse is
    removed instead of quietly staying in the file forever.
    """
    today = today or datetime.date.today()
    allowed = set()
    expired = []
    for e in baseline:
        try:
            exp = datetime.date.fromisoformat(e["expires_on"])
        except (KeyError, ValueError):
            expired.append({"rule": "BASELINE-MALFORMED", "component": e.get("component"),
                            "reason": "baseline entry needs expires_on=YYYY-MM-DD"})
            continue
        if exp < today:
            expired.append({"rule": "BASELINE-EXPIRED", "component": e.get("component"),
                            "reason": "excuse expired on %s; fix the data or re-justify"
                                      % e["expires_on"]})
            continue
        allowed.add(_key(e.get("rule"), e.get("registry"), e.get("component")))
    uncovered, covered = [], []
    seen = set()
    for v in violations:
        k = _key(v["rule"], v["registry"], v["component"])
        if k in allowed:
            covered.append(v)
            seen.add(k)
        else:
            uncovered.append(v)
    stale = [{"rule": "BASELINE-STALE", "component": e.get("component"),
              "reason": "baseline entry matches no violation; delete it"}
             for e in baseline
             if _key(e.get("rule"), e.get("registry"), e.get("component")) not in seen
             and not any(x.get("component") == e.get("component")
                         and x["rule"] == "BASELINE-EXPIRED" for x in expired)]
    return uncovered, covered, expired + stale


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="canari-audit-store",
        description="Check every bundle in a store against the invariants a verdict "
                    "has to satisfy, including what its evidence is allowed to mean.")
    ap.add_argument("--store", default="canari/_snapshot/attestations")
    ap.add_argument("--baseline", default="audit-baseline.json")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--latest-only", action="store_true",
                    help="audit the newest bundle per component, i.e. the view a "
                         "consumer reads, instead of every historical record")
    a = ap.parse_args(argv)

    if not os.path.isdir(a.store):
        print("no store at %s" % a.store, file=sys.stderr)
        return 2
    violations = audit(a.store, latest_only=a.latest_only)
    if not violations and not _has_any_bundle(a.store):
        print("no bundles under %s: refusing to report a clean audit of nothing"
              % a.store, file=sys.stderr)
        return 2
    uncovered, covered, notes = apply_baseline(violations, load_baseline(a.baseline))
    if a.json:
        print(json.dumps({"violations": uncovered, "baselined": len(covered),
                          "baseline_notes": notes}, indent=1))
    else:
        print("audited %s: %d violation(s), %d baselined, %d baseline note(s)"
              % (a.store, len(violations), len(covered), len(notes)))
        for v in uncovered:
            print("  VIOLATION %-24s %s/%s %s"
                  % (v["rule"], v["registry"], v["component"], v["reason"]))
        for v in notes:
            print("  NOTE      %-24s %s - %s"
                  % (v["rule"], v.get("component"), v["reason"]))
    # A stale entry is housekeeping: the record it excused is gone, delete the
    # line. Only an expired or malformed excuse is a failure, because those stop
    # covering and the violation behind them comes back anyway.
    fatal = [n for n in notes if n["rule"] != "BASELINE-STALE"]
    return 1 if (uncovered or fatal) else 0


if __name__ == "__main__":
    sys.exit(main())
