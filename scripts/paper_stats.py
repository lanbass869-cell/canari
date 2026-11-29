# -*- coding: utf-8 -*-
"""paper_stats.py - every corpus number the paper states, recomputed.

    python scripts/paper_stats.py            # dataset/ by default
    python scripts/paper_stats.py --json

The paper says "re-run this before claiming any number still holds"; this is
the script that sentence refers to. It prints, and optionally emits JSON for:
records/components per registry, verdict mix, byte binding per registry,
distinct scan days and their gap, supersession coverage and forks, record size
distribution.
"""
import argparse
import collections
import glob
import json
import os
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from canari.signing import read_signed_payload  # noqa: E402


def collect(store):
    files = sorted(glob.glob(os.path.join(store, "attestations", "*.bundle.json")))
    per = collections.defaultdict(lambda: {"records": 0, "bound": 0, "components": set()})
    verdicts = collections.Counter()
    days = collections.Counter()
    hist = collections.defaultdict(list)
    sizes = []
    for fp in files:
        try:
            bundle = json.load(open(fp, encoding="utf-8"))
        except Exception:                                     # noqa: BLE001
            continue
        payload, _err = read_signed_payload(bundle)
        if not payload:
            continue
        subj = payload.get("subject") or {}
        reg = subj.get("registry", "?")
        name = subj.get("name", "?")
        sha = (subj.get("artifact_sha256") or "").lower()
        per[reg]["records"] += 1
        per[reg]["components"].add(name)
        if sha and set(sha) != {"0"}:
            per[reg]["bound"] += 1
        verdicts[payload.get("verdict", "?")] += 1
        day = (payload.get("generated_at") or "")[:10]
        if day:
            days[day] += 1
        hist[(reg, name)].append({
            "t": payload.get("generated_at", ""),
            "v": payload.get("verdict", ""),
            "sup": (payload.get("supersedes") or "")[:12]})
        sizes.append(os.path.getsize(fp))
    return files, per, verdicts, days, hist, sizes


def summarise(store):
    files, per, verdicts, days, hist, sizes = collect(store)
    total = sum(v["records"] for v in per.values())
    bound = sum(v["bound"] for v in per.values())
    with_sup = forks = flipped = 0
    for _k, rows in hist.items():
        rows.sort(key=lambda r: r["t"])
        sups = {r["sup"] for r in rows if r["sup"]}
        if sups:
            with_sup += 1
        kids = collections.Counter(r["sup"] for r in rows if r["sup"])
        if any(c > 1 for c in kids.values()):
            forks += 1
        vs = {r["v"] for r in rows}
        if "pass" in vs and "fail" in vs:
            flipped += 1
    day_list = sorted(days)
    gaps = []
    for a, b in zip(day_list, day_list[1:]):
        from datetime import date
        da = date.fromisoformat(a); db = date.fromisoformat(b)
        if (db - da).days > 1:
            gaps.append((a, b, (db - da).days - 1))
    return {
        "store": os.path.abspath(store),
        "records": len(files),
        "components": len(hist),
        "by_registry": {k: {"records": v["records"], "components": len(v["components"]),
                            "bound": v["bound"],
                            "bound_pct": round(100.0 * v["bound"] / v["records"], 1)}
                        for k, v in sorted(per.items())},
        "bound_total_pct": round(100.0 * bound / total, 1) if total else 0.0,
        "verdicts": dict(verdicts),
        "verdict_pct": {k: round(100.0 * v / total, 1) for k, v in verdicts.items()},
        "scan_days": len(day_list),
        "first_day": day_list[0] if day_list else None,
        "last_day": day_list[-1] if day_list else None,
        "gaps": gaps,
        "components_with_supersedes": with_sup,
        "components_with_fork": forks,
        "components_that_flipped": flipped,
        "bytes_median": int(statistics.median(sizes)) if sizes else 0,
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    s = summarise(a.store)
    if a.json:
        print(json.dumps(s, ensure_ascii=False, indent=1))
        return 0
    for k, v in s["by_registry"].items():
        print("%-14s %6d records %5d components %5.1f%% bytes-bound"
              % (k, v["records"], v["components"], v["bound_pct"]))
    print("total %d records, %d components, %.1f%% bound"
          % (s["records"], s["components"], s["bound_total_pct"]))
    print("verdicts " + ", ".join("%s %.1f%%" % (k, v) for k, v in s["verdict_pct"].items()))
    print("scan days %d (%s .. %s), gaps %s"
          % (s["scan_days"], s["first_day"], s["last_day"], s["gaps"]))
    print("supersedes: %d components, %d with a fork, %d that ever flipped"
          % (s["components_with_supersedes"], s["components_with_fork"],
             s["components_that_flipped"]))
    print("bytes median %d" % s["bytes_median"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
