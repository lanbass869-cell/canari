# -*- coding: utf-8 -*-
"""coverage_bias.py - the denominator is a measurement, not a constant.

    python scripts/coverage_bias.py --full-dsh-store <dir with 16k dsh bundles>

Prints the three cases from docs/research/observable-denominator-20261126.md:

  dsh   a rate computed on our tracked subset vs the same rate on the whole
        marketplace (selection bias)
  pypi  coverage of an interface listing that still contains dead projects
        (denominator inflation)
  npm   the same query returning different totals in different environments
        (interface cap) - printed from the recorded measurements, because it
        needs network

Nothing here estimates anything clever. It exists so the numbers in the note can
be re-derived instead of trusted.
"""
import argparse
import glob
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

NPM_MEASURED = {"ci_total": 2750, "local_total": 3148, "tracked": 2717}


def _commit_of(payload):
    for c in (payload.get("checks") or []):
        m = re.search(r"commit=([0-9a-fA-F]{40})", c.get("evidence_ref") or "")
        if m:
            return m.group(1).lower()
    return ""


def _load(path):
    try:
        return json.load(open(path, encoding="utf-8"))["payload"]
    except Exception:
        return None


def dsh_rates(full_store, dataset="dataset/attestations"):
    full = {}
    for f in glob.glob(os.path.join(full_store, "attestations", "dsh_*.bundle.json")):
        p = _load(f)
        if p and (p.get("subject") or {}).get("name"):
            full[p["subject"]["name"]] = p
    tracked = {}
    for f in glob.glob(os.path.join(dataset, "dsh_*.json")):
        p = _load(f)
        if not p:
            continue
        n = (p.get("subject") or {}).get("name")
        if not n:
            continue
        if n not in tracked or p.get("generated_at", "") >= tracked[n].get("generated_at", ""):
            tracked[n] = p
    fr = 100.0 * sum(1 for p in full.values() if _commit_of(p)) / max(1, len(full))
    tr = 100.0 * sum(1 for p in tracked.values() if _commit_of(p)) / max(1, len(tracked))
    return {"full_n": len(full), "full_commit_pct": round(fr, 1),
            "tracked_n": len(tracked), "tracked_commit_pct": round(tr, 1),
            "amplification": round(fr / tr, 2) if tr else None}


def pypi_live(listing_cache, dataset="dataset/attestations"):
    html = io.open(listing_cache, encoding="utf-8", errors="replace").read()
    names = {n.strip() for n in re.findall(r'/simple/([^/"]+)/"', html) if n.strip()}
    listed = {n for n in names if n.lower().startswith("mcp-server")}
    tracked = set()
    for f in glob.glob(os.path.join(dataset, "pypi_*.json")):
        p = _load(f)
        n = ((p or {}).get("subject") or {}).get("name")
        if n:
            tracked.add(n)
    return {"listed": len(listed), "tracked": len(tracked & listed),
            "reported_pct": round(100.0 * len(tracked & listed) / max(1, len(listed)), 1)}


def dsh_rates_from_population(index_path_or_url, dataset="dataset/attestations"):
    """Same two figures, computed from the published index instead of a store.

    A reviewer has the release, not our disk. The index already carries the
    content address per row, so the full-population rate is recoverable from it.
    """
    from canari import population
    _h, index = population.load(index_path_or_url)
    rows = [r for (reg, _n), r in index.items() if reg == "dsh-registry"]
    full_commit = sum(1 for r in rows
                      if str((r.get("receipt") or {}).get("scanned_artifact_digest", ""))
                      .startswith("git:"))
    tracked = {}
    for f in glob.glob(os.path.join(dataset, "dsh_*.json")):
        p = _load(f)
        if not p:
            continue
        n = (p.get("subject") or {}).get("name")
        if not n:
            continue
        if n not in tracked or p.get("generated_at", "") >= tracked[n].get("generated_at", ""):
            tracked[n] = p
    tr_commit = sum(1 for p in tracked.values() if _commit_of(p))
    fr = 100.0 * full_commit / max(1, len(rows))
    tr = 100.0 * tr_commit / max(1, len(tracked))
    return {"full_n": len(rows), "full_commit_pct": round(fr, 1),
            "tracked_n": len(tracked), "tracked_commit_pct": round(tr, 1),
            "amplification": round(fr / tr, 2) if tr else None}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="coverage_bias")
    ap.add_argument("--full-dsh-store")
    ap.add_argument("--population", help="published .jsonl.gz (path or URL) to use instead of a store")
    ap.add_argument("--pypi-cache", default="out/cache/pypi-simple.html")
    ap.add_argument("--dataset", default="dataset/attestations")
    a = ap.parse_args(argv)

    if a.population:
        out = {"dsh": dsh_rates_from_population(a.population, a.dataset)}
    elif a.full_dsh_store:
        out = {"dsh": dsh_rates(a.full_dsh_store, a.dataset)}
    else:
        ap.error("give --full-dsh-store or --population")
    if os.path.exists(a.pypi_cache):
        out["pypi"] = pypi_live(a.pypi_cache, a.dataset)
    out["npm"] = {
        "tracked": NPM_MEASURED["tracked"],
        "coverage_vs_ci_total_pct": round(
            100.0 * NPM_MEASURED["tracked"] / NPM_MEASURED["ci_total"], 1),
        "coverage_vs_local_total_pct": round(
            100.0 * NPM_MEASURED["tracked"] / NPM_MEASURED["local_total"], 1),
        "note": "same query, two environments; the interface total is capped",
    }
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())