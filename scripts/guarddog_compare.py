# -*- coding: utf-8 -*-
"""guarddog_compare.py - put our verdicts next to an independent scanner.

GuardDog (DataDog) takes the same input we do -- a package name and version --
and answers a different question: does this package look malicious, by static
heuristics over its source and metadata. That makes it the closest thing to a
same-population baseline we can run without an account.

    python scripts/guarddog_compare.py --n 40 --gd-python E:\\Temp\\_venv_gd13\\Scripts\\python.exe

Output: for each sampled record, our verdict and GuardDog's issue count, plus a
summary. Disagreement is the interesting part and the script keeps the rule
names so the disagreement can be explained rather than counted.
"""
import argparse
import glob
import json
import os
import random
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from canari.signing import read_signed_payload  # noqa: E402


def latest(store, registries=("pypi", "npm")):
    seen = {}
    for fp in sorted(glob.glob(os.path.join(store, "attestations", "*.bundle.json"))):
        b = json.load(open(fp, encoding="utf-8"))
        p, _e = read_signed_payload(b)
        if not p:
            continue
        s = p.get("subject") or {}
        reg = s.get("registry")
        if reg not in registries:
            continue
        name, ver = s.get("name"), s.get("version")
        if not name or not ver:
            continue
        key = (reg, name, ver)
        gen = p.get("generated_at", "")
        if key not in seen or gen >= seen[key]["generated_at"]:
            seen[key] = {"registry": reg, "name": name, "version": ver,
                          "verdict": p.get("verdict", "?"), "generated_at": gen}
    return list(seen.values())


def pick(records, n, seed=20261129):
    by = {}
    for r in records:
        by.setdefault(r["verdict"], []).append(r)
    rnd = random.Random(seed)
    out = []
    for v in sorted(by):
        pool = sorted(by[v], key=lambda r: (r["registry"], r["name"]))
        rnd.shuffle(pool)
        out.extend(pool[:max(1, n // len(by))])
    return out


def run_guarddog(gd_python, rec, timeout=180):
    env = dict(os.environ)
    env["PATH"] = os.path.dirname(gd_python) + os.pathsep + env.get("PATH", "")
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    cmd = [gd_python, "-m", "guarddog", rec["registry"], "scan", rec["name"],
           "--version", rec["version"], "--output-format", "json"]
    t0 = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, env=env,
                           timeout=timeout, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return None, "timeout", round(time.time() - t0, 1), []
    for line in reversed((r.stdout or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
            except Exception:                                 # noqa: BLE001
                continue
            rules = sorted(k for k, v in (data.get("results") or {}).items() if v)
            return int(data.get("issues") or 0), None, round(time.time() - t0, 1), rules
    return None, ("err:" + (r.stderr or "")[:120].replace("\n", " ")), round(time.time() - t0, 1), []


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--n", type=int, default=40)
    ap.add_argument("--gd-python", default=r"E:\Temp\_venv_gd13\Scripts\python.exe")
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "metrics",
                                                  "guarddog-compare.json"))
    a = ap.parse_args(argv)
    recs = pick(latest(a.store), a.n)
    rows = []
    for i, r in enumerate(recs, 1):
        issues, err, secs, rules = run_guarddog(a.gd_python, r)
        rows.append(dict(r, gd_issues=issues, gd_error=err, seconds=secs, gd_rules=rules))
        print("  %2d %-6s %-40s ours=%-17s gd=%s %s"
              % (i, r["registry"], r["name"][:40], r["verdict"],
                 "ERR" if issues is None else issues,
                 ",".join(rules[:2])[:40]))
    ok = [x for x in rows if x["gd_issues"] is not None]
    per = {}
    for v in sorted({x["verdict"] for x in ok}):
        sub = [x for x in ok if x["verdict"] == v]
        flagged = [x for x in sub if x["gd_issues"] > 0]
        per[v] = {"n": len(sub), "flagged": len(flagged),
                  "pct": round(100.0 * len(flagged) / len(sub), 1) if sub else 0.0}
    summary = {"sampled": len(rows), "scored": len(ok),
               "errors": len(rows) - len(ok), "by_our_verdict": per}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"summary": summary, "detail": rows}, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
