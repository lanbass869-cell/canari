# -*- coding: utf-8 -*-
"""reverify_sample.py - does the artifact still hash to what we recorded?

    python scripts/reverify_sample.py --n 100 --out docs/metrics/reverify-sample.json

Every claim in the paper rests on the digest in each record being the digest of
the artifact the verdict was about. That claim has been checked internally (the
manifest matches the files) but never against the world. This script re-downloads
a stratified sample from the registries and recomputes the digest.

Outcomes per record:
  match     artifact still hashes to the recorded digest
  mismatch  it does not (same-version-different-bytes, or a record built on a
            different file than we assumed)
  gone      the version is no longer served (404/410)
  error     network or parsing failure; excluded from the rate

Only npm and PyPI are sampled: the other two registries expose no artifact bytes,
which is the paper's B1 finding and the reason there is nothing to re-hash.
"""
import argparse
import hashlib
import json
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from canari.signing import read_signed_payload  # noqa: E402

UA = "canari-reverify/1 (+artifact check)"
MAX_BYTES = 80 * 1024 * 1024


def get(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(MAX_BYTES + 1)


def latest_records(store):
    """Newest record per (registry, name, version) that carries a real digest."""
    seen = {}
    import glob
    for fp in sorted(glob.glob(os.path.join(store, "attestations", "*.bundle.json"))):
        b = json.load(open(fp, encoding="utf-8"))
        payload, _e = read_signed_payload(b)
        if not payload:
            continue
        s = payload.get("subject") or {}
        reg = s.get("registry")
        if reg not in ("npm", "pypi"):
            continue
        sha = (s.get("artifact_sha256") or "").lower()
        if not sha or set(sha) == {"0"}:
            continue
        key = (reg, s.get("name"), s.get("version"))
        gen = payload.get("generated_at", "")
        if key not in seen or gen >= seen[key]["generated_at"]:
            seen[key] = {"registry": reg, "name": s.get("name"),
                          "version": s.get("version"), "sha256": sha,
                          "verdict": payload.get("verdict", "?"),
                          "generated_at": gen}
    return list(seen.values())


def sample(records, n, seed=20261129):
    by = {}
    for r in records:
        by.setdefault(r["verdict"], []).append(r)
    buckets = sorted(by)
    rnd = random.Random(seed)
    per = max(1, n // len(buckets))
    out = []
    for b in buckets:
        pool = sorted(by[b], key=lambda r: (r["registry"], r["name"], r["version"]))
        rnd.shuffle(pool)
        out.extend(pool[:per])
    rnd.shuffle(out)
    return out


def check_npm(r):
    api = "https://registry.npmjs.org/%s/%s" % (
        urllib.parse.quote(r["name"], safe="@"), r["version"])
    try:
        meta = json.loads(get(api, 60))
    except urllib.error.HTTPError as e:
        return "gone" if e.code in (404, 410) else "error", "npm api %s" % e.code
    url = (meta.get("dist") or {}).get("tarball")
    if not url:
        return "error", "no tarball url"
    try:
        raw = get(url, 120)
    except urllib.error.HTTPError as e:
        return "gone" if e.code in (404, 410) else "error", "tarball %s" % e.code
    got = hashlib.sha256(raw).hexdigest()
    return ("match" if got == r["sha256"] else "mismatch"), got[:12]


def check_pypi(r):
    api = "https://pypi.org/pypi/%s/%s/json" % (r["name"], r["version"])
    try:
        meta = json.loads(get(api, 60))
    except urllib.error.HTTPError as e:
        return "gone" if e.code in (404, 410) else "error", "pypi api %s" % e.code
    urls = meta.get("urls") or []
    if not urls:
        return "gone", "no files served"
    # the record stores one digest; accept a match against any served file
    for u in urls[:4]:
        try:
            raw = get(u["url"], 120)
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):
                continue
            return "error", "file %s" % e.code
        if hashlib.sha256(raw).hexdigest() == r["sha256"]:
            return "match", os.path.basename(u["filename"])[:40]
    return "mismatch", "no served file matched (%d tried)" % min(4, len(urls))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "metrics",
                                                 "reverify-sample.json"))
    a = ap.parse_args(argv)
    recs = latest_records(a.store)
    picked = sample(recs, a.n)
    print("candidates=%d sampled=%d" % (len(recs), len(picked)))
    results = []
    for i, r in enumerate(picked, 1):
        fn = check_npm if r["registry"] == "npm" else check_pypi
        outcome, detail = fn(r)
        results.append(dict(r, outcome=outcome, detail=detail))
        print("  %3d %-6s %-42s %-16s %s" % (i, r["registry"], r["name"][:42],
                                             r["verdict"], outcome))
        time.sleep(0.4)
    counts = {}
    for x in results:
        counts[x["outcome"]] = counts.get(x["outcome"], 0) + 1
    scored = [x for x in results if x["outcome"] in ("match", "mismatch", "gone")]
    summary = {"sampled": len(results), "counts": counts,
               "match_rate_of_scored_pct": round(
                   100.0 * counts.get("match", 0) / len(scored), 1) if scored else None,
               "by_registry": {}}
    for reg in ("npm", "pypi"):
        sub = [x for x in results if x["registry"] == reg]
        c = {}
        for x in sub:
            c[x["outcome"]] = c.get(x["outcome"], 0) + 1
        summary["by_registry"][reg] = {"n": len(sub), "counts": c}
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"summary": summary, "detail": results}, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
