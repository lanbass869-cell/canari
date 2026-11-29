# -*- coding: utf-8 -*-
"""build_snapshot.py - vendor the newest attestation per component into the package.

Why this exists: `canari-mcp` is published on PyPI and listed in the MCP
Registry. A fresh `pip install canari-mcp` has no `out/` store, so every
gate_check would answer "no attestation" - a listed server that always BLOCKs
is worse than no listing. So the wheel ships a snapshot of the most recent
signed attestation per component (883 of 3251 bundles, ~3.9 MB) and the server
reads it by default. Full history (supersession chains) stays in dataset/.

The snapshot is a PROJECTION of dataset/attestations, built by the same rule the
consumers use (newest generated_at per registry:name), so it cannot disagree
with the ledger.
"""
import argparse
import glob
import json
import os
import shutil
import sys
from datetime import datetime, timezone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from canari.signing import read_signed_payload

SRC = os.path.join(REPO, "dataset")
DST = os.path.join(REPO, "canari", "_snapshot")


def main():
    # Only ship attestations that are still valid. An expired bundle in the
    # snapshot is not useful history for a client: the gate rejects it anyway,
    # so packaging it only turns "no current verdict" into a confusing BLOCK.
    now_txt = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    latest = {}
    skipped_expired = 0
    for fp in sorted(glob.glob(os.path.join(SRC, "attestations", "*.bundle.json"))):
        with open(fp, "r", encoding="utf-8") as f:
            bundle = json.load(f)
        payload, err = read_signed_payload(bundle)
        if payload is None:
            continue
        exp = (payload.get("predicate") or {}).get("expires_at") or payload.get("expires_at") or ""
        if exp and exp < now_txt:
            skipped_expired += 1
            continue
        s = payload.get("subject", {})
        key = (s.get("registry", "?"), s.get("name", "?"))
        gen = payload.get("generated_at", "")
        if key not in latest or gen > latest[key][0]:
            latest[key] = (gen, fp)

    shutil.rmtree(DST, ignore_errors=True)
    os.makedirs(os.path.join(DST, "attestations"))
    for _key, (_gen, fp) in sorted(latest.items()):
        shutil.copy2(fp, os.path.join(DST, "attestations", os.path.basename(fp)))

    # public keys are needed for anyone verifying the bundled bundles offline
    for name in ("public_key.json", "public_key_20261108.json", "key_registry.json"):
        s = os.path.join(SRC, name)
        if os.path.exists(s):
            shutil.copy2(s, os.path.join(DST, name))

    # The wheel ships this snapshot, and an installed user has no way to notice
    # a rolled-back or truncated member. Sign the set too (2026-11-29).
    try:
        from canari import store_head as _sh
        from canari.signing import load_private_key as _load_key
        _kp = os.path.join(REPO, "out", "private_key.pem")
        if os.path.isfile(_kp):
            _sh.write_head(DST, _load_key(_kp))
    except Exception as _e:                                   # noqa: BLE001
        print("snapshot head skipped: %s" % str(_e)[:160])

    n = len(glob.glob(os.path.join(DST, "attestations", "*.bundle.json")))
    size = sum(os.path.getsize(f) for f in glob.glob(os.path.join(DST, "**", "*"), recursive=True)
               if os.path.isfile(f))
    print(json.dumps({"components": n, "bytes": size, "mb": round(size / 1024 / 1024, 2),
                      "skipped_expired": skipped_expired}))
    return 0


def parse_ts(text):
    """Parse the Z-suffixed timestamps the ledger writes."""
    t = text.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(t)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def snapshot_age_days(gens, now=None):
    """Newest generated_at -> age in days (float). None when nothing measurable."""
    newest = max([g for g in gens if g] or [None])
    if not newest:
        return None
    now = now or datetime.now(timezone.utc)
    return (now - parse_ts(newest)).total_seconds() / 86400.0


def main_with_guard(argv=None):
    """Build the snapshot, but refuse to package data that is already stale.

    Why: canari-mcp 0.1.4 shipped a snapshot whose newest attestation was from
    2026-11-06. With a 14-day TTL that wheel answered "stale: attestation
    expired" for every component within about a week of release. The wheel is a
    frozen copy, so a stale build is a permanently broken product, not a
    temporarily slow one. This gate makes such a build fail instead.
    """
    ap = argparse.ArgumentParser(prog="build_snapshot")
    ap.add_argument("--max-age-days", type=float, default=3.0,
                    help="refuse to build when the newest attestation is older than this")
    ap.add_argument("--allow-stale", action="store_true",
                    help="build anyway (recorded in the output, for a deliberate hotfix)")
    ap.add_argument("--min-components", type=int, default=500,
                    help="refuse when fewer than this many components still have a valid verdict")
    a = ap.parse_args(argv)

    gens = []
    for fp in sorted(glob.glob(os.path.join(SRC, "attestations", "*.bundle.json"))):
        try:
            with open(fp, "r", encoding="utf-8") as f:
                bundle = json.load(f)
            payload, _err = read_signed_payload(bundle)
            if payload and payload.get("generated_at"):
                gens.append(payload["generated_at"])
        except Exception:
            continue

    age = snapshot_age_days(gens)
    if age is None:
        print("ERROR: dataset/attestations has no readable signed bundle", file=sys.stderr)
        return 2

    # Age alone is not enough: one freshly scanned component would make the
    # whole store look current while the rest is expired. What a user feels is
    # the share of components whose attestation is still valid.
    now = datetime.now(timezone.utc)
    expired = 0
    fresh_components = set()
    for fp in glob.glob(os.path.join(SRC, "attestations", "*.bundle.json")):
        try:
            with open(fp, "r", encoding="utf-8") as f:
                payload, _err = read_signed_payload(json.load(f))
        except Exception:
            continue
        if not payload:
            continue
        exp = (payload.get("predicate") or {}).get("expires_at") or payload.get("expires_at") or ""
        if not exp:
            continue
        try:
            exp_dt = parse_ts(exp)
        except ValueError:
            continue
        if exp_dt < now:
            expired += 1
        else:
            sub = payload.get("subject") or {}
            fresh_components.add((sub.get("registry", "?"), sub.get("name", "?")))
    total = len(gens)
    expired_pct = (100.0 * expired / total) if total else 100.0
    fresh = len(fresh_components)
    if age > a.max_age_days and not a.allow_stale:
        print("ERROR: newest attestation is %.1f days old (limit %.1f)." % (age, a.max_age_days),
              file=sys.stderr)
        print("       A wheel built from this snapshot would answer BLOCK for every component",
              file=sys.stderr)
        print("       once the TTL passes. Re-run the weekly scan, or pass --allow-stale.",
              file=sys.stderr)
        return 3
    if fresh < a.min_components and not a.allow_stale:
        print("ERROR: only %d components still have a valid verdict (minimum %d)."
              % (fresh, a.min_components), file=sys.stderr)
        print("       The rest would answer 'no attestation'. Re-run the weekly scan.",
              file=sys.stderr)
        return 4
    if age > a.max_age_days:
        print("WARNING: building with a %.1f-day-old snapshot (--allow-stale)" % age,
              file=sys.stderr)

    rc = main()
    print(json.dumps({"snapshot_age_days": round(age, 2),
                      "max_age_days": a.max_age_days,
                      "expired": expired, "expired_pct": round(expired_pct, 2),
                      "fresh_components": fresh, "min_components": a.min_components,
                      "stale_override": bool(a.allow_stale and (age > a.max_age_days
                                                                or expired_pct > a.max_expired_pct))}),
          file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main_with_guard())
