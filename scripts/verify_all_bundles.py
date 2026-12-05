# -*- coding: utf-8 -*-
"""Verify every published bundle, not a sample of them.

The corpus is the product; if one bundle fails to verify, a consumer's gate
answers BLOCK for that component and nothing in the pipeline notices. This walks
all of dataset/attestations, checks the DSSE signature against
dataset/public_key.json, and checks the payload carries the fields the schema
requires. Exit 1 if anything fails.

Usage:
    python scripts/verify_all_bundles.py [--store dataset] [--workers 8]
"""
import argparse
import glob
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The real payload shape (agentcheck.dev/attestation/v0.1): identity lives under
# subject, and the time bounds are generated_at/expires_at. An earlier version of
# this script guessed ("component", "ecosystem", ...) and reported all 44,642
# bundles as broken -- the signature check had passed and the field list had not.
REQUIRED_SUBJECT = ("name", "registry", "artifact_sha256")
REQUIRED_TOP = ("subject", "generated_at", "expires_at", "verdict", "checks")


def check(path, pubkey_path):
    sys.path.insert(0, ROOT)
    from canari.signing import verify_signed
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        with open(pubkey_path, encoding="utf-8") as fh:
            pub = json.load(fh)
        # A bundle file is {"envelope": <DSSE envelope>, "payload": <copy>}; the
        # signature covers the envelope, so passing the whole file fails with
        # "'dict' object has no attribute 'encode'".
        envelope = doc.get("envelope") or doc
        ok, payload, err = verify_signed(envelope, pub)
        if not ok:
            return (path, "signature: %s" % (err or "unknown"))
        if not isinstance(payload, dict):
            return (path, "payload_not_object")
        for k in REQUIRED_TOP:
            if k not in payload:
                return (path, "missing_field:" + k)
        for k in REQUIRED_SUBJECT:
            if k not in (payload.get("subject") or {}):
                return (path, "missing_subject_field:" + k)
        return None
    except Exception as exc:  # noqa: BLE001 - report, never crash the sweep
        return (path, "%s: %s" % (type(exc).__name__, exc))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--show", type=int, default=20)
    a = ap.parse_args()

    pubkey = os.path.join(a.store, "public_key.json")
    if not os.path.exists(pubkey):
        print("no public_key.json under %s" % a.store)
        return 2
    files = sorted(glob.glob(os.path.join(a.store, "attestations", "*.bundle.json")))
    if not files:
        print("no bundles under %s" % a.store)
        return 2

    bad = []
    with ProcessPoolExecutor(max_workers=a.workers) as pool:
        for res in pool.map(check, files, [pubkey] * len(files), chunksize=64):
            if res:
                bad.append(res)

    print(json.dumps({"bundles": len(files), "failed": len(bad),
                      "ok": len(files) - len(bad),
                      "examples": [{"file": os.path.basename(p), "why": w}
                                   for p, w in bad[:a.show]]}, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
