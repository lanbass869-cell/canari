# -*- coding: utf-8 -*-
"""build_population.py - compress a whole ecosystem's newest records into one index.

    python scripts/build_population.py --store out --registry dsh-registry \
        --out docs/population/dsh.jsonl.gz

Why this exists: a full dsh sweep is 16,256 bundles / 78.3 MB (2026-11-25).
That is the right thing to publish and the wrong thing to put in a wheel. The
index keeps every receipt-shaped answer and the digest of the bundle behind it,
so a consumer reads 1-2 MB to ask a question and fetches one bundle only when
it wants the proof.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.population import build


def main(argv=None):
    ap = argparse.ArgumentParser(prog="build-population")
    ap.add_argument("--store", default="out", help="ledger dir holding attestations/")
    ap.add_argument("--registry", default=None, help="limit to one registry")
    ap.add_argument("--out", required=True, help="output .jsonl.gz path")
    a = ap.parse_args(argv)

    if not os.path.isdir(os.path.join(a.store, "attestations")):
        print("no attestations/ under %s" % a.store, file=sys.stderr)
        return 2
    header = build(a.store, a.out, registry=a.registry)
    print(json.dumps(header, ensure_ascii=False, indent=1))
    return 0 if header["count"] else 1


if __name__ == "__main__":
    sys.exit(main())