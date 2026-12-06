# -*- coding: utf-8 -*-
"""drift_cli.py - canari-drift: what changed between scan generations."""
import argparse
import glob
import json
import os
import sys
from datetime import datetime, timezone

from canari.consumer import default_store
from canari.drift import compute_drift, format_report


def main(argv=None):
    ap = argparse.ArgumentParser(prog="canari-drift",
                                 description="Compare each component's newest attestation with its previous one.")
    ap.add_argument("--store", default=None)
    ap.add_argument("--since", default=None, help="ISO timestamp; skip components older than this")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", default=None, help="write JSON to DIR (default name drift-YYYYMMDD.json)")
    a = ap.parse_args(argv)
    a.store = a.store or default_store()

    # A drift report over a store that does not exist printed "components: 0,
    # flips: 0" and exited 0 -- indistinguishable from a quiet week. Nothing to
    # compare is not a result.
    if not a.store or not os.path.isdir(a.store):
        print("[drift] no store at %s" % a.store, file=sys.stderr)
        return 2
    if not glob.glob(os.path.join(a.store, "**", "*.bundle.json"), recursive=True):
        print("[drift] no bundles under %s: nothing to compare" % a.store, file=sys.stderr)
        return 2

    rep = compute_drift(a.store, since=a.since)
    if a.write:
        os.makedirs(a.write, exist_ok=True)
        name = "drift-%s.json" % datetime.now(timezone.utc).strftime("%Y%m%d")
        fp = os.path.join(a.write, name)
        rep["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(fp, "w", encoding="utf-8") as f:
            json.dump(rep, f, ensure_ascii=False, indent=1)
        print("[drift] written to %s" % fp)
    print(json.dumps(rep, ensure_ascii=False, indent=1) if a.json else format_report(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
