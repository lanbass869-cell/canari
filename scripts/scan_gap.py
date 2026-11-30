# -*- coding: utf-8 -*-
"""scan_gap.py - turn a silent missed scan into a red build.

The daily scan is the one asset in this project that cannot be backfilled: a day
without a scan is a day of registry state nobody can reconstruct. Until now a
missed run was invisible - the corpus simply had one fewer date, and nothing
looked at that. This script does look: it reports every date with no record, and
fails when the newest record is older than a threshold.

    python scripts/scan_gap.py                     # human summary, exit 1 if stale
    python scripts/scan_gap.py --json              # machine output
    python scripts/scan_gap.py --max-age-hours 48  # looser threshold

Dates come from the bundle filenames (_YYYYMMDDTHHMMSS_), which is what the
scanner writes; the mtime is not used, because a checkout rewrites it.
"""
import argparse
import collections
import datetime as dt
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAMP = re.compile(r"_(\d{8})T(\d{6})_")


def scan(store):
    days = collections.Counter()
    newest = None
    for fp in glob.glob(os.path.join(store, "attestations", "*.bundle.json")):
        m = STAMP.search(os.path.basename(fp))
        if not m:
            continue
        day = dt.date(int(m.group(1)[:4]), int(m.group(1)[4:6]), int(m.group(1)[6:]))
        days[day] += 1
        when = dt.datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")
        if newest is None or when > newest:
            newest = when
    return days, newest


def main(argv=None):
    ap = argparse.ArgumentParser(prog="scan-gap")
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--max-age-hours", type=float, default=30.0)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    days, newest = scan(a.store)
    if not days:
        print("no dated records under %s" % a.store)
        return 2
    first, last = min(days), max(days)
    missing = []
    d = first
    while d <= last:
        if d not in days:
            missing.append(d.isoformat())
        d += dt.timedelta(days=1)
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    age_h = (now - newest).total_seconds() / 3600.0 if newest else None
    stale = age_h is not None and age_h > a.max_age_hours

    out = {
        "records": sum(days.values()),
        "days": len(days),
        "first": first.isoformat(),
        "last": last.isoformat(),
        "missing_dates": missing,
        "newest_stamp_utc": newest.isoformat() + "Z" if newest else None,
        "age_hours": round(age_h, 1) if age_h is not None else None,
        "max_age_hours": a.max_age_hours,
        "stale": stale,
    }
    if a.json:
        print(json.dumps(out, indent=1))
    else:
        print("records %d over %d dates (%s .. %s)" % (out["records"], out["days"],
                                                       out["first"], out["last"]))
        print("missing dates: %s" % (", ".join(missing) if missing else "none"))
        print("newest record: %s (%.1f h old; limit %.0f h)"
              % (out["newest_stamp_utc"], age_h or 0.0, a.max_age_hours))
        print("STALE" if stale else "fresh")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
