# -*- coding: utf-8 -*-
"""scan_gap.py - turn a silent missed scan into a red build.

The daily scan is the one asset in this project that cannot be backfilled: a day
without a scan is a day of registry state nobody can reconstruct. This script
looks for three ways a day can go missing, because they fail differently:

1. NO RECORD AT ALL. Reported as a hole; a hole still inside
   --recent-missing-days fails the run. Older holes (11-14..11-24, un-backfillable
   because registries deleted those packages) are reported but tolerated, or the
   check would sit red forever and get ignored.
2. A THIN DAY. 2026-11-11 has 5 records and 2026-11-12 has 73, against a
   steady-state ~1,430/day. Both counted as "covered" for as long as existence
   was the only test, which is how a nearly-empty day passes for a good one.
   A day is thin when it falls under --min-day-ratio of the median day count;
   only thin days inside the recent window fail, for the same reason as above.
3. A STALE corpus: the newest record is older than --max-age-hours.

    python scripts/scan_gap.py                     # human summary, exit 1 if bad
    python scripts/scan_gap.py --json              # machine output
    python scripts/scan_gap.py --max-age-hours 48  # looser age threshold
    python scripts/scan_gap.py --recent-missing-days 0   # only "yesterday" counts
    python scripts/scan_gap.py --min-day-ratio 0   # existence only, no volume check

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
import statistics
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


def thin_days(days, ratio):
    """Days whose bundle count collapses relative to the median day.

    The median, not the mean, because two full-corpus runs (13,247 and 11,570)
    would drag a mean up and make ordinary days look thin. The floor of 1 keeps
    synthetic stores from failing on rounding.
    """
    if ratio <= 0 or not days:
        return [], None, None
    counts = [days[d] for d in days]
    median = statistics.median(counts)
    floor = max(1.0, median * ratio)
    thin = [d for d in sorted(days) if days[d] < floor]
    return thin, median, floor


def main(argv=None):
    ap = argparse.ArgumentParser(prog="scan-gap")
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--max-age-hours", type=float, default=30.0)
    ap.add_argument("--recent-missing-days", type=int, default=7,
                    help="a missing date within this many days of the newest one fails the run")
    ap.add_argument("--min-day-ratio", type=float, default=0.25,
                    help="a day under this fraction of the median day count is thin; 0 disables")
    ap.add_argument("--require-today", action="store_true",
                    help="also fail when no record carries today (UTC)")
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
    recent_missing = [m for m in missing
                      if (last - dt.date.fromisoformat(m)).days <= a.recent_missing_days]
    thin, median, floor = thin_days(days, a.min_day_ratio)
    thin_recent = [t.isoformat() for t in thin
                   if (last - t).days <= a.recent_missing_days]
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    today = now.date()
    today_covered = today in days
    age_h = (now - newest).total_seconds() / 3600.0 if newest else None
    stale = age_h is not None and age_h > a.max_age_hours
    # --require-today is the actionable half for the watchdog: a day still in
    # progress can be repaired by dispatching a scan, while a hole behind it
    # cannot be repaired at all.
    today_missing = a.require_today and not today_covered
    failed = stale or bool(recent_missing) or bool(thin_recent) or today_missing

    out = {
        "records": sum(days.values()),
        "days": len(days),
        "first": first.isoformat(),
        "last": last.isoformat(),
        "missing_dates": missing,
        "newest_stamp_utc": newest.isoformat() + "Z" if newest else None,
        "age_hours": round(age_h, 1) if age_h is not None else None,
        "max_age_hours": a.max_age_hours,
        "recent_missing_days": a.recent_missing_days,
        "recent_missing_dates": recent_missing,
        "median_records_per_day": median,
        "thin_floor": floor,
        "thin_dates": [t.isoformat() for t in thin],
        "thin_recent_dates": thin_recent,
        "today_utc": today.isoformat(),
        "today_covered": today_covered,
        "stale": stale,
        "failed": failed,
    }
    if a.json:
        print(json.dumps(out, indent=1))
    else:
        print("records %d over %d dates (%s .. %s)" % (out["records"], out["days"],
                                                       out["first"], out["last"]))
        print("missing dates: %s" % (", ".join(missing) if missing else "none"))
        print("newest record: %s (%.1f h old; limit %.0f h)"
              % (out["newest_stamp_utc"], age_h or 0.0, a.max_age_hours))
        recent_line = ", ".join(recent_missing) if recent_missing else "none"
        print("missing within %d days: %s" % (a.recent_missing_days, recent_line))
        if median is not None:
            print("median %.0f records/day; thin floor %.0f" % (median, floor))
            print("thin days: %s" % (", ".join(out["thin_dates"]) if thin else "none"))
        if stale:
            print("STALE")
        if recent_missing:
            print("CALENDAR HOLE (recent) - a scan day was lost and cannot be rebuilt")
        if thin_recent:
            print("THIN DAY (recent) - the day recorded far less than a normal scan")
        print("today (%s): %s" % (out["today_utc"], "covered" if today_covered else "NO RECORDS"))
        if today_missing:
            print("TODAY UNCOVERED - a catch-up scan can still record this day")
        if not failed:
            print("fresh")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
