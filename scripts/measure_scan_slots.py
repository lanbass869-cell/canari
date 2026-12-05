# -*- coding: utf-8 -*-
"""Measure the daily scan's real cadence, instead of quoting its timeout.

Two numbers in .github/workflows/scan-gap-watch.yml were assumptions:

  * "the scan holds the concurrency group for up to 350 minutes" -- 350 is the
    timeout-minutes in attestation-scan.yml, not a measurement.
  * "delivers this repo's cron runs 9-19 h late".

Both decide whether a second cron window is worth anything, so measure them.

A caveat this script refuses to paper over: with two cron slots per day and
roughly one scheduled run per day, you cannot attribute a run to a slot. Any
slot-level "missed" count is manufactured by the attribution rule. So this
reports only what the run timestamps themselves prove -- runs per day, days with
no run, the gap between consecutive runs, durations, and the hour of day the
deliveries actually land in.

Usage: python scripts/measure_scan_slots.py [--days 30]
"""
import argparse
import collections
import datetime as dt
import json
import sys
import urllib.request

REPO = "lanbass869-cell/canari"
WF = "attestation-scan.yml"


def fetch(url):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                               "User-Agent": "canari-cadence"})
    with urllib.request.urlopen(req, timeout=30) as fh:
        return json.load(fh)


def runs(pages=4):
    out = []
    for p in range(1, pages + 1):
        d = fetch("https://api.github.com/repos/%s/actions/workflows/%s/runs?per_page=100&page=%d"
                  % (REPO, WF, p))
        batch = d.get("workflow_runs", [])
        out.extend(batch)
        if len(batch) < 100:
            break
    return out


def parse(ts):
    return dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=30)
    a = ap.parse_args()

    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    since = now - dt.timedelta(days=a.days)
    sched = sorted((r for r in runs()
                    if r["event"] == "schedule" and parse(r["created_at"]) >= since),
                   key=lambda r: r["created_at"])

    starts = [parse(r["created_at"]) for r in sched]
    per_day = collections.Counter(s.date() for s in starts)
    hours = collections.Counter(s.hour for s in starts)
    durations = []
    for r in sched:
        if r.get("run_started_at"):
            durations.append((parse(r["updated_at"]) - parse(r["run_started_at"])).total_seconds() / 60.0)

    # every calendar day in the window, so days with no run are countable
    days, d = [], since.date()
    while d <= now.date():
        days.append(d)
        d += dt.timedelta(days=1)
    empty = [x.isoformat() for x in days if x not in per_day]
    gaps = [round((b - a2).total_seconds() / 3600.0, 1) for a2, b in zip(starts, starts[1:])]

    print(json.dumps({
        "window_days": a.days,
        "schedule_runs": len(sched),
        "runs_per_day": round(len(sched) / max(len(days), 1), 2),
        "days_with_no_run": len(empty),
        "empty_days": empty,
        "max_gap_hours": max(gaps) if gaps else None,
        "gaps_over_26h": [g for g in gaps if g > 26],
        "duration_min": {"min": round(min(durations), 1), "max": round(max(durations), 1),
                         "mean": round(sum(durations) / len(durations), 1)} if durations else None,
        "delivery_hour_utc_histogram": dict(sorted(hours.items())),
        "runs": [{"started": parse(r["created_at"]).strftime("%m-%d %H:%M"),
                  "duration_min": round((parse(r["updated_at"])
                                         - parse(r["run_started_at"])).total_seconds() / 60.0, 1)
                  if r.get("run_started_at") else None,
                  "conclusion": r["conclusion"]} for r in sched],
    }, indent=1))


if __name__ == "__main__":
    sys.exit(main())
