
# -*- coding: utf-8 -*-
"""scan_gap must fail on a lost scan day, not merely print it.

The bug this pins down: missing_dates was computed and reported, but the exit
code only looked at record age. On 2026-12-03 the daily scan for 2026-12-02 had
never fired, the script named that hole in its own output, and still exited 0 -
because the newest record was only 12.9 h old. A watchdog that prints the thing
it exists to catch is not a watchdog.

The other direction matters just as much: 11-14..11-24 are permanently missing
and cannot be backfilled (registries deleted those packages). If any historical
hole failed the run, the check would be red forever and get ignored. So only a
hole within recent_missing_days of the newest record fails.
"""
import datetime as dt
import json
import os
import subprocess
import sys

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "scripts", "scan_gap.py")


def make_store(tmp_path, dates):
    """Create a dataset-shaped store with one bundle per date in dates."""
    att = tmp_path / "attestations"
    att.mkdir(parents=True)
    for d in dates:
        name = "pypi_demo_%sT040000_deadbeef.bundle.json" % d.strftime("%Y%m%d")
        (att / name).write_text("{}", encoding="utf-8")
    return str(tmp_path)


def _last_day():
    """Anchor the fixtures to the real clock.

    These tests used a hardcoded 2026-12-03. They verified holes, but the same
    fixtures were also judged by --max-age-hours, so two days later every one of
    them went red for staleness and the hole assertions stopped meaning anything.
    Relative dates keep the age axis constant across the calendar.
    """
    return dt.datetime.now(dt.timezone.utc).date()


def run(store, *extra):
    p = subprocess.run([sys.executable, SCRIPT, "--store", store, "--json"] + list(extra),
                       capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


def test_recent_hole_fails_even_when_records_are_fresh(tmp_path):
    last = _last_day()
    dates = [last - dt.timedelta(days=i) for i in (0, 2, 3, 4, 5)]
    store = make_store(tmp_path, dates)
    rc, out = run(store, "--max-age-hours", "30")
    hole = (last - dt.timedelta(days=1)).isoformat()
    assert hole in out["missing_dates"], out
    assert out["recent_missing_dates"] == [hole], out
    assert out["stale"] is False, out
    assert rc == 1, "a lost scan day must fail the run, not just be printed"


def test_historical_hole_is_tolerated(tmp_path):
    last = _last_day()
    dates = [last - dt.timedelta(days=i) for i in range(0, 10)]
    dates.append(last - dt.timedelta(days=30))
    store = make_store(tmp_path, dates)
    rc, out = run(store, "--max-age-hours", "30")
    assert out["missing_dates"], "the old hole should still be reported"
    assert out["recent_missing_dates"] == [], out
    assert rc == 0, "an un-backfillable old hole must not keep the watchdog red forever"


def test_still_fails_on_stale_records(tmp_path):
    store = make_store(tmp_path, [dt.date(2026, 1, 1)])
    rc, out = run(store, "--max-age-hours", "1")
    assert out["missing_dates"] == [], out
    assert out["stale"] is True, out
    assert rc == 1


def test_no_holes_and_fresh_exits_zero(tmp_path):
    last = _last_day()
    dates = [last - dt.timedelta(days=i) for i in range(0, 6)]
    store = make_store(tmp_path, dates)
    rc, out = run(store, "--max-age-hours", "30")
    assert out["missing_dates"] == [] and out["recent_missing_dates"] == [], out
    assert rc == 0


def test_recent_missing_days_is_configurable(tmp_path):
    last = _last_day()
    dates = [last - dt.timedelta(days=i) for i in (0, 2, 3, 4, 5)]
    store = make_store(tmp_path, dates)
    rc_wide, _ = run(store, "--max-age-hours", "30", "--recent-missing-days", "14")
    assert rc_wide == 1
    rc_zero, out_zero = run(store, "--max-age-hours", "30", "--recent-missing-days", "0")
    assert out_zero["recent_missing_dates"] == [], out_zero
    assert rc_zero == 0


# ---------------------------------------------------------------- today coverage

def _today_stamp():
    import datetime as _dt
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%S")


def test_today_uncovered_does_not_fail_without_the_flag(tmp_path):
    """Backwards compatible: the plain check is about holes behind us."""
    last = _last_day() - dt.timedelta(days=1)
    dates = [last - dt.timedelta(days=i) for i in range(0, 5)]
    store = make_store(tmp_path, dates)
    rc, out = run(store, "--max-age-hours", "1000000")
    assert out["today_covered"] is False, out
    assert rc == 0, "without --require-today an open day is reported, not fatal"


def test_today_uncovered_fails_with_require_today(tmp_path):
    last = _last_day() - dt.timedelta(days=1)
    dates = [last - dt.timedelta(days=i) for i in range(0, 5)]
    store = make_store(tmp_path, dates)
    rc, out = run(store, "--max-age-hours", "1000000", "--require-today")
    assert out["today_covered"] is False, out
    assert rc == 1, "an uncovered today is the one case a catch-up run can still fix"


def test_today_covered_passes(tmp_path):
    att = tmp_path / "attestations"
    att.mkdir(parents=True)
    name = "pypi_demo_" + _today_stamp() + "_aaaa.bundle.json"
    (att / name).write_text("{}", encoding="utf-8")
    rc, out = run(str(tmp_path), "--max-age-hours", "1000000", "--require-today")
    assert out["today_covered"] is True, out
    assert rc == 0, out
