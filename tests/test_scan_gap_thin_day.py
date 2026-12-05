# -*- coding: utf-8 -*-
"""A day that exists but recorded almost nothing is not a covered day.

Measured on the shipped dataset (2026-12-05): 2026-11-11 holds 5 bundles and
2026-11-12 holds 73, against a median of 1,430 per day. scan_gap.py called both
covered, because coverage was tested by existence alone -- the same shape of bug
as the 12-02 hole, one level down.

The reference is the median day count, not the mean: two full-corpus runs
(13,247 on 11-25 and 11,570 on 11-26) push a mean up and would make ordinary
days look thin. Only thin days inside --recent-missing-days fail, because a
nearly-empty day 30 days back cannot be repaired either.
"""
import datetime as dt
import json
import os
import subprocess
import sys

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "scripts", "scan_gap.py")


def _today():
    return dt.datetime.now(dt.timezone.utc).date()


def make_store(tmp_path, per_date):
    """per_date: {date: how many bundles to write on that date}."""
    att = tmp_path / "attestations"
    att.mkdir(parents=True)
    for d, n in per_date.items():
        for i in range(n):
            name = "pypi_demo_%sT%02d0000_%04x.bundle.json" % (
                d.strftime("%Y%m%d"), i % 24, i)
            (att / name).write_text("{}", encoding="utf-8")
    return str(tmp_path)


def run(store, *extra):
    p = subprocess.run([sys.executable, SCRIPT, "--store", store, "--json"] + list(extra),
                       capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


def test_recent_thin_day_fails(tmp_path):
    last = _today() - dt.timedelta(days=1)
    per_date = {last - dt.timedelta(days=i): 100 for i in range(0, 7)}
    per_date[last - dt.timedelta(days=3)] = 2
    store = make_store(tmp_path, per_date)
    rc, out = run(store, "--max-age-hours", "30")
    thin = (last - dt.timedelta(days=3)).isoformat()
    assert out["thin_dates"] == [thin], out
    assert out["thin_recent_dates"] == [thin], out
    assert out["median_records_per_day"] == 100, out
    assert rc == 1, "a day that recorded 2%% of a normal day must fail, not just be printed"


def test_ancient_thin_day_is_tolerated(tmp_path):
    last = _today() - dt.timedelta(days=1)
    # eight consecutive recent days, so the only hole is the old gap itself
    per_date = {last - dt.timedelta(days=i): 100 for i in range(0, 8)}
    old = last - dt.timedelta(days=40)
    per_date[old] = 1
    store = make_store(tmp_path, per_date)
    rc, out = run(store, "--max-age-hours", "30")
    assert old.isoformat() in out["thin_dates"], out
    assert out["thin_recent_dates"] == [], out
    assert rc == 0, "an unrepairable old thin day must not keep the watchdog red"


def test_ratio_zero_disables_the_volume_test(tmp_path):
    last = _today() - dt.timedelta(days=1)
    per_date = {last - dt.timedelta(days=i): 100 for i in range(0, 7)}
    per_date[last - dt.timedelta(days=2)] = 1
    store = make_store(tmp_path, per_date)
    rc, out = run(store, "--max-age-hours", "30", "--min-day-ratio", "0")
    assert out["thin_dates"] == [], out
    assert rc == 0, out


def test_median_ignores_the_two_full_corpus_days(tmp_path):
    """The 11-25/11-26 full scans must not raise the reference."""
    last = _today() - dt.timedelta(days=1)
    per_date = {last - dt.timedelta(days=i): 100 for i in range(0, 8)}
    per_date[last - dt.timedelta(days=8)] = 9000
    per_date[last - dt.timedelta(days=9)] = 8000
    store = make_store(tmp_path, per_date)
    rc, out = run(store, "--max-age-hours", "30")
    assert out["median_records_per_day"] == 100, out
    assert out["thin_dates"] == [], out
    assert rc == 0, out
