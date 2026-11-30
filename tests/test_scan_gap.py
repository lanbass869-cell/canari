# -*- coding: utf-8 -*-
"""scan_gap.py: a missing day and a stale corpus both have to be visible."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.scan_gap import main as scan_gap_main  # noqa: E402


def _bundle(store, stamp):
    d = os.path.join(store, "attestations")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "npm_x_%s_aaaa.bundle.json" % stamp), "w").write("{}")


def test_missing_day_is_reported(tmp_path, capsys):
    _bundle(str(tmp_path), "20260101T000000")
    _bundle(str(tmp_path), "20260103T000000")
    rc = scan_gap_main(["--store", str(tmp_path), "--max-age-hours", "1000000", "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "2026-01-02" in out


def test_stale_corpus_fails(tmp_path, capsys):
    _bundle(str(tmp_path), "20260101T000000")
    rc = scan_gap_main(["--store", str(tmp_path), "--max-age-hours", "1", "--json"])
    assert rc == 1
    assert "\"stale\": true" in capsys.readouterr().out


def test_empty_store_is_an_error(tmp_path):
    os.makedirs(os.path.join(str(tmp_path), "attestations"), exist_ok=True)
    assert scan_gap_main(["--store", str(tmp_path)]) == 2
