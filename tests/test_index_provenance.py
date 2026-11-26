# -*- coding: utf-8 -*-
"""A coverage number is only as good as the name list behind it.

Found 2026-11-25 while checking a claim in run_weekly.py: the local PyPI simple
index cache was 370 hours old, the refresh timed out, and the scan fell back to
the stale list - which still contained a project PyPI now answers 404 for. The
fallback is correct for availability; treating its output as "today's ecosystem"
is not. So the provenance is recorded and surfaced in the metrics line.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "scripts"))

from canari import npm_enum
import ledger_metrics


def test_a_fresh_cache_is_reported_as_such(tmp_path):
    idx = tmp_path / "simple.html"
    idx.write_text("<html>" + "/simple/demo-pkg/" + "</html>", encoding="utf-8")
    npm_enum.LAST_INDEX_STATE.clear()
    got = npm_enum.fetch_simple_index(cache_path=str(idx), ttl_hours=24)
    assert got is not None
    assert npm_enum.LAST_INDEX_STATE["source"] == "cache-fresh"
    assert npm_enum.LAST_INDEX_STATE["age_hours"] < 1


def test_the_state_file_lands_in_the_metrics_line(tmp_path):
    store = tmp_path / "out" / "attestations"
    store.mkdir(parents=True)
    (tmp_path / "out" / "pypi_index_state.json").write_text(json.dumps(
        {"source": "cache-stale", "age_hours": 370.5, "enumerated": 700}),
        encoding="utf-8")
    out = ledger_metrics.collect(str(store))
    assert out["pypi_index"]["source"] == "cache-stale"
    assert out["pypi_index"]["age_hours"] > 300


def test_a_missing_state_file_is_not_an_error(tmp_path):
    store = tmp_path / "out" / "attestations"
    store.mkdir(parents=True)
    out = ledger_metrics.collect(str(store))
    assert "pypi_index" not in out

def test_the_scan_state_file_is_found_next_to_out(tmp_path, monkeypatch):
    """The scan writes out/pypi_index_state.json; the metrics step used to look
    only beside the dataset, so no metrics line ever carried the provenance."""
    monkeypatch.chdir(tmp_path)
    store = tmp_path / "out" / "attestations"
    store.mkdir(parents=True)
    (tmp_path / "out" / "pypi_index_state.json").write_text(
        json.dumps({"source": "network", "age_hours": 0.0, "enumerated": 700}),
        encoding="utf-8")
    out = ledger_metrics.collect(str(store))
    assert out["pypi_index"]["source"] == "network"
    assert out["pypi_index"]["read_from"].endswith("pypi_index_state.json")
