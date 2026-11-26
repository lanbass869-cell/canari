# -*- coding: utf-8 -*-
"""The same query answers differently from different vantage points.

On 2026-11-26 the npm keyword search reported total=2750 from a CI runner and
3,152 from this host, and each vantage paginated consistently to its own total.
Two points are an anecdote; the point of this probe is that every scan records
one, from the same fixed environment, so the series either stays put (and the
earlier gap was a snapshot difference) or drifts (and the instrument is the
thing that moved).

The probe must not touch the ledger: it measures the interface, not an ecosystem.
"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "scripts"))

from canari import npm_enum
import ledger_metrics


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Opener:
    def __init__(self, payload):
        self.payload = payload

    def open(self, req, timeout=0):
        return _Resp(json.dumps(self.payload).encode("utf-8"))


def test_probe_reports_the_total_it_saw(monkeypatch):
    monkeypatch.setattr(npm_enum, "_opener", lambda: _Opener({"total": 2750, "objects": []}))
    got = npm_enum.npm_search_total()
    assert got["total"] == 2750
    assert got["query"] == "keywords:modelcontextprotocol"
    assert got["fetched_at"].endswith("Z")


def test_probe_failure_is_not_swallowed_silently(monkeypatch):
    class Boom:
        def open(self, req, timeout=0):
            raise OSError("connection reset")
    monkeypatch.setattr(npm_enum, "_opener", lambda: Boom())
    try:
        npm_enum.npm_search_total()
    except OSError as e:
        assert "connection reset" in str(e)
    else:
        raise AssertionError("a failed probe must raise, so the caller can log it")


def test_the_probe_lands_in_the_metrics_line(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    store = tmp_path / "out" / "attestations"
    store.mkdir(parents=True)
    (tmp_path / "out" / "npm_search_state.json").write_text(
        json.dumps({"query": "keywords:modelcontextprotocol", "total": 3152,
                    "fetched_at": "2026-11-26T14:30:00Z"}), encoding="utf-8")
    out = ledger_metrics.collect(str(store))
    assert out["npm_search"]["total"] == 3152
    assert out["npm_search"]["query"].startswith("keywords:")

def test_a_429_is_retried_then_reported(monkeypatch):
    """CI hit HTTP 429 on the first attempt (2026-11-26). One retry is worth the
    six seconds; after that the caller must record the error, not silence."""
    import canari.npm_enum as ne
    calls = {"n": 0}

    class Flaky:
        def open(self, req, timeout=0):
            calls["n"] += 1
            if calls["n"] < 2:
                raise OSError("HTTP Error 429: Too Many Requests")
            return _Resp(json.dumps({"total": 3152, "objects": []}).encode("utf-8"))

    monkeypatch.setattr(ne, "_opener", lambda: Flaky())
    got = ne.npm_search_total(backoff=0)
    assert got["total"] == 3152 and got["attempts"] == 2


def test_persistent_failure_raises_after_the_last_attempt(monkeypatch):
    import canari.npm_enum as ne
    calls = {"n": 0}

    class Always:
        def open(self, req, timeout=0):
            calls["n"] += 1
            raise OSError("HTTP Error 429: Too Many Requests")

    monkeypatch.setattr(ne, "_opener", lambda: Always())
    try:
        ne.npm_search_total(retries=1, backoff=0)
    except OSError as e:
        assert "429" in str(e)
    else:
        raise AssertionError("must raise after the last attempt")
    assert calls["n"] == 2
