# -*- coding: utf-8 -*-
"""The release path must refuse to ship a wheel whose snapshot is already dead."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "scripts"))

import release  # noqa: E402


def _payload(gen, exp, verdict="pass"):
    return {"predicate": {"generated_at": gen, "expires_at": exp, "verdict": verdict}}


NOW = datetime(2026, 11, 23, 12, 0, 0, tzinfo=timezone.utc)


def test_fresh_snapshot_is_ok():
    p = [_payload("2026-11-23T09:00:00Z", "2026-12-07T09:00:00Z")]
    s = release.wheel_snapshot_stats(p, now=NOW, max_age_days=3)
    assert s["ok"] is True
    assert s["expired"] == 0
    assert s["age_days"] == pytest.approx(0.13, abs=0.02)


def test_expired_snapshot_is_not_ok():
    p = [_payload("2026-11-06T14:26:59Z", "2026-11-17T14:26:59Z")]
    s = release.wheel_snapshot_stats(p, now=NOW, max_age_days=3)
    assert s["ok"] is False
    assert s["expired"] == 1
    assert s["age_days"] > 16


def test_old_but_not_yet_expired_snapshot_is_not_ok():
    p = [_payload("2026-11-10T14:26:59Z", "2026-12-20T14:26:59Z")]
    s = release.wheel_snapshot_stats(p, now=NOW, max_age_days=3)
    assert s["expired"] == 0
    assert s["ok"] is False, "13-day-old snapshot passed the age gate"


def test_empty_snapshot_is_not_ok():
    s = release.wheel_snapshot_stats([], now=NOW)
    assert s["ok"] is False
    assert s["attestations"] == 0


def test_mixed_snapshot_reports_the_expired_count():
    p = [_payload("2026-11-23T09:00:00Z", "2026-12-07T09:00:00Z"),
         _payload("2026-11-06T09:00:00Z", "2026-11-17T09:00:00Z")]
    s = release.wheel_snapshot_stats(p, now=NOW, max_age_days=3)
    assert s["attestations"] == 2
    assert s["expired"] == 1
    assert s["ok"] is False


def test_verify_built_wheels_uses_the_artifact_not_the_tree(tmp_path):
    import zipfile
    w = tmp_path / "canari_mcp-9.9.9-py3-none-any.whl"
    with zipfile.ZipFile(w, "w") as z:
        z.writestr("canari/__init__.py", "")
    with pytest.raises(SystemExit):
        release.verify_built_wheels(str(tmp_path))
