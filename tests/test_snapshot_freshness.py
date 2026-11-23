# -*- coding: utf-8 -*-
"""The shipped snapshot must not be silently expired.

canari-mcp 0.1.4 shipped a snapshot whose newest attestation was 2026-11-06.
With a 14-day TTL, every gate_check answered "stale: attestation expired"
about a week after release, and the existing test only asserted that the
decision was one of ALLOW/BLOCK/REVIEW - so a wheel where everything blocks
passed CI. These tests close that hole.
"""
import os
import shutil
import sys
from datetime import datetime, timedelta, timezone

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import mcp_server

SNAPSHOT = os.path.join(HERE, "canari", "_snapshot")


def _bundles(store):
    return [fp for fp, _p in __import__("canari.consumer", fromlist=["iter_bundles"]).iter_bundles(store)]


@pytest.mark.freshness
def test_shipped_snapshot_is_not_already_expired():
    """At least one bundled attestation must still be valid right now."""
    f = mcp_server.store_freshness(SNAPSHOT)
    assert f["attestations"] > 0, "no bundles in the shipped snapshot"
    expired_pct = 100.0 * f["expired"] / f["attestations"]
    assert expired_pct <= 10.0, (
        "%.1f%% of the shipped attestations have expired (%d/%d): most components "
        "would answer BLOCK. Re-run the weekly scan and scripts/build_snapshot.py "
        "before releasing." % (expired_pct, f["expired"], f["attestations"]))


def test_store_current_flag_is_false_when_everything_expired(tmp_path):
    """An all-expired store must report store_current=False, not look healthy."""
    src = os.path.join(SNAPSHOT, "attestations")
    if not os.path.isdir(src):
        pytest.skip("no snapshot to copy")
    dst = tmp_path / "attestations"
    dst.mkdir()
    for name in sorted(os.listdir(src))[:3]:
        shutil.copy2(os.path.join(src, name), dst / name)
    far = datetime.now(timezone.utc) + timedelta(days=3650)
    f = mcp_server.store_freshness(str(tmp_path), now=far)
    assert f["expired"] == f["attestations"] > 0
    assert f["store_current"] is False
    assert f["snapshot_age_days"] is not None and f["snapshot_age_days"] > 3000


def test_store_current_true_for_a_fresh_store(tmp_path):
    src = os.path.join(SNAPSHOT, "attestations")
    if not os.path.isdir(src):
        pytest.skip("no snapshot to copy")
    dst = tmp_path / "attestations"
    dst.mkdir()
    for name in sorted(os.listdir(src))[:3]:
        shutil.copy2(os.path.join(src, name), dst / name)
    # ask "how current was it the moment it was generated"
    f0 = mcp_server.store_freshness(str(tmp_path))
    gen = f0["snapshot_generated_at"]
    when = datetime.fromisoformat(gen.replace("Z", "+00:00"))
    f = mcp_server.store_freshness(str(tmp_path), now=when)
    assert f["expired"] == 0
    assert f["store_current"] is True
    assert f["snapshot_age_days"] == 0.0


def test_freshness_reports_expiring_soon(tmp_path):
    src = os.path.join(SNAPSHOT, "attestations")
    if not os.path.isdir(src):
        pytest.skip("no snapshot to copy")
    dst = tmp_path / "attestations"
    dst.mkdir()
    for name in sorted(os.listdir(src))[:3]:
        shutil.copy2(os.path.join(src, name), dst / name)
    f0 = mcp_server.store_freshness(str(tmp_path))
    earliest = datetime.fromisoformat(f0["earliest_expires_at"].replace("Z", "+00:00"))
    # 12 hours before the earliest expiry: inside the 2-day warning window, none expired
    f = mcp_server.store_freshness(str(tmp_path), now=earliest - timedelta(hours=12))
    assert f["expiring_within_2_days"] > 0
    assert f["expired"] == 0
