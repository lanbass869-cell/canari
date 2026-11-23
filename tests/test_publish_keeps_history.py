# -*- coding: utf-8 -*-
"""Publishing must never delete already-published history.

The weekly CI scan seeds out/ from dataset/, scans, then runs sync_dataset.
out/feed only holds the files this run produced, so a rmtree-then-copy wiped
every previous week's feed: measured 2026-11-23, 21 published feeds became 3
and 3 drift reports became 1. Same failure class as the attestation shrink on
6f7f5ca, which only seeded attestations and left the other directories open.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from scripts import sync_dataset as sd


def test_feeds_are_merged_not_replaced(tmp_path, monkeypatch):
    out = tmp_path / "out"
    ds = tmp_path / "dataset"
    (out / "feed").mkdir(parents=True)
    (ds / "feeds").mkdir(parents=True)
    (out / "attestations").mkdir(parents=True)
    (out / "drift").mkdir(parents=True)

    old = ds / "feeds" / "run-feed-OLD.json"
    old.write_text(json.dumps({"old": True}), encoding="utf-8")
    (out / "feed" / "run-feed-NEW.json").write_text(json.dumps({"new": True}),
                                                    encoding="utf-8")

    monkeypatch.setattr(sd, "OUT", str(out))
    monkeypatch.setattr(sd, "DS", str(ds))
    monkeypatch.setattr(sd, "_rebuild_canonical_feed", lambda: "feed-multi-X.json")

    sd.sync()

    names = sorted(p.name for p in (ds / "feeds").glob("*.json"))
    assert "run-feed-OLD.json" in names, names
    assert "run-feed-NEW.json" in names, names


def test_drift_is_merged_not_replaced(tmp_path, monkeypatch):
    out = tmp_path / "out"
    ds = tmp_path / "dataset"
    for d in ("feed", "attestations", "drift"):
        (out / d).mkdir(parents=True)
    (ds / "drift").mkdir(parents=True)

    (ds / "drift" / "drift-OLD.json").write_text("{}", encoding="utf-8")
    (out / "drift" / "drift-NEW.json").write_text("{}", encoding="utf-8")

    monkeypatch.setattr(sd, "OUT", str(out))
    monkeypatch.setattr(sd, "DS", str(ds))
    monkeypatch.setattr(sd, "_rebuild_canonical_feed", lambda: "x.json")

    sd.sync()

    names = sorted(p.name for p in (ds / "drift").glob("*.json"))
    assert "drift-OLD.json" in names and "drift-NEW.json" in names, names
