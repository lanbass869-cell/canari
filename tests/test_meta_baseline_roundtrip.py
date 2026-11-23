# -*- coding: utf-8 -*-
"""The metadata baseline has to survive the trip through the public dataset.

Why: deep scan records maintainers/homepage in out/state.json, but that file is
gitignored. Attestations do not carry those fields (measured 2026-11-23: 0 of
893 published records had subject.maintainers). So a fresh CI runner never has a
previous snapshot, L2.5_METADATA_ANOMALY can never compare, and the check is
decoration. dataset/meta_baseline.json is the carrying medium.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.state import StateStore, export_meta_baseline, seed_state_from_baseline


def _state(path):
    s = StateStore(path)
    s.set_component("npm:real-pkg", "1.2.3", "a" * 64, "d" * 64,
                    meta={"maintainers": ["alice"], "homepage": "https://ex"})
    s.set_component("npm:placeholder", "0.1.0", "", "",
                    meta={"tier": "meta", "registry": "npm"})
    s.save()
    return path


def test_exports_only_real_baselines(tmp_path):
    st = _state(str(tmp_path / "state.json"))
    n = export_meta_baseline(st, str(tmp_path / "meta_baseline.json"))
    assert n == 1
    doc = json.load(open(str(tmp_path / "meta_baseline.json"), encoding="utf-8"))
    assert list(doc["components"]) == ["npm:real-pkg"]
    assert doc["components"]["npm:real-pkg"]["maintainers"] == ["alice"]


def test_export_never_leaks_local_paths(tmp_path):
    """attestation_digest in state.json holds a local Windows path."""
    st = _state(str(tmp_path / "state.json"))
    export_meta_baseline(st, str(tmp_path / "meta_baseline.json"))
    blob = open(str(tmp_path / "meta_baseline.json"), encoding="utf-8").read()
    assert "attestation_digest" not in blob
    assert ":\\" not in blob and "E:/" not in blob


def test_seed_restores_the_baseline(tmp_path):
    src = _state(str(tmp_path / "state.json"))
    bl = str(tmp_path / "meta_baseline.json")
    export_meta_baseline(src, bl)

    fresh = str(tmp_path / "fresh" / "state.json")
    n = seed_state_from_baseline(fresh, bl)
    assert n == 1
    comp = StateStore(fresh).get_component("npm:real-pkg")
    assert comp["meta"]["maintainers"] == ["alice"]
    assert comp["meta"]["homepage"] == "https://ex"


def test_seed_does_not_clobber_a_fresh_scan(tmp_path):
    bl = str(tmp_path / "meta_baseline.json")
    export_meta_baseline(_state(str(tmp_path / "a.json")), bl)

    mine = StateStore(str(tmp_path / "b.json"))
    mine.set_component("npm:real-pkg", "9.9.9", "b" * 64, "e" * 64,
                       meta={"maintainers": ["bob"], "homepage": "https://new"})
    mine.save()
    seed_state_from_baseline(str(tmp_path / "b.json"), bl)
    comp = StateStore(str(tmp_path / "b.json")).get_component("npm:real-pkg")
    assert comp["version"] == "9.9.9"
    assert comp["meta"]["maintainers"] == ["bob"]


def test_seed_is_a_noop_without_the_file(tmp_path):
    assert seed_state_from_baseline(str(tmp_path / "state.json"),
                                    str(tmp_path / "missing.json")) == 0
