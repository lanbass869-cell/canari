# -*- coding: utf-8 -*-
"""dsh must not silently age out of the shipped snapshot.

The weekly scan refreshes dsh from the names stored under `dsh-registry:` in
state.json. CI seeds state from meta_baseline.json, which only carries
components that once had a maintainers/homepage snapshot - dsh never did. So CI
found zero dsh names, rescanned nothing, and all 1,590 dsh attestations in
dataset/ expired (measured 2026-11-24: shipped snapshot had 0 dsh records).

The names are recoverable from the published bundles themselves.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.state import StateStore, seed_component_names_from_bundles


def _bundle(dirpath, fname, registry, name, version):
    payload = {"subject": {"registry": registry, "name": name, "version": version,
                           "artifact_sha256": "a" * 64},
               "verdict": "pass", "generated_at": "2026-11-01T00:00:00Z"}
    with open(os.path.join(dirpath, fname), "w", encoding="utf-8") as f:
        json.dump({"envelope": {"payload": "", "payloadType": "x", "signatures": []},
                   "payload": payload}, f)


def test_dsh_names_are_recovered_and_others_ignored(tmp_path):
    att = tmp_path / "attestations"
    att.mkdir()
    _bundle(att, "a.json", "dsh-registry", "dsh-alpha", "1.0.0")
    _bundle(att, "b.json", "dsh-registry", "dsh-beta", "2.0.0")
    _bundle(att, "c.json", "npm", "some-npm-pkg", "3.0.0")

    state = str(tmp_path / "state.json")
    n = seed_component_names_from_bundles(state, str(att))
    assert n == 2

    comps = StateStore(state)._data["components"]
    assert "dsh-registry:dsh-alpha" in comps
    assert "dsh-registry:dsh-beta" in comps
    assert "npm:some-npm-pkg" not in comps
    # names only: the next scan fills version and digest
    assert comps["dsh-registry:dsh-alpha"]["sha256"] == ""


def test_seeding_is_idempotent_and_keeps_existing_entries(tmp_path):
    att = tmp_path / "attestations"
    att.mkdir()
    _bundle(att, "a.json", "dsh-registry", "dsh-alpha", "1.0.0")
    state = str(tmp_path / "state.json")

    st = StateStore(state)
    st.set_component("dsh-registry:dsh-alpha", "0.9.0", "b" * 64, "d" * 64)
    st.save()

    assert seed_component_names_from_bundles(state, str(att)) == 0
    comp = StateStore(state).get_component("dsh-registry:dsh-alpha")
    assert comp["version"] == "0.9.0" and comp["sha256"] == "b" * 64


def test_missing_directory_is_not_an_error(tmp_path):
    assert seed_component_names_from_bundles(str(tmp_path / "s.json"),
                                             str(tmp_path / "nope")) == 0
