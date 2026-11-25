# -*- coding: utf-8 -*-
"""Whole-market dsh coverage, and the disappearance path that never ran.

Two things are pinned here:

1. `dsh_enumerate(names=[...])` must report a name that is no longer in the
   index. baseline.py has a branch for `pkg["absent"]` (BUG-101: record the
   disappearance instead of letting the old pass stand), but nothing ever set
   that key - the branch was unreachable, and the behaviour our own research
   doc cites as evidence ("dsh entries do disappear from the index") could not
   actually be produced by our code.
2. Full-population mode merges a whole-index pass with a bounded enrichment
   pass. The enrichment endpoint is ~0.2 s per plugin; doing it for all 16,256
   would take hours, so the bulk tier must not call it.
"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import canari.baseline as bl
from canari import npm_enum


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


INDEX = {"plugins": [{"name": "present", "author": "a",
                      "versions": [{"version": "1.0.0", "publishTimestamp": 5,
                                    "source": {"commit": "a" * 40}}]}]}


def test_a_name_that_left_the_index_is_reported_absent(monkeypatch):
    monkeypatch.setattr(npm_enum, "_opener", lambda: _Opener(INDEX))
    out = npm_enum.dsh_enumerate(names=["present", "ghost"], with_security=False)
    by = {p["name"]: p for p in out}
    assert by["present"].get("absent") is None
    assert by["ghost"] == {"name": "ghost", "absent": True}


def test_full_inventory_merges_bulk_enrichment_and_absence(monkeypatch):
    def fake(limit=None, with_security=True, names=None):
        if names:
            out = []
            for n in names:
                if n == "alpha":
                    out.append({"name": "alpha", "version": "9.9.9",
                                "install_verdict": "passed"})
                else:
                    out.append({"name": n, "absent": True})
            return out
        assert with_security is False, "the bulk tier must not do per-plugin calls"
        return [{"name": "alpha", "version": "1.0.0"},
                {"name": "beta", "version": "2.0.0"}]

    monkeypatch.setattr(npm_enum, "dsh_enumerate", fake)
    inv = {p["name"]: p for p in bl._dsh_full_inventory(10, ["alpha", "ghost"])}
    assert inv["alpha"]["version"] == "9.9.9", "enriched record must replace the bulk one"
    assert inv["alpha"]["install_verdict"] == "passed"
    assert inv["beta"]["version"] == "2.0.0"
    assert inv["ghost"]["absent"] is True


def test_run_multi_records_an_absent_component_as_unsupported(tmp_path):
    """The BUG-101 branch: a tracked plugin that vanished must not keep its pass."""
    inv = [{"name": "ghost", "absent": True}]
    r = bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=0,
                     dsh_limit=0, dsh_inventory=inv, out_dir=str(tmp_path))
    assert r["total"] == 1
    assert r["results"][0]["verdict"] == "unsupported"
    bundle = json.load(open(r["results"][0]["bundle"], encoding="utf-8"))
    ids = {c["id"]: c["verdict"] for c in bundle["payload"]["checks"]}
    assert ids["L1.1_REGISTRY_PRESENT"] == "unsupported"