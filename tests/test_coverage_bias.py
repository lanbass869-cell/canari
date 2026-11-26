# -*- coding: utf-8 -*-
"""The three bias cases must be computable, not just asserted.

docs/research/observable-denominator-20261126.md claims, among other things,
that a rate computed on a rank-selected subset differs from the same rate on
the full population (dsh: 22.5% vs 55.9%) and that a listing which still holds
dead entries inflates a coverage denominator. These tests pin the arithmetic on
synthetic inputs so the numbers in the note cannot silently drift from the code.
"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "scripts"))

import coverage_bias as cb
from canari.signing import load_or_generate_keypair, sign_attestation


def _att(name, commit="", version="1.0.0", at="2026-11-20T00:00:00Z"):
    checks = [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "t"}]
    if commit:
        checks.append({"id": "L0.2_DECLARED_COMMIT", "verdict": "pass", "tool": "t",
                       "evidence_ref": "dsh-so:commit=" + commit})
    return {"subject": {"name": name, "version": version, "registry": "dsh-registry",
                        "artifact_sha256": "0" * 64},
            "verdict": "pass-with-findings", "scenario_sha256": "b" * 64,
            "generated_at": at, "expires_at": "2099-01-01T00:00:00Z",
            "evidence_refs": ["x"], "checks": checks}


def _write(tmp_path, name, att, signer):
    p = tmp_path / name
    p.write_text(json.dumps(sign_attestation(att, signer)), encoding="utf-8")


def test_selection_bias_is_arithmetic(tmp_path):
    """4 of 4 tracked declare a commit; 1 of 4 in the full population does."""
    signer, _p, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    full = tmp_path / "full" / "attestations"
    tracked = tmp_path / "tracked"
    full.mkdir(parents=True)
    tracked.mkdir()
    for i in range(4):
        _write(full, "dsh_f%d.bundle.json" % i, _att("f%d" % i, commit="a" * 40 if i == 0 else ""), signer)
    for i in range(4):
        _write(tracked, "dsh_t%d.json" % i, _att("t%d" % i, commit="b" * 40), signer)
    out = cb.dsh_rates(str(tmp_path / "full"), str(tracked))
    assert out["full_commit_pct"] == 25.0
    assert out["tracked_commit_pct"] == 100.0
    assert out["amplification"] == 0.25


def test_the_tracked_rate_uses_the_newest_record_per_name(tmp_path):
    signer, _p, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    full = tmp_path / "full" / "attestations"
    tracked = tmp_path / "tracked"
    full.mkdir(parents=True)
    tracked.mkdir()
    _write(full, "dsh_x.bundle.json", _att("x", commit="c" * 40), signer)
    _write(tracked, "dsh_x_old.json", _att("x", commit="", at="2026-11-01T00:00:00Z"), signer)
    _write(tracked, "dsh_x_new.json", _att("x", commit="d" * 40, at="2026-11-20T00:00:00Z"), signer)
    out = cb.dsh_rates(str(tmp_path / "full"), str(tracked))
    assert out["tracked_n"] == 1 and out["tracked_commit_pct"] == 100.0


def test_dead_names_stay_in_the_listing(tmp_path):
    signer, _p, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    ds = tmp_path / "ds"
    ds.mkdir()
    for i in range(2):
        _write(ds, "pypi_ok%d.json" % i, _att("ok%d" % i), signer)
    cache = tmp_path / "simple.html"
    cache.write_text('<a href="/simple/mcp-server-a/">a</a>'
                     '<a href="/simple/mcp-server-b/">b</a>'
                     '<a href="/simple/mcp-server-gone/">g</a>',
                     encoding="utf-8")
    out = cb.pypi_live(str(cache), str(ds))
    assert out["listed"] == 3
    assert out["tracked"] == 0, "names in the listing but not in the ledger are not covered"
    assert out["reported_pct"] == 0.0


def test_npm_reports_both_denominators(tmp_path):
    out = cb.main.__globals__["NPM_MEASURED"]
    assert out["ci_total"] < out["local_total"], (
        "the recorded case is exactly that the same query returns different totals")

def test_the_full_rate_is_recoverable_from_the_published_index(tmp_path):
    """A reviewer has the release, not our disk: the index carries the content
    address per row, so both figures must come out of it."""
    from canari import population
    from canari.signing import export_public_key
    signer, pub, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    store = tmp_path / "store"
    att = store / "attestations"
    att.mkdir(parents=True)
    _write(att, "dsh_a.bundle.json", _att("a", commit="e" * 40), signer)
    _write(att, "dsh_b.bundle.json", _att("b", commit=""), signer)
    (store / "public_key.json").write_text(export_public_key(pub), encoding="utf-8")
    idx = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(idx))

    ds = tmp_path / "ds"
    ds.mkdir()
    _write(ds, "dsh_t.json", _att("t", commit="f" * 40), signer)

    out = cb.dsh_rates_from_population(str(idx), str(ds))
    assert out["full_n"] == 2 and out["full_commit_pct"] == 50.0
    assert out["tracked_n"] == 1 and out["tracked_commit_pct"] == 100.0
