# -*- coding: utf-8 -*-
"""Verify every run, re-sign only when the facts moved.

Why this exists: covering a whole marketplace at daily cadence used to mean
writing a fresh copy of every record every day. dsh has 16,256 plugins at
~3.2 KB each, i.e. ~52 MB/day of git history for zero new information. The rule
now is: the scan always re-checks, and a new record is minted only when the
facts changed or the standing signature is near expiry.

The failure modes this file guards against:
- a time-only difference causing a duplicate record (the cost bug)
- a real change being swallowed because only the timestamp moved (the honesty bug)
- expiry creeping up because renewal was skipped forever (the availability bug)
"""
import glob
import json
import os
import sys

def _future(days=30):
    """A timestamp ahead of now, so a fixture does not rot on a fixed date."""
    import datetime as _dt
    return (_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import canari.baseline as bl
from canari.signing import facts_digest, payload_digest


def att(**over):
    base = {
        "subject": {"name": "alpha", "version": "1.0.0", "registry": "dsh-registry",
                    "artifact_sha256": "0" * 64},
        "checks": [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "t"}],
        "verdict": "pass-with-findings",
        "generated_at": "2026-11-25T00:00:00Z",
        "expires_at": "_future(30)",
    }
    base.update(over)
    return base


def test_facts_digest_ignores_when_the_observation_happened():
    a = att()
    b = att(generated_at="2026-11-26T04:37:00Z", expires_at="_future(30)")
    b["signature"] = {"sig": "different"}
    b["supersedes"] = "c" * 64
    assert facts_digest(a) == facts_digest(b)
    # payload_digest, by contrast, is time-sensitive - that is why it cannot be
    # reused here.
    assert payload_digest(a) != payload_digest(b)


def test_facts_digest_notices_every_kind_of_real_change():
    base = facts_digest(att())
    assert facts_digest(att(verdict="fail")) != base
    changed_sha = att()
    changed_sha["subject"]["artifact_sha256"] = "a" * 64
    assert facts_digest(changed_sha) != base
    changed_check = att()
    changed_check["checks"] = [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "fail", "tool": "t"}]
    assert facts_digest(changed_check) != base


FAKE_MARKET = [{"name": "alpha", "version": "1.0.0", "source_commit": "a" * 40},
               {"name": "beta", "version": "2.0.0", "source_commit": "b" * 40}]


def _isolate(monkeypatch, market):
    monkeypatch.setattr(bl, "dsh_enumerate", lambda *a, **k: list(market))
    monkeypatch.setattr(bl, "enumerate_top", lambda *a, **k: [])
    monkeypatch.setattr(bl, "pypi_enumerate", lambda *a, **k: [])
    monkeypatch.setattr(bl, "mcp_registry_enumerate", lambda *a, **k: [])


def _scan(tmp_path):
    return bl.run_multi(npm_limit=0, pypi_limit=0, registry_limit=0,
                        dsh_limit=None, out_dir=str(tmp_path))


def _bundles(tmp_path):
    return sorted(glob.glob(str(tmp_path / "attestations" / "*.bundle.json")))


def test_a_second_identical_run_mints_no_new_records(tmp_path, monkeypatch):
    _isolate(monkeypatch, FAKE_MARKET)
    _scan(tmp_path)
    first = _bundles(tmp_path)
    assert len(first) == 2
    _scan(tmp_path)
    assert _bundles(tmp_path) == first


def test_the_component_stays_in_the_feed_when_its_record_is_reused(tmp_path, monkeypatch):
    _isolate(monkeypatch, FAKE_MARKET)
    r1 = _scan(tmp_path)
    r2 = _scan(tmp_path)
    assert r2["total"] == 2, "a reused record is still this run's verdict"
    feed2 = json.loads(open(r2["feed"], encoding="utf-8").read())
    feed1 = json.loads(open(r1["feed"], encoding="utf-8").read())
    names = sorted(i["name"] for i in feed2["items"])
    assert names == ["alpha", "beta"]
    used = set(os.path.basename(b) for b in _bundles(tmp_path))
    assert all(os.path.basename(i["bundle_file"]) in used for i in feed2["items"])
    assert [i["verdict"] for i in feed1["items"]] == [i["verdict"] for i in feed2["items"]]


def test_a_real_change_produces_a_new_record(tmp_path, monkeypatch):
    _isolate(monkeypatch, FAKE_MARKET)
    _scan(tmp_path)
    before = set(_bundles(tmp_path))
    moved = [dict(FAKE_MARKET[0])]
    moved[0]["source_commit"] = "c" * 40          # same version, different tree
    moved.append(FAKE_MARKET[1])
    _isolate(monkeypatch, moved)
    _scan(tmp_path)
    after = set(_bundles(tmp_path))
    assert len(after - before) == 1, "only the plugin whose facts moved gets a new record"


def test_renewal_forces_a_new_signature_even_when_nothing_changed(tmp_path, monkeypatch):
    _isolate(monkeypatch, FAKE_MARKET)
    _scan(tmp_path)
    before = set(_bundles(tmp_path))
    state_path = tmp_path / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    for entry in state["components"].values():
        entry["attested_at"] = "2026-01-01T00:00:00Z"   # far past the renewal window
    state_path.write_text(json.dumps(state), encoding="utf-8")
    _scan(tmp_path)
    assert len(set(_bundles(tmp_path)) - before) == 2


def test_missing_facts_digest_means_resign(tmp_path, monkeypatch):
    """A state file written before this feature must not silently freeze records."""
    _isolate(monkeypatch, FAKE_MARKET)
    _scan(tmp_path)
    before = set(_bundles(tmp_path))
    state_path = tmp_path / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    for entry in state["components"].values():
        entry.pop("facts_digest", None)
    state_path.write_text(json.dumps(state), encoding="utf-8")
    _scan(tmp_path)
    assert len(set(_bundles(tmp_path)) - before) == 2