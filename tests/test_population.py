# -*- coding: utf-8 -*-
"""A whole ecosystem in 2.3 MB, and the pointer must be checkable.

Measured 2026-11-25: the full dsh sweep is 16,256 bundles / 78.3 MB, and the
index of the same records is 2.29 MB. That ratio is the only reason publishing
coverage is possible at all - so these tests pin the properties that make the
small file trustworthy:

- every row comes from a SIGNED bundle (an unsigned file in the store is not an answer)
- the row points at its evidence by digest, so "trust me" is not required
- the artifact is byte-deterministic, so a published sha256 means something
"""
import gzip
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import population
from canari.receipt_cli import main
from canari.signing import load_or_generate_keypair, sign_attestation

SHA = "a" * 64


def payload(name="demo", version="1.0.0", registry="npm",
            generated_at="2026-11-20T00:00:00Z", verdict="pass"):
    return {
        "subject": {"name": name, "version": version, "registry": registry,
                    "artifact_sha256": SHA},
        "verdict": verdict,
        "scenario_sha256": "b" * 64,
        "generated_at": generated_at,
        "expires_at": "2026-12-20T00:00:00Z",
        "evidence_refs": ["%s:%s" % (registry, name)],
        "checks": [{"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t"}],
    }


def make_store(tmp_path, items):
    store = tmp_path / "store"
    att = store / "attestations"
    att.mkdir(parents=True)
    signer, _p, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    for fn, p in items:
        (att / fn).write_text(json.dumps(sign_attestation(p, signer)), encoding="utf-8")
    return store


def test_round_trip_and_split_by_registry(tmp_path):
    store = make_store(tmp_path, [
        ("a.bundle.json", payload(name="a", registry="npm")),
        ("b.bundle.json", payload(name="b", registry="pypi")),
    ])
    out = tmp_path / "pop.jsonl.gz"
    h = population.build(str(store), str(out))
    assert h["count"] == 2 and h["counts"] == {"npm": 1, "pypi": 1}
    header, index = population.load(str(out))
    assert header["format"] == population.FORMAT
    assert set(index) == {("npm", "a"), ("pypi", "b")}


def test_newest_record_per_component_wins(tmp_path):
    store = make_store(tmp_path, [
        ("old.bundle.json", payload(version="1.0.0", generated_at="2026-11-01T00:00:00Z")),
        ("new.bundle.json", payload(version="2.0.0", generated_at="2026-11-24T00:00:00Z")),
    ])
    out = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(out))
    _h, index = population.load(str(out))
    assert index[("npm", "demo")]["version"] == "2.0.0"


def test_an_unsigned_file_never_becomes_an_answer(tmp_path):
    store = make_store(tmp_path, [])
    (store / "attestations" / "forged.bundle.json").write_text(
        json.dumps({"payload": payload(name="forged")}), encoding="utf-8")
    out = tmp_path / "pop.jsonl.gz"
    h = population.build(str(store), str(out))
    assert h["count"] == 0


def test_lookup_returns_a_pointer_not_a_pretend_proof(tmp_path):
    store = make_store(tmp_path, [("a.bundle.json", payload(name="a"))])
    out = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(out))
    _h, index = population.load(str(out))
    r = population.lookup(index, "npm", "a")
    assert r["verdict"] == "clean"
    assert r["attestation_envelope_digest"].startswith("sha256:")
    assert "attestation_envelope" not in r, "the index must not imply the proof is inline"
    assert r["evidence_bundle"].endswith(".bundle.json")


def test_version_pin_and_miss(tmp_path):
    store = make_store(tmp_path, [("a.bundle.json", payload(name="a", version="2.0.0"))])
    out = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(out))
    _h, index = population.load(str(out))
    assert population.lookup(index, "npm", "a", version="2.0.0")["verdict"] == "clean"
    assert population.lookup(index, "npm", "a", version="1.0.0") is None
    assert population.lookup(index, "npm", "absent") is None


def test_the_artifact_is_byte_deterministic_across_clock_ticks(tmp_path, monkeypatch):
    """Two builds a minute apart must be identical.

    The first version of this test built twice inside one second and passed
    while the header carried the wall clock - so a published sha256 identified
    a moment, not the content. Force distinct clocks to keep that bug dead.
    """
    store = make_store(tmp_path, [("a.bundle.json", payload(name="a"))])
    one, two = tmp_path / "1.jsonl.gz", tmp_path / "2.jsonl.gz"
    ticks = iter(["2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z"])
    monkeypatch.setattr(population, "_now", lambda: next(ticks))
    h1 = population.build(str(store), str(one))
    h2 = population.build(str(store), str(two))
    assert h1["sha256"] == h2["sha256"], "a published digest has to identify content"


def test_a_file_that_is_not_ours_is_refused(tmp_path):
    p = tmp_path / "x.jsonl.gz"
    with gzip.open(p, "wt", encoding="utf-8") as f:
        f.write(json.dumps({"format": "something-else"}) + "\n")
    try:
        population.load(str(p))
    except ValueError as e:
        assert "canari-population" in str(e)
    else:
        raise AssertionError("a foreign file must not load")


def test_cli_answers_from_the_population(tmp_path, capsys):
    store = make_store(tmp_path, [("a.bundle.json", payload(name="a"))])
    out = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(out))
    assert main(["--registry", "npm", "--name", "a",
                 "--population", str(out), "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert got["scanned_artifact_ref"] == "npm:a@1.0.0"


def test_cli_miss_is_an_actionable_error(tmp_path, capsys):
    store = make_store(tmp_path, [("a.bundle.json", payload(name="a"))])
    out = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(out))
    assert main(["--registry", "npm", "--name", "absent", "--population", str(out)]) == 2
    err = capsys.readouterr().err
    assert "no record for npm:absent" in err and str(out) in err


def test_cli_refuses_a_bundle_path_plus_a_population(tmp_path, capsys):
    store = make_store(tmp_path, [("a.bundle.json", payload(name="a"))])
    out = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(out))
    bundle = str(store / "attestations" / "a.bundle.json")
    assert main([bundle, "--population", str(out)]) == 2
    assert "drop the bundle path" in capsys.readouterr().err