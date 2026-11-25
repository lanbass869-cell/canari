# -*- coding: utf-8 -*-
"""The population claim is about every record, so it is checked every record.

Measured 2026-11-25: 16,256 dsh bundles audit in 4.3 s with zero failures. That
speed is why publish_population.py runs this as a gate instead of trusting the
scan that produced the files.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "scripts"))

import audit_population as ap
from canari import population
from canari.signing import (export_public_key, load_or_generate_keypair,
                            sign_attestation)


def payload(name="a"):
    return {"subject": {"name": name, "version": "1.0.0", "registry": "npm",
                        "artifact_sha256": "a" * 64},
            "verdict": "pass", "scenario_sha256": "b" * 64,
            "generated_at": "2026-11-20T00:00:00Z",
            "expires_at": "2099-12-20T00:00:00Z",
            "evidence_refs": ["x"],
            "checks": [{"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t"}]}


def make(tmp_path, names=("a", "b")):
    store = tmp_path / "store"
    att = store / "attestations"
    att.mkdir(parents=True)
    signer, pub, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    for n in names:
        (att / ("%s.bundle.json" % n)).write_text(
            json.dumps(sign_attestation(payload(n), signer)), encoding="utf-8")
    (store / "public_key.json").write_text(export_public_key(pub), encoding="utf-8")
    idx = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(idx))
    return att, idx, store / "public_key.json"


def test_a_clean_population_passes(tmp_path):
    att, idx, key = make(tmp_path)
    r = ap.audit(str(idx), str(att), str(key))
    assert r["checked"] == 2 and r["problems"] == [] and r["expired"] == 0


def test_a_tampered_bundle_fails_the_audit(tmp_path):
    att, idx, key = make(tmp_path)
    fp = att / "a.bundle.json"
    doc = json.loads(fp.read_text(encoding="utf-8"))
    doc["payload"]["verdict"] = "fail"            # unsigned mirror edited
    fp.write_text(json.dumps(doc), encoding="utf-8")
    r = ap.audit(str(idx), str(att), str(key))
    assert len(r["problems"]) == 1
    assert r["problems"][0][1] == "a"


def test_an_expired_record_is_counted_not_hidden(tmp_path):
    store = tmp_path / "store"
    att = store / "attestations"
    att.mkdir(parents=True)
    signer, pub, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    old = payload("old")
    old["expires_at"] = "2000-01-01T00:00:00Z"
    (att / "old.bundle.json").write_text(json.dumps(sign_attestation(old, signer)),
                                        encoding="utf-8")
    (store / "public_key.json").write_text(export_public_key(pub), encoding="utf-8")
    idx = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(idx))
    r = ap.audit(str(idx), str(att), str(store / "public_key.json"))
    assert r["expired"] == 1 and r["problems"] == []


def test_main_exits_nonzero_on_failure(tmp_path, capsys):
    att, idx, key = make(tmp_path)
    (att / "b.bundle.json").unlink()
    assert ap.main(["--index", str(idx), "--evidence", str(att),
                    "--key", str(key), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["failed"] == 1