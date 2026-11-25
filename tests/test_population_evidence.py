# -*- coding: utf-8 -*-
"""The pointer has to be checkable, or the index is just a claim with better typography.

A population row says "the record you are reading is backed by these bytes".
These tests make that sentence falsifiable: a bundle that was tampered with, or
a bundle that is intact but belongs to a different record, must both be refused.
"""
import functools
import http.server
import json
import os
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import population
from canari.receipt_cli import main
from canari.signing import load_or_generate_keypair, sign_attestation

SHA = "a" * 64


def payload(name="demo", version="1.0.0"):
    return {
        "subject": {"name": name, "version": version, "registry": "npm",
                    "artifact_sha256": SHA},
        "verdict": "pass",
        "scenario_sha256": "b" * 64,
        "generated_at": "2026-11-20T00:00:00Z",
        "expires_at": "2026-12-20T00:00:00Z",
        "evidence_refs": ["npm:%s" % name],
        "checks": [{"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t"}],
    }


def build(tmp_path, items=(("a.bundle.json", payload("a")),)):
    store = tmp_path / "store"
    att = store / "attestations"
    att.mkdir(parents=True)
    signer, _p, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    for fn, p in items:
        (att / fn).write_text(json.dumps(sign_attestation(p, signer)), encoding="utf-8")
    out = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(out))
    _h, index = population.load(str(out))
    return att, index, out


def test_evidence_is_fetched_and_checked(tmp_path):
    att, index, _out = build(tmp_path)
    bundle = population.fetch_evidence(str(att), index[("npm", "a")])
    assert bundle["envelope"]["payload"]


def test_a_tampered_bundle_is_refused(tmp_path):
    att, index, _out = build(tmp_path)
    fp = att / "a.bundle.json"
    fp.write_text(fp.read_text(encoding="utf-8").replace('"payload"', '"payload" ', 1),
                  encoding="utf-8")
    with pytest.raises(ValueError) as e:
        population.fetch_evidence(str(att), index[("npm", "a")])
    assert "digest mismatch" in str(e.value)


def test_an_intact_bundle_for_a_different_record_is_refused(tmp_path):
    """Right bytes, wrong record: the file hash passes, the payload check must not."""
    att, index, _out = build(tmp_path, items=(("a.bundle.json", payload("a")),
                                              ("b.bundle.json", payload("b"))))
    row = dict(index[("npm", "a")])
    row["bundle_name"] = "b.bundle.json"
    row["bundle_sha256"] = population._sha256_file(str(att / "b.bundle.json"))
    with pytest.raises(ValueError) as e:
        population.fetch_evidence(str(att), row)
    assert "does not match the row" in str(e.value)


def test_a_missing_bundle_says_which_file(tmp_path):
    att, index, _out = build(tmp_path)
    row = dict(index[("npm", "a")])
    row["bundle_name"] = "gone.bundle.json"
    with pytest.raises(OSError):
        population.fetch_evidence(str(att), row)


def test_http_base_url_works(tmp_path):
    att, index, _out = build(tmp_path)
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(att))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        bundle = population.fetch_evidence(base, index[("npm", "a")])
        assert bundle["envelope"]["payload"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_inlines_the_verified_envelope(tmp_path, capsys):
    att, _index, out = build(tmp_path)
    assert main(["--registry", "npm", "--name", "a", "--population", str(out),
                 "--evidence", str(att), "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert got["attestation_envelope"]["envelope"]["payload"]
    assert "attestation_envelope_digest" not in got, "inline proof replaces the pointer"


def test_cli_refuses_evidence_without_a_population(capsys):
    assert main(["--registry", "npm", "--name", "a", "--evidence", "."]) == 2
    assert "--evidence only applies" in capsys.readouterr().err


def test_cli_reports_a_bad_evidence_file(tmp_path, capsys):
    att, _index, out = build(tmp_path)
    (att / "a.bundle.json").write_text("{}", encoding="utf-8")
    assert main(["--registry", "npm", "--name", "a", "--population", str(out),
                 "--evidence", str(att)]) == 2
    assert "evidence not usable" in capsys.readouterr().err