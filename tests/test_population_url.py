# -*- coding: utf-8 -*-
"""A published index is only useful if a consumer can point at a URL.

The index now ships from GitHub Pages (main/docs -> /canari/). These tests run
the real code path against a local server so the HTTP branch is exercised
offline: fetching, gzip decoding, header parsing, and the same lookups the CLI
performs.
"""
import functools
import http.server
import json
import os
import sys
import threading

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import population
from canari.receipt_cli import main
from canari.signing import load_or_generate_keypair, sign_attestation


def _payload(name="demo"):
    return {"subject": {"name": name, "version": "1.0.0", "registry": "npm",
                        "artifact_sha256": "a" * 64},
            "verdict": "pass", "scenario_sha256": "b" * 64,
            "generated_at": "2026-11-20T00:00:00Z",
            "expires_at": "2026-12-20T00:00:00Z",
            "evidence_refs": ["x"],
            "checks": [{"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t"}]}


def _store(tmp_path):
    store = tmp_path / "store"
    att = store / "attestations"
    att.mkdir(parents=True)
    signer, pub, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    (att / "a.bundle.json").write_text(
        json.dumps(sign_attestation(_payload(), signer)), encoding="utf-8")
    from canari.signing import export_public_key
    (store / "public_key.json").write_text(export_public_key(pub), encoding="utf-8")
    idx = tmp_path / "pop.jsonl.gz"
    population.build(str(store), str(idx))
    return store, idx


def _serve(directory):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(directory))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def test_load_over_http(tmp_path):
    _store(tmp_path)
    srv, base = _serve(tmp_path)
    try:
        header, index = population.load(base + "/pop.jsonl.gz")
        assert header["count"] == 1
        assert population.lookup(index, "npm", "demo")["verdict"] == "clean"
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_answers_from_a_url(tmp_path, capsys):
    cfgdir = tmp_path / "pub"
    cfgdir.mkdir()
    _store(tmp_path)
    import shutil
    shutil.copy2(tmp_path / "pop.jsonl.gz", cfgdir / "all.jsonl.gz")
    srv, base = _serve(cfgdir)
    try:
        rc = main(["--registry", "npm", "--name", "demo", "--population",
                   base + "/all.jsonl.gz", "--json"])
    finally:
        srv.shutdown()
        srv.server_close()
    assert rc == 0
    got = json.loads(capsys.readouterr().out)
    assert got["scanned_artifact_ref"] == "npm:demo@1.0.0"