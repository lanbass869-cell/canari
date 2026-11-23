# -*- coding: utf-8 -*-
"""End-to-end: a first scan must ship a usable verdict, not "unsupported".

Unit tests on _record_verdict are not enough - canari-mcp 0.1.5 shipped 893
records that every unit test was happy with and that all said BLOCK, because the
skip was produced deep inside run_multi. This drives run_multi with a mocked
registry and an empty state (the CI runner's first-run condition).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import baseline as bl
from canari import typosquat as tq


def _npm_pkgs(n):
    return [{"name": "pkg-%d" % i, "version": "1.0.0", "description": "",
             "date": "2025-01-01T00:00:00.000Z", "maintainers": ["alice"],
             "publisher": "alice", "downloads_monthly": 1000 - i,
             "score": {}, "downloads": {"monthly": 1000 - i},
             "links": {"npm": "https://npm.im/pkg-%d" % i}, "query_hit": "q"}
            for i in range(n)]


def test_first_scan_produces_pass_not_unsupported(tmp_path, monkeypatch):
    # A real packument carries a publish timestamp per version; without it the
    # cadence check reports "version absent from upload history" (unsupported).
    packument = {"time": {"created": "2025-01-01T00:00:00.000Z",
                          "modified": "2026-11-01T00:00:00.000Z",
                          "1.0.0": "2026-11-01T00:00:00.000Z"},
                 "versions": {"1.0.0": {"version": "1.0.0",
                                        "dist": {"tarball": "https://e.invalid/x.tgz"}}}}
    lv = {"version": "1.0.0", "tarball": "https://e.invalid/x.tgz",
          "maintainers": [{"name": "alice"}], "homepage": "https://ex.invalid"}

    monkeypatch.setattr(tq, "find_mutual_pairs", lambda names: set())
    monkeypatch.setattr(bl, "enumerate_top", lambda limit=50: _npm_pkgs(3))
    monkeypatch.setattr(bl, "fetch_packument", lambda name: packument)
    monkeypatch.setattr(bl, "latest_version_info", lambda pack: dict(lv))
    monkeypatch.setattr(bl, "_download_sha256", lambda url, timeout=60: "e" * 64)
    monkeypatch.setattr(bl, "pypi_enumerate", lambda **kw: [])
    monkeypatch.setattr(bl, "mcp_registry_enumerate", lambda **kw: [])
    monkeypatch.setattr(bl, "dsh_enumerate", lambda **kw: [])
    monkeypatch.setattr(bl, "native_ingest", lambda *a, **k: None)
    monkeypatch.setattr(bl, "pypi_native_ingest", lambda *a, **k: None)

    signer, pub = bl.generate_keypair()
    res = bl.run_multi(npm_limit=3, pypi_limit=0, registry_limit=0, dsh_limit=0,
                       signer=signer, pub_key=pub, out_dir=str(tmp_path))
    assert res["total"] == 3, res

    from canari.schema import validate_attestation
    for item in res["results"]:
        payload = json.load(open(item["bundle"], encoding="utf-8"))["payload"]
        assert payload["verdict"] == "pass", payload["verdict"]
        row = [c for c in payload["checks"] if c["id"] == "L2.5_METADATA_ANOMALY"]
        assert len(row) == 1, row
        assert row[0]["verdict"] == "not_applicable", row[0]
        assert validate_attestation(payload) == [], validate_attestation(payload)
