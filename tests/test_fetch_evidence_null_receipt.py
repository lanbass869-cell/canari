# -*- coding: utf-8 -*-
"""fetch_evidence must survive a row whose receipt is null.

890 of the 4,630 rows in the 2026-12-06 published index carry receipt=null: every
mcp-registry record and most dsh ones, because those records bind to no content
digest. The function dereferenced row["receipt"]["evidence_digest"] anyway, so
`receipt_lookup(evidence=true)` -- the one tool that needs no local store --
worked on a PyPI package and failed on most of everything else.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import population
from canari.signing import load_or_generate_keypair, sign_attestation


def _store(tmp_path, with_digest=True):
    att = {"subject": {"name": "x", "version": "", "registry": "mcp-registry",
                       "artifact_sha256": ("a" * 64) if with_digest else ("0" * 64)},
           "verdict": "unsupported", "scenario_sha256": "b" * 64,
           "generated_at": "2026-12-06T00:00:00Z",
           "expires_at": "2099-01-01T00:00:00Z", "evidence_refs": ["x"],
           "checks": [{"id": "L1.1", "verdict": "unsupported", "tool": "t"}]}
    signer, _pub, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    bundle = sign_attestation(att, signer)
    raw = json.dumps(bundle).encode("utf-8")
    name = "x.bundle.json"
    (tmp_path / name).write_bytes(raw)
    row = {"bundle_name": name,
           "bundle_sha256": hashlib.sha256(raw).hexdigest(),
           "receipt": None,
           "evidence_digest": "sha256:deadbeef"}
    return str(tmp_path), row, bundle


def test_receipt_null_row_still_returns_the_bundle(tmp_path):
    base, row, bundle = _store(tmp_path)
    got = population.fetch_evidence(base, row)
    assert got["payload"] == bundle["payload"]


def test_a_tampered_file_is_still_refused(tmp_path):
    base, row, _b = _store(tmp_path)
    path = os.path.join(base, row["bundle_name"])
    raw = bytearray(open(path, "rb").read())
    raw[5] = raw[5] ^ 0xFF
    open(path, "wb").write(bytes(raw))
    try:
        population.fetch_evidence(base, row)
    except ValueError as e:
        assert "mismatch" in str(e)
    else:
        raise AssertionError("a file that does not hash to the index row must be refused")
