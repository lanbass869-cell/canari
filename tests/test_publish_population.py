# -*- coding: utf-8 -*-
"""The release asset must be openable by someone who has never seen this repo.

Measured 2026-11-25 on the full dsh sweep: 16,256 components -> 2.29 MB index +
9.4 MB evidence tarball, and a stranger can answer a query and verify the
signature with nothing but those two files and the included public key.
"""
import json
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

sys.path.insert(0, os.path.join(HERE, "scripts"))
import publish_population as pp
from canari import population
from canari.receipt_cli import main as receipt_main
from canari.signing import load_or_generate_keypair, sign_attestation


def payload(name):
    return {"subject": {"name": name, "version": "1.0.0", "registry": "npm",
                        "artifact_sha256": "a" * 64},
            "verdict": "pass", "scenario_sha256": "b" * 64,
            "generated_at": "2026-11-20T00:00:00Z",
            "expires_at": "2026-12-20T00:00:00Z",
            "evidence_refs": ["x"], "checks": [
                {"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t"}]}


def test_release_package_is_self_contained(tmp_path, capsys):
    store = tmp_path / "store"
    att = store / "attestations"
    att.mkdir(parents=True)
    signer, pub, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    for n in ("a", "b"):
        (att / ("%s.bundle.json" % n)).write_text(
            json.dumps(sign_attestation(payload(n), signer)), encoding="utf-8")
    from canari.signing import export_public_key
    (store / "public_key.json").write_text(export_public_key(pub), encoding="utf-8")

    prefix = str(tmp_path / "dist" / "pop")
    assert pp.main(["--store", str(store), "--out", prefix]) == 0
    man = json.load(open(prefix + ".RELEASE.json", encoding="utf-8"))
    assert man["components"] == 2
    assert man["bundles"]["count"] == 2
    assert man["bundles"]["includes_public_key"] is True

    # a stranger unpacks the tarball and must be able to answer + verify
    out_dir = tmp_path / "unpacked"
    out_dir.mkdir()
    with tarfile.open(prefix + ".bundles.tar.gz") as tar:
        try:
            tar.extractall(out_dir, filter="data")     # py3.12+
        except TypeError:
            tar.extractall(out_dir)
    assert (out_dir / "public_key.json").is_file()
    capsys.readouterr()
    assert receipt_main(["--registry", "npm", "--name", "a",
                         "--population", prefix + ".jsonl.gz",
                         "--evidence", str(out_dir), "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert got["attestation_envelope"]["envelope"]["payload"]