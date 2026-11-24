# -*- coding: utf-8 -*-
"""Ingesting an external scan must leave the operator able to verify the result.

ingest() creates a keypair on a fresh run but used to write only the bundle, so
`canari-verify <bundle> --key <out>/public_key.json` failed with "cannot read
public key" on output the tool itself had just produced (measured 2026-11-24).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.sarif_ingest import ingest
from canari.signing import verify_signed

SARIF = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "SkillSpector", "version": "1.0",
                                  "rules": []}},
              "results": [{"ruleId": "SEC001", "level": "warning",
                           "message": {"text": "install script present"}}]}],
}


def test_ingest_emits_a_public_key(tmp_path):
    sarif = tmp_path / "r.sarif"
    sarif.write_text(json.dumps(SARIF), encoding="utf-8")
    out = tmp_path / "out"

    path, verdict = ingest(str(sarif), "demo-pkg", "npm", "a" * 64,
                           key_path=str(out / "priv.pem"), out_dir=str(out),
                           version="1.0.0")

    pub = out / "public_key.json"
    assert pub.is_file(), sorted(os.listdir(out))
    assert verdict == "pass-with-findings", verdict

    bundle = json.load(open(path, encoding="utf-8"))
    ok, payload, err = verify_signed(bundle["envelope"],
                                     json.load(open(pub, encoding="utf-8")))
    assert ok, err
    assert payload["subject"]["name"] == "demo-pkg"


def test_ingest_does_not_overwrite_an_existing_public_key(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    marker = {"keyid": "pre-existing"}
    (out / "public_key.json").write_text(json.dumps(marker), encoding="utf-8")

    sarif = tmp_path / "r.sarif"
    sarif.write_text(json.dumps(SARIF), encoding="utf-8")
    ingest(str(sarif), "demo-pkg", "npm", "a" * 64,
           key_path=str(out / "priv.pem"), out_dir=str(out))

    assert json.load(open(out / "public_key.json", encoding="utf-8")) == marker
