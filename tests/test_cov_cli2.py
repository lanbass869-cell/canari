# -*- coding: utf-8 -*-
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_gate_cli_list_on_empty_store(tmp_path):
    from canari.gate_cli import main
    assert main(["--store", str(tmp_path), "--list"]) == 0


def test_gate_cli_requires_registry_and_name(tmp_path):
    from canari.gate_cli import main
    with pytest.raises(SystemExit) as e:
        main(["--store", str(tmp_path)])
    assert e.value.code == 2        # argparse usage error


def test_gate_cli_list_json_is_valid(tmp_path):
    from canari.gate_cli import main
    assert main(["--store", str(tmp_path), "--list", "--json"]) == 0


def test_drift_cli_refuses_an_empty_store(tmp_path, capsys):
    # 2026-12-06: it printed an all-zero report and returned 0, which is what a
    # genuinely quiet week looks like. Nothing to compare is not a result.
    from canari.drift_cli import main
    rc = main(["--store", str(tmp_path)])
    assert rc == 2
    assert "no bundles" in capsys.readouterr().err


def test_drift_cli_write_creates_file(tmp_path):
    from canari.drift_cli import main
    from canari.signing import load_or_generate_keypair, sign_attestation
    att = tmp_path / "attestations"
    att.mkdir()
    signer, _pub, _n = load_or_generate_keypair(str(tmp_path / "k.pem"))
    payload = {"subject": {"name": "a", "version": "1.0.0", "registry": "npm",
                           "artifact_sha256": "a" * 64},
               "verdict": "pass", "scenario_sha256": "b" * 64,
               "generated_at": "2026-12-01T00:00:00Z",
               "expires_at": "2099-01-01T00:00:00Z", "evidence_refs": ["x"],
               "checks": [{"id": "L2.1", "verdict": "pass", "tool": "t"}]}
    (att / "a.bundle.json").write_text(json.dumps(sign_attestation(payload, signer)),
                                       encoding="utf-8")
    outdir = tmp_path / "drift"
    assert main(["--store", str(tmp_path), "--write", str(outdir), "--json"]) == 0
    files = list(outdir.glob("drift-*.json"))
    assert len(files) == 1
    payload = json.loads(files[0].read_text(encoding="utf-8"))
    assert "generated_at" in payload
