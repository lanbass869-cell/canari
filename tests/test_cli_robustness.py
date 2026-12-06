# -*- coding: utf-8 -*-
"""Bad input to a CLI must be a sentence, not a traceback.

Both of these were found by running the installed wheel, not the source tree:
`canari-verify` on a JSON array died with AttributeError at verify_cli.py:155, and
`canari-drift --store <missing>` printed an all-zero report and returned 0.
"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import drift_cli, verify_cli


def test_verify_rejects_a_json_array_without_a_traceback(tmp_path, capsys):
    b = tmp_path / "b.json"
    b.write_text("[1, 2, 3]", encoding="utf-8")
    k = tmp_path / "k.json"
    k.write_text(json.dumps({"public_hex": "00"}), encoding="utf-8")
    rc = verify_cli.main([str(b), "--key", str(k)])
    err = capsys.readouterr().err
    assert rc == 3
    assert "must be a JSON object" in err
    assert "Traceback" not in err


def test_verify_rejects_a_non_object_key(tmp_path, capsys):
    b = tmp_path / "b.json"
    b.write_text(json.dumps({"envelope": {"payload": "x", "payloadType": "t",
                                          "signatures": []}}), encoding="utf-8")
    k = tmp_path / "k.json"
    k.write_text("[1]", encoding="utf-8")
    rc = verify_cli.main([str(b), "--key", str(k)])
    err = capsys.readouterr().err
    assert rc == 3
    assert "public key must be a JSON object" in err


def test_drift_on_a_missing_store_is_an_error(tmp_path, capsys):
    rc = drift_cli.main(["--store", str(tmp_path / "nope")])
    assert rc == 2
    assert "no store at" in capsys.readouterr().err


def test_drift_on_an_empty_store_is_an_error(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    rc = drift_cli.main(["--store", str(empty)])
    assert rc == 2
    assert "no bundles" in capsys.readouterr().err
