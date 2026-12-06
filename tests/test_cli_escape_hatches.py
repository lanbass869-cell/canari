# -*- coding: utf-8 -*-
"""Two more escape hatches found on the installed wheel.

canari-log bundle with an index past the signed head raised IndexError out of the
CLI (its docstring promises "3 = usage or I/O error"), and canari-identity sign
with a missing key raised RuntimeError the same way.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import identity, log_cli


def _sealed_log(tmp_path):
    d = tmp_path / "log"
    assert log_cli.main(["init", str(d), "--log-id", "t"]) == 0
    recs = tmp_path / "r.json"
    recs.write_text(json.dumps([{"k": 1}, {"k": 2}]), encoding="utf-8")
    assert log_cli.main(["append", str(d), "--file", str(recs)]) == 0
    assert log_cli.main(["seal", str(d)]) == 0
    return d


def test_bundle_index_outside_the_head_is_a_usage_error(tmp_path, capsys):
    d = _sealed_log(tmp_path)
    capsys.readouterr()
    rc = log_cli.main(["bundle", str(d), "99", "-o", str(tmp_path / "b.json")])
    err = capsys.readouterr().err
    assert rc == 3
    assert "outside signed head" in err
    assert "Traceback" not in err


def test_bundle_index_inside_the_head_still_works(tmp_path, capsys):
    d = _sealed_log(tmp_path)
    capsys.readouterr()
    out = tmp_path / "b.json"
    assert log_cli.main(["bundle", str(d), "1", "-o", str(out)]) == 0
    assert out.exists() and out.stat().st_size > 0


def test_identity_sign_with_a_missing_key_is_an_io_error(tmp_path, capsys):
    rc = identity.main(["sign", "--store", str(tmp_path),
                        "--key", str(tmp_path / "nope.pem"),
                        "--out", str(tmp_path / "claims")])
    err = capsys.readouterr().err
    assert rc == 3
    assert "could not load private key" in err
    assert "Traceback" not in err
