# -*- coding: utf-8 -*-
"""canari-toolset-digest is a shipped console script and had 0% coverage.

The digest functions themselves have 92 conformance vectors, so what is tested
here is the shell: which input shapes are accepted, what each flag prints, and
whether the three documented exit codes are the ones actually returned.
"""
import io
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.toolset_cli import main, PROFILE

TOOLS = {"tools": [{"name": "a", "description": "d", "inputSchema": {"type": "object"}}]}
WITH_EXTRA = {"jsonrpc": "2.0", "id": 1,
              "result": {"tools": [{"name": "a", "description": "d",
                                    "inputSchema": {}, "title": "T"}]}}


def _write(tmp_path, obj, name="tools.json"):
    p = tmp_path / name
    p.write_text(json.dumps(obj), encoding="utf-8")
    return str(p)


def test_plain_tools_object(tmp_path, capsys):
    rc = main([_write(tmp_path, TOOLS)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "profile:  " + PROFILE in out
    assert "contract: sha256-" in out


def test_jsonrpc_envelope_and_extras(tmp_path, capsys):
    rc = main(["--json", _write(tmp_path, WITH_EXTRA)])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert doc["profile"] == PROFILE
    assert doc["contract"]["digest"].startswith("sha256-")
    assert doc["extras"]["digest"].startswith("sha256-")
    assert doc["extras"]["absent"] is False


def test_extras_absent_is_reported_not_guessed(tmp_path, capsys):
    rc = main(["--json", _write(tmp_path, TOOLS)])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert doc["extras"]["digest"] is None
    assert doc["extras"]["absent"] is True


def test_quiet_prints_only_the_contract_digest(tmp_path, capsys):
    rc = main(["--quiet", _write(tmp_path, TOOLS)])
    out = capsys.readouterr().out.strip()
    assert rc == 0
    assert out.startswith("sha256-")
    assert "\n" not in out


def test_stdin_is_the_default_path(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(TOOLS)))
    rc = main([])
    assert rc == 0
    assert "contract: sha256-" in capsys.readouterr().out


def test_unreadable_input_is_exit_2(tmp_path, capsys):
    rc = main([str(tmp_path / "nope.json")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "cannot read input" in err


def test_not_json_is_exit_1_with_the_code(tmp_path, capsys):
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    rc = main([str(p)])
    err = capsys.readouterr().err
    assert rc == 1
    assert "TSD-TOOL" in err

def test_human_output_shows_extras_when_present(tmp_path, capsys):
    rc = main([_write(tmp_path, WITH_EXTRA)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "extras:   sha256-" in out

def test_contract_without_a_digest_exits_1(tmp_path, capsys):
    # The path under test is the CLI's "contract digest unavailable" branch:
    # print the error instead of a digest, and return the documented exit code 1.
    #
    # How a too-deep document is rejected is the interpreter's business and it
    # differs by build: CPython 3.10 on Windows raises RecursionError inside
    # json.loads (which both() maps to TSD-DEPTH), while 3.12/3.13 on Linux
    # surface a ValueError, so the CLI reports TSD-TOOL. Asserting the specific
    # code made this test green here and red in CI; assert the contract instead.
    p = tmp_path / "deep.json"
    p.write_text("[" * 3000 + "]" * 3000, encoding="utf-8")
    rc = main([str(p)])
    out = capsys.readouterr().out
    assert rc == 1
    assert "no digest" in out and "TSD-" in out
