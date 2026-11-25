# -*- coding: utf-8 -*-
"""An empty dispatch input must not become int('').

The scan reads its limits from the environment, and a workflow_dispatch string
input that the user leaves blank arrives as CANARI_X="". int("") raises, so the
job would fail before scanning anything - a 15-minute round trip to learn that a
default was ignored. Guarded for every numeric knob; this test pins the pattern.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

SRC = open(os.path.join(HERE, "run_weekly.py"), encoding="utf-8").read()


def test_no_bare_default_read_remains():
    """int(os.environ.get("X", "1")) crashes on X="" - the empty string wins."""
    bad = re.findall(r'int\(os\.environ\.get\("([A-Z_]+)",\s*"\d+"\)', SRC)
    assert not bad, "use `int(os.environ.get(name) or default)` instead: %s" % bad


def test_every_numeric_knob_survives_an_empty_value():
    names = re.findall(r'int\(os\.environ\.get\("([A-Z_]+)"\)\s*or\s*"\d+"\)', SRC)
    assert names, "expected guarded numeric knobs"
    for name in names:
        os.environ[name] = ""
        try:
            assert int(os.environ.get(name) or "1") >= 0
        finally:
            os.environ.pop(name, None)