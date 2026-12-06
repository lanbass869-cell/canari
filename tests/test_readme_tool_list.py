# -*- coding: utf-8 -*-
"""The README's tool list has to match the tool list.

It said "three tools: gate_check, verify_bundle, store_summary" while the server
had shipped a fourth, receipt_lookup, for weeks. A user reading the README would
never know the one tool that works without a local store existed.
"""
import io
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import mcp_server as m


def _readme():
    text = io.open(os.path.join(HERE, "README.md"), encoding="utf-8").read()
    return text


def test_every_exposed_tool_is_named_in_the_readme():
    names = [t["name"] for t in m.TOOLS]
    text = _readme()
    missing = [n for n in names if "`%s`" % n not in text]
    assert not missing, "tools the README never mentions: %s" % missing


def test_readme_does_not_promise_a_tool_the_server_does_not_have():
    names = set(t["name"] for t in m.TOOLS)
    # a backticked snake_case identifier that looks like one of ours
    claimed = set(re.findall(r"`((?:gate_check|verify_bundle|store_summary|receipt_lookup|tool_[a-z_]+))`",
                             _readme()))
    assert claimed <= names, "README names tools the server does not expose: %s" % (claimed - names)


def test_the_count_in_prose_matches():
    words = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}
    n = len(m.TOOLS)
    assert "%s tools" % words[n] in _readme() or "%d tools" % n in _readme(), (
        "README does not say %s tools" % words.get(n, n))
