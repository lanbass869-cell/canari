# -*- coding: utf-8 -*-
"""Random input must not crash these four parsers.

Hand-written malformed cases only cover the shapes I thought of. These run the
same entry points over generated text, including text that looks like each
format, and assert only one thing: no exception escapes.
"""
import sys
import os

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import given, settings, strategies as st

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import precommit, store_audit
from canari.toolset_digest import both, DigestError

TEXT = st.text(max_size=400)
JSONISH = st.recursive(st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=40),
                       lambda c: st.lists(c, max_size=5) | st.dictionaries(st.text(max_size=20), c, max_size=5),
                       max_leaves=20)


@given(TEXT)
@settings(max_examples=300, deadline=None)
def test_requirements_parser_never_raises(text):
    out = precommit.deps_from_requirements(text)
    assert all(isinstance(x, tuple) and len(x) == 2 and x[0] == "pypi" for x in out)


@given(TEXT)
@settings(max_examples=300, deadline=None)
def test_pyproject_parser_never_raises(text):
    out = precommit.deps_from_pyproject(text)
    assert all(x[0] == "pypi" for x in out)


@given(TEXT)
@settings(max_examples=200, deadline=None)
def test_package_json_parser_never_raises(text):
    out = precommit.deps_from_package_json(text)
    assert all(x[0] == "npm" for x in out)


@given(TEXT)
@settings(max_examples=200, deadline=None)
def test_toolset_digest_only_raises_its_own_error(text):
    try:
        both(text)
    except DigestError:
        pass


@given(JSONISH)
@settings(max_examples=200, deadline=None)
def test_toolset_digest_accepts_any_json_value(value):
    import json
    try:
        both(json.dumps(value))
    except DigestError:
        pass


@given(st.lists(st.dictionaries(st.text(max_size=10), st.text(max_size=10), max_size=3), max_size=5))
@settings(max_examples=100, deadline=None)
def test_baseline_never_raises(entries):
    violations = [{"rule": "R", "registry": "npm", "component": "c", "check": None,
                   "reason": "x", "bundle": "b"}]
    un, cov, notes = store_audit.apply_baseline(violations, entries)
    assert isinstance(un, list) and isinstance(cov, list) and isinstance(notes, list)

@given(JSONISH)
@settings(max_examples=300, deadline=None)
def test_verify_signed_always_returns_a_verdict(value):
    # verify_signed is the library API every CLI and the MCP server sit on. Its
    # contract is a 3-tuple; an exception here becomes a traceback there.
    from canari.signing import verify_signed
    r = verify_signed(value, {"public_hex": "00"})
    assert isinstance(r, tuple) and len(r) == 3
    ok, payload, err = r
    assert ok is False
    assert payload is None
    assert err
