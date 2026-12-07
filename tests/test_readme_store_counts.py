# -*- coding: utf-8 -*-
"""The docs state a scale, and the scale has to be true.

An earlier version of this test pinned the exact component count and compared it
for equality. The snapshot changes by a few components every day, so the test
turned CI red every morning until someone edited the README -- a guard that
fires on normal operation teaches everyone to ignore red.

Now the documents say "about N" with a date, and the test checks the magnitude:
within 5% of the snapshot, in both directions, and every registry's order of
magnitude correct. A real regression (numbers off by a factor, a stale 1,311)
still fails; a scan that adds three packages does not.
"""
import collections
import glob
import io
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAP = os.path.join(ROOT, "canari", "_snapshot", "attestations")
TOLERANCE = 0.05


def counts():
    by = collections.Counter()
    for f in glob.glob(os.path.join(SNAP, "*.bundle.json")):
        payload = json.load(io.open(f, encoding="utf-8"))["payload"]
        by[(payload.get("subject") or {}).get("registry")] += 1
    return by, sum(by.values())


def _claims(text):
    """Pull the four 'about N' claims and the total out of a document."""
    nums = {}
    for key, pattern in (
        ("total", r"about ([\d,]+) components"),
        ("npm", r"([\d,]+) npm packages"),
        ("pypi", r"([\d,]+) PyPI projects"),
        ("mcp-registry", r"([\d,]+) (?:servers from|of) the MCP Registry"),
        ("dsh-registry", r"([\d,]+) dsh plugins"),
    ):
        m = re.search(pattern, text)
        if m:
            nums[key] = int(m.group(1).replace(",", ""))
    return nums


def _assert_close(label, claimed, actual):
    assert claimed, "%s: no 'about N' claim found" % label
    rel = abs(claimed - actual) / float(actual)
    assert rel <= TOLERANCE, (
        "%s claims %d, snapshot has %d (%.1f%% off, tolerance %.0f%%)"
        % (label, claimed, actual, rel * 100, TOLERANCE * 100))


def test_readme_scale_matches_the_snapshot():
    if not os.path.isdir(SNAP):
        return
    by, total = counts()
    raw = io.open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    # blockquote markers sit between words once lines are joined
    readme = re.sub(r"\s+", " ", raw.replace("> ", ""))
    claims = _claims(readme)
    _assert_close("README total", claims.get("total"), total)
    for reg in ("npm", "pypi", "mcp-registry", "dsh-registry"):
        _assert_close("README " + reg, claims.get(reg), by[reg])


def test_site_scale_matches_the_snapshot():
    if not os.path.isdir(SNAP):
        return
    by, total = counts()
    path = os.path.join(ROOT, "docs", "index.html")
    if not os.path.exists(path):
        return
    site = re.sub(r"\s+", " ", io.open(path, encoding="utf-8").read())
    claims = _claims(site)
    _assert_close("site total", claims.get("total"), total)
    for reg in ("npm", "pypi", "mcp-registry", "dsh-registry"):
        _assert_close("site " + reg, claims.get(reg), by[reg])
    assert "pip install canari-mcp==" not in site, (
        "the landing page pins a package version; unpinned, it cannot go stale")
