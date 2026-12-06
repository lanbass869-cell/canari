# -*- coding: utf-8 -*-
"""The README's honesty paragraph has to match the store that ships in the wheel.

On 2026-12-06 the paragraph said the store held 1,504 components -- 75 MCP
Registry servers, 249 npm, 659 PyPI, 521 dsh -- while the snapshot in the
repository held 4,590. The paragraph whose whole job is to state the limits of
coverage was off by a factor of three, and nothing caught it because prose is
not compiled.

So the numbers are pinned here. If the snapshot changes and the README is not
updated, the build fails instead of the claim quietly going stale.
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


def counts():
    by = collections.Counter()
    files = glob.glob(os.path.join(SNAP, "*.bundle.json"))
    for f in files:
        with io.open(f, encoding="utf-8") as fh:
            payload = json.load(fh)["payload"]
        by[(payload.get("subject") or {}).get("registry")] += 1
    return by, len(files)


def test_readme_component_counts_match_the_snapshot():
    if not os.path.isdir(SNAP):
        return  # installed wheel without the source tree
    by, total = counts()
    assert total > 0
    # store_head.json records the same size; a mismatch means a half-written store
    head = json.load(io.open(os.path.join(ROOT, "canari", "_snapshot", "store_head.json"),
                             encoding="utf-8"))
    assert head["body"]["size"] == total, (head["body"]["size"], total)

    readme = io.open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    # the paragraph is a blockquote wrapped at 78 columns, so a phrase can be
    # split by a newline: compare against whitespace-collapsed text
    readme = re.sub(r"\s+", " ", readme.replace("> ", ""))
    phrases = [
        "**%s components**" % format(total, ","),
        "%s npm packages" % format(by["npm"], ","),
        "%s PyPI projects" % format(by["pypi"], ","),
        "%s servers from the MCP Registry" % format(by["mcp-registry"], ","),
        "%s dsh plugins" % format(by["dsh-registry"], ","),
    ]
    missing = [p for p in phrases if p not in readme]
    assert not missing, "README is missing or misstates: %s" % missing

    # The published landing page repeated these numbers with a stale value
    # (1,311) and pinned an old package version. Same guard, second surface.
    site_path = os.path.join(ROOT, "docs", "index.html")
    if os.path.exists(site_path):
        site = io.open(site_path, encoding="utf-8").read()
        site = re.sub(r"\s+", " ", site)
        site_phrases = [
            "%s components" % format(total, ","),
            "%s npm packages" % format(by["npm"], ","),
            "%s PyPI projects" % format(by["pypi"], ","),
            "%s of the MCP Registry" % format(by["mcp-registry"], ","),
            "%s dsh plugins" % format(by["dsh-registry"], ","),
        ]
        site_missing = [p for p in site_phrases if p not in site]
        assert not site_missing, "docs/index.html is missing or misstates: %s" % site_missing
        assert "pip install canari-mcp==" not in site, (
            "the landing page pins a package version; unpinned, it cannot go stale")
