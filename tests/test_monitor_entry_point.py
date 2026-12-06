# -*- coding: utf-8 -*-
"""canari-monitor exited 1 on every successful run.

The generated console script is `sys.exit(main())`, and main() returns the report
dict. sys.exit(dict) prints the dict to stderr and exits 1, so a monitor that
found nothing wrong looked exactly like a crashed monitor.
"""
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import monitor_cli as mon


def _history(tmp_path):
    # one endpoint, one observation -> CONSISTENT, no findings
    h = tmp_path / "h.json"
    h.write_text(json.dumps({"https://example.invalid/mcp": [
        {"outcome": "consistent", "observed_at": "2026-01-01T00:00:00Z",
         "digest": "sha256:" + "a" * 64}]}), encoding="utf-8")
    return str(h)


def test_cli_entry_point_returns_zero_on_a_clean_report(tmp_path, capsys):
    rc = mon.cli(["--report-only", "--history", _history(tmp_path),
                  "--out", str(tmp_path / "v.json")])
    assert rc == 0
    assert json.loads((tmp_path / "v.json").read_text(encoding="utf-8"))["confirmed_findings"] == 0


def test_pyproject_uses_the_int_returning_entry_point():
    text = io.open(os.path.join(HERE, "pyproject.toml"), encoding="utf-8").read()
    m = re.search(r'canari-monitor\s*=\s*"([^"]+)"', text)
    assert m and m.group(1) == "canari.monitor_cli:cli", m.group(1) if m else None
