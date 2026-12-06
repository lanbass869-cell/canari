# -*- coding: utf-8 -*-
"""`python -m canari` is the documented fallback when the console script is not
on PATH (a vendored wheel, a container where only the interpreter is known).
It was the only module with no coverage at all, because nothing ever ran it.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_module_entry_point_delegates_to_verify_cli():
    p = subprocess.run([sys.executable, "-m", "canari"], cwd=ROOT,
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 2, p.returncode
    assert "canari-verify" in p.stderr
    assert "bundle and --key are required" in p.stderr
