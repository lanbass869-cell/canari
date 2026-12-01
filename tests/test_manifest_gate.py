
# -*- coding: utf-8 -*-
"""manifest gate: parsing, and the three outcomes a dependency can have.

The distinction that matters here is BLOCK vs UNKNOWN. BLOCK means the ledger
looked and said no (or the ledger itself failed to verify); UNKNOWN means the
ledger does not cover this component. Collapsing them would let a tampered
store read as "we simply have no data", which is the failure mode this project
exists to prevent.
"""
import os
import sys

import pytest

from canari import gate_cli
from canari.manifest import parse_package_json, parse_requirements_txt


def test_requirements_ignores_comments_flags_and_markers():
    text = """
# a comment
-r other.txt
--index-url https://example.invalid/simple
mcp-server-fetch==2026.1.26
mcp-serverz
nonexistent-package-xyz ; python_version >= "3.9"
"""
    got = parse_requirements_txt(text)
    assert got == [
        ("pypi", "mcp-server-fetch", "2026.1.26"),
        ("pypi", "mcp-serverz", None),
        ("pypi", "nonexistent-package-xyz", None),
    ]


def test_requirements_strips_extras_and_ranges():
    got = parse_requirements_txt("requests[security]>=2.31,<3\nuvicorn~=0.30\n")
    assert got == [("pypi", "requests", None), ("pypi", "uvicorn", None)]


def test_requirements_skips_vcs_and_url_lines():
    got = parse_requirements_txt(
        "pkg @ git+https://github.com/a/b.git\n"
        "https://example.invalid/pkg.whl\n"
        "goodpkg==1.0\n"
    )
    assert got == [("pypi", "goodpkg", "1.0")]


def test_package_json_covers_dev_and_optional_dependencies():
    got = parse_package_json(
        '{"dependencies": {"b": "^1"}, "devDependencies": {"a": "~2"},'
        ' "optionalDependencies": {"c": "3"}, "peerDependencies": {"z": "4"}}'
    )
    assert got == [("npm", "a", None), ("npm", "b", None), ("npm", "c", None)]


def test_package_json_rejects_non_object():
    with pytest.raises(ValueError):
        parse_package_json("[]")


def test_manifest_dedupes(tmp_path):
    p = tmp_path / "requirements.txt"
    p.write_text("dup==1.0\ndup==1.0\nother\n", encoding="utf-8")
    from canari.manifest import parse_manifest
    assert parse_manifest(str(p)) == [("pypi", "dup", "1.0"), ("pypi", "other", None)]


def test_manifest_refuses_unknown_file(tmp_path):
    p = tmp_path / "Gemfile"
    p.write_text("gem 'rack'\n", encoding="utf-8")
    from canari.manifest import parse_manifest
    with pytest.raises(ValueError):
        parse_manifest(str(p))


@pytest.fixture
def empty_store(tmp_path):
    d = tmp_path / "store"
    (d / "attestations").mkdir(parents=True)
    return str(d)


def test_uncovered_dependency_is_unknown_and_does_not_fail_by_default(
        tmp_path, empty_store, capsys):
    m = tmp_path / "requirements.txt"
    m.write_text("something-not-covered==1.0\n", encoding="utf-8")
    rc = gate_cli.main(["--store", empty_store, "--manifest", str(m)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "UNKNOWN" in out
    assert "-- 1 checked: unknown=1" in out


def test_uncovered_dependency_fails_when_asked(tmp_path, empty_store):
    m = tmp_path / "requirements.txt"
    m.write_text("something-not-covered\n", encoding="utf-8")
    rc = gate_cli.main(["--store", empty_store, "--manifest", str(m),
                        "--fail-on", "block,unknown"])
    assert rc == 5


def test_empty_manifest_refuses_to_report_success(tmp_path, empty_store):
    m = tmp_path / "requirements.txt"
    m.write_text("# nothing here\n", encoding="utf-8")
    rc = gate_cli.main(["--store", empty_store, "--manifest", str(m)])
    assert rc == 5


def test_bad_fail_on_value_is_rejected(tmp_path, empty_store):
    m = tmp_path / "requirements.txt"
    m.write_text("x\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        gate_cli.main(["--store", empty_store, "--manifest", str(m),
                       "--fail-on", "block,nonsense"])


# ---------------------------------------------------------------- action entry

def test_action_entry_refuses_ambiguous_input(tmp_path):
    from scripts import action_entry
    m = tmp_path / "requirements.txt"
    m.write_text("x\n", encoding="utf-8")
    with pytest.raises(ValueError):
        action_entry.build_argv({"IN_MANIFEST": str(m), "IN_REGISTRY": "pypi"})
    with pytest.raises(ValueError):
        action_entry.build_argv({})


def test_action_entry_refuses_missing_manifest(tmp_path):
    from scripts import action_entry
    with pytest.raises(ValueError):
        action_entry.build_argv({"IN_MANIFEST": str(tmp_path / "nope.txt")})


def test_action_entry_builds_manifest_argv(tmp_path):
    from scripts import action_entry
    m = tmp_path / "requirements.txt"
    m.write_text("x\n", encoding="utf-8")
    argv, target = action_entry.build_argv({
        "IN_MANIFEST": str(m), "IN_STORE": "/s", "IN_VERSION": "1",
        "IN_POLICY": "strict", "IN_FAIL_ON": "block,unknown"})
    assert argv == ["--policy", "strict", "--fail-on", "block,unknown",
                    "--store", "/s", "--version", "1",
                    "--manifest", str(m)]
    assert target == str(m)


def test_action_entry_builds_single_component_argv():
    from scripts import action_entry
    argv, target = action_entry.build_argv(
        {"IN_REGISTRY": "npm", "IN_NAME": "left-pad"})
    assert argv == ["--policy", "default", "--fail-on", "block",
                    "--registry", "npm", "--name", "left-pad"]
    assert target == "npm:left-pad"


def test_action_entry_returns_gate_code_and_writes_summary(
        tmp_path, empty_store):
    from scripts import action_entry
    m = tmp_path / "requirements.txt"
    m.write_text("not-covered\n", encoding="utf-8")
    summary = tmp_path / "summary.md"
    rc = action_entry.main({
        "IN_MANIFEST": str(m), "IN_STORE": empty_store,
        "IN_FAIL_ON": "block,unknown", "GITHUB_STEP_SUMMARY": str(summary)})
    assert rc == 5
    text = summary.read_text(encoding="utf-8")
    assert "### Canari gate" in text
    assert "Target: %s" % m in text
    assert "The gate stopped this job" in text
