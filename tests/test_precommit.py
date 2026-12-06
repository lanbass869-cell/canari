# -*- coding: utf-8 -*-
"""The pre-commit hook exists so a repo can put the ledger in front of the commit.

Two properties matter and both are tested here:
  * an unknown package must NOT fail (otherwise the hook is uninstalled);
  * a package the ledger actually blocks must fail, with the reason printed.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.precommit import (deps_from_requirements, deps_from_package_json,
                              deps_from_pyproject, main)


def test_requirements_parser():
    text = """
# comment
flask==2.3.0
requests>=2.31  # http
uvicorn[standard]==0.30
-r other.txt
-e .
git+https://github.com/x/y.git
"""
    assert deps_from_requirements(text) == [
        ("pypi", "flask"), ("pypi", "requests"), ("pypi", "uvicorn")]


def test_package_json_parser():
    text = json.dumps({"dependencies": {"@scope/pkg": "1.0.0", "left-pad": "^1"},
                       "devDependencies": {"vitest": "^2"}})
    assert set(deps_from_package_json(text)) == {
        ("npm", "@scope/pkg"), ("npm", "left-pad"), ("npm", "vitest")}


def test_pyproject_parser():
    text = """
[project]
name = "demo"
dependencies = [
  "flask>=2",
  "httpx",
]

[project.optional-dependencies]
dev = ["pytest"]
"""
    # optional groups are dependencies a project declares, so they are read too
    assert deps_from_pyproject(text) == [
        ("pypi", "flask"), ("pypi", "httpx"), ("pypi", "pytest")]


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_unknown_package_is_skipped_not_failed(tmp_path):
    req = _write(tmp_path, "requirements.txt", "left-pad\n")
    calls = []

    def checker(store, registry, name):
        calls.append((registry, name))
        return {"found": False, "decision": "BLOCK", "reasons": ["no attestation"]}

    rc = main([req], checker=checker)
    assert rc == 0, "an unknown package must not block a commit"
    assert calls == [("pypi", "left-pad")]


def test_blocked_package_fails_the_hook(tmp_path):
    req = _write(tmp_path, "requirements.txt", "evil-mcp\n")
    rc = main([req], checker=lambda s, r, n: {
        "found": True, "decision": "BLOCK", "reasons": ["verdict fail: malware"]})
    assert rc == 1


def test_review_only_fails_when_asking_for_it(tmp_path):
    req = _write(tmp_path, "requirements.txt", "sketchy\n")
    rev = lambda s, r, n: {"found": True, "decision": "REVIEW", "reasons": ["unsigned"]}
    assert main([req], checker=rev) == 0
    assert main([req, "--fail-on", "review"], checker=rev) == 1


def test_duplicate_dependencies_checked_once(tmp_path):
    req = _write(tmp_path, "requirements.txt", "flask\nflask\n")
    calls = []
    rc = main([req], checker=lambda s, r, n: (calls.append(n) or
                                              {"found": False, "decision": "BLOCK",
                                               "reasons": []}))
    assert rc == 0
    assert calls == ["flask"]

def test_poetry_tables_are_read_not_silently_empty():
    # A Poetry project used to parse to [] -- "0 declared", which looks exactly
    # like a project with no dependencies. The hook reported a clean run having
    # checked nothing.
    text = """[tool.poetry]
name = "x"

[tool.poetry.dependencies]
python = "^3.11"
flask = "^2.3"
"requests" = ">=2.31"

[tool.poetry.group.dev.dependencies]
pytest = "^8"
"""
    assert deps_from_pyproject(text) == [
        ("pypi", "flask"), ("pypi", "requests"), ("pypi", "pytest")]


def test_optional_dependencies_are_read():
    text = """[project]
dependencies = ["httpx"]

[project.optional-dependencies]
dev = ["pytest>=7", "ruff"]
"""
    assert deps_from_pyproject(text) == [
        ("pypi", "httpx"), ("pypi", "pytest"), ("pypi", "ruff")]


def test_pep621_multiline_still_works():
    text = """[project]
dependencies = [
  "flask>=2",
  "uvicorn[standard]",
]
"""
    assert deps_from_pyproject(text) == [("pypi", "flask"), ("pypi", "uvicorn")]
