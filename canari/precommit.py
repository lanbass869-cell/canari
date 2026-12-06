# -*- coding: utf-8 -*-
"""precommit.py - block a commit when a declared dependency has a failing verdict.

Unlike the install gate, absence of a record is NOT a failure: most dependencies
of a normal repository will never appear in the ledger, and a hook that goes red
on every unknown package gets uninstalled on day one. The hook only speaks when
the ledger actually has something to say about a package the commit declares.

  pip:  requirements*.txt, pyproject.toml [project].dependencies
  npm:  package.json dependencies / devDependencies

Exit codes: 0 = nothing to report (or only skips), 1 = at least one BLOCK.
"""
import argparse
import json
import os
import re
import sys

REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;]|$)")


def deps_from_requirements(text):
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("-"):
            continue
        s = s.split(" #", 1)[0].strip()
        m = REQ_LINE.match(s)
        if m:
            out.append(("pypi", m.group(1)))
    return out


def deps_from_package_json(text):
    try:
        doc = json.loads(text)
    except Exception:
        return []
    if not isinstance(doc, dict):
        # "0" and "[]" are valid JSON and not a package.json. Fuzzing found the
        # AttributeError; the parser's contract is to return nothing, not raise.
        return []
    out = []
    for field in ("dependencies", "devDependencies", "peerDependencies"):
        for name in (doc.get(field) or {}):
            out.append(("npm", name))
    return out


def _names_in_list(inner):
    out = []
    for item in inner.split(","):
        m = re.match(r'\s*["\']([A-Za-z0-9][A-Za-z0-9._-]*)', item)
        if m:
            out.append(m.group(1))
    return out


def deps_from_pyproject(text):
    """[project].dependencies, [project.optional-dependencies], and Poetry tables.

    A Poetry project that returned "0 declared" looked exactly like a project with
    no dependencies -- the hook would report a clean run having checked nothing.
    Poetry is common enough that silently ignoring its manifest is a false pass,
    so `[tool.poetry.dependencies]` and every `[tool.poetry...endependencies]`
    group are read as well. The `python` key is not a package.
    """
    out = []
    in_deps = False
    section = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s.strip("[]").strip()
            in_deps = False
            continue
        if section.startswith("tool.poetry") and section.endswith("dependencies"):
            m = re.match(r'["\']?([A-Za-z0-9][A-Za-z0-9._-]*)["\']?\s*=', s)
            if m and m.group(1).lower() != "python":
                out.append(("pypi", m.group(1)))
            continue
        if section == "project.optional-dependencies":
            if "=" in s and "[" in s and "]" in s:
                inner = s[s.index("[") + 1:s.rindex("]")]
                for name in _names_in_list(inner):
                    out.append(("pypi", name))
            continue
        if s.startswith("dependencies") and "=" in s:
            in_deps = s.rstrip().endswith("[")
            if not in_deps and "[" in s and "]" in s:
                inner = s[s.index("[") + 1:s.rindex("]")]
                for name in _names_in_list(inner):
                    out.append(("pypi", name))
            continue
        if in_deps:
            if s.startswith("]"):
                in_deps = False
                continue
            m = re.match(r'["\']([A-Za-z0-9][A-Za-z0-9._-]*)', s)
            if m:
                out.append(("pypi", m.group(1)))
    return out


def deps_from_file(path):
    name = os.path.basename(path)
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return []
    if name == "package.json":
        return deps_from_package_json(text)
    if name == "pyproject.toml":
        return deps_from_pyproject(text)
    if name.startswith("requirements") and name.endswith(".txt"):
        return deps_from_requirements(text)
    return []


def main(argv=None, checker=None):
    ap = argparse.ArgumentParser(prog="canari-precommit")
    ap.add_argument("files", nargs="*")
    ap.add_argument("--store", default=None)
    ap.add_argument("--fail-on", default="block", choices=["block", "review", "never"])
    a = ap.parse_args(argv)

    if checker is None:
        from canari.consumer import check_component, default_store

        def checker(store, registry, name):
            return check_component(store, registry, name)

        store = a.store or default_store()
    else:
        store = a.store or "unused"

    deps = []
    for f in a.files:
        deps.extend(deps_from_file(f))
    seen = set()
    problems, checked, skipped = [], 0, 0
    for registry, name in deps:
        key = (registry, name)
        if key in seen:
            continue
        seen.add(key)
        res = checker(store, registry, name)
        if not res.get("found"):
            skipped += 1
            continue
        checked += 1
        decision = res.get("decision", "")
        if decision == "BLOCK" or (decision == "REVIEW" and a.fail_on == "review"):
            problems.append((registry, name, decision, res.get("reasons") or []))

    print("canari-precommit: %d declared, %d without a ledger record (skipped), "
          "%d judged, %d blocked" % (len(seen), skipped, checked, len(problems)))
    for registry, name, decision, reasons in problems:
        print("  %s %s:%s - %s" % (decision, registry, name, "; ".join(reasons)[:200]))
    if problems:
        print("Fix: run 'canari-verify --gate' on the package, or remove it from the manifest.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
