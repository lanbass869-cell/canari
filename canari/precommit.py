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
    out = []
    for field in ("dependencies", "devDependencies", "peerDependencies"):
        for name in (doc.get(field) or {}):
            out.append(("npm", name))
    return out


def deps_from_pyproject(text):
    out = []
    in_deps = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("dependencies") and "=" in s:
            in_deps = s.rstrip().endswith("[")
            if not in_deps and "[" in s and "]" in s:
                inner = s[s.index("[") + 1:s.rindex("]")]
                for item in inner.split(","):
                    m = re.match(r'\s*["\']([A-Za-z0-9][A-Za-z0-9._-]*)', item)
                    if m:
                        out.append(("pypi", m.group(1)))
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
