
# -*- coding: utf-8 -*-
"""manifest.py - turn a dependency manifest into gate targets.

Scope is deliberately narrow: the two files that actually sit in front of an
install step in CI -- requirements.txt (pip) and package.json (npm). Anything
else is refused loudly rather than guessed at, because a gate that silently
checks zero dependencies is worse than no gate: it reports success.

Version semantics: only an exact pip pin (==x.y.z) becomes a version. Ranges
(^1.2.3, >=2, ~=1.4) become None, which means "newest attestation in the store"
-- the gate judges what the install would actually resolve to today, not what
the range happens to permit.
"""
import json
import os
import re

_REQ = re.compile(
    r"^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:==\s*([A-Za-z0-9_.+!\-]+))?")


def parse_requirements_txt(text):
    """Return [(registry, name, version_or_None)] for a pip requirements file."""
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0].strip()          # drop environment markers
        if "@" in line or "://" in line:              # VCS / direct URL: no name
            continue
        m = _REQ.match(line)
        if not m:
            continue
        out.append(("pypi", m.group(1), m.group(2)))
    return out


def parse_package_json(text):
    """Return [(registry, name, None)] for an npm package.json."""
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError("package.json must be a JSON object")
    out = []
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = doc.get(field)
        if not isinstance(deps, dict):
            continue
        for name in sorted(deps):
            out.append(("npm", name, None))
    out.sort(key=lambda row: row[1])
    return out


def parse_manifest(path):
    """Dispatch on file name. Raises ValueError for anything we do not parse."""
    base = os.path.basename(path).lower()
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if base == "package.json":
        deps = parse_package_json(text)
    elif base.endswith(".txt") or base.endswith(".in"):
        deps = parse_requirements_txt(text)
    else:
        raise ValueError(
            "unsupported manifest %r: expected package.json or *requirements*.txt" % path)
    seen = set()
    uniq = []
    for reg, name, ver in deps:
        key = (reg, name, ver)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(key)
    return uniq
