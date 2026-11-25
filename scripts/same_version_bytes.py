#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Measure whether a pinned version is also a pinned artifact.
#
# Pinning a version is standard supply-chain advice, and it assumes the bytes
# behind that version never change. That assumption is testable, and as far as
# we can tell nobody reports it at day granularity across ecosystems.
#
# Two numbers are reported separately because they mean different things:
#   upgrades - an earlier record had no digest (the all-zero sentinel) and a
#              later one did. A binding upgrade, not a byte change.
#   changes  - two or more *real* digests for the same version.
#
# Usage: python scripts/same_version_bytes.py [--store DIR] [--json]
import argparse
import glob
import json
import os


def real_digest(value):
    # A digest is real only if it is 64 hex chars and not the zero sentinel.
    if not isinstance(value, str):
        return None
    v = value.strip().lower()
    if len(v) != 64 or set(v) == set("0"):
        return None
    if any(c not in "0123456789abcdef" for c in v):
        return None
    return v


def scan(store):
    # Returns (files, per_version_records, parse_errors).
    files = sorted(glob.glob(os.path.join(store, "*.bundle.json")))
    per_version = {}
    commits = set()
    parse_errors = 0
    for path in files:
        try:
            with open(path, encoding="utf-8") as fh:
                bundle = json.load(fh)
        except Exception:
            parse_errors += 1
            continue
        payload = bundle.get("payload") or {}
        subject = payload.get("subject") or {}
        if not isinstance(subject, dict):
            continue
        key = (subject.get("registry"), subject.get("name"), subject.get("version"))
        if not all(key):
            continue
        per_version.setdefault(key, []).append(real_digest(subject.get("artifact_sha256")))
        blob = json.dumps(payload.get("evidence_refs") or []) + json.dumps(payload.get("checks") or [])
        if "commit=" in blob:
            commits.add(key)
    return files, per_version, commits, parse_errors


def summarise_by_registry(per_version, commits=None):
    commits = commits or set()
    # Same question, per ecosystem: how many versions do we hold, how many carry
    # at least one real digest, and how many carry more than one.
    rows = {}
    for key in per_version:
        reg = key[0] or '?'
        row = rows.setdefault(reg, {'versions': 0, 'bound': 0, 'multi': 0, 'commit': 0})
        if key in commits:
            row['commit'] += 1
        row['versions'] += 1
        real = set(d for d in per_version[key] if d)
        if len(real) >= 1:
            row['bound'] += 1
        if len(real) > 1:
            row['multi'] += 1
    return rows

def summarise(per_version):
    # Split "no digest earlier, digest later" from "two real digests".
    eligible = 0
    upgrades = 0
    changes = []
    for key, digests in per_version.items():
        real = [d for d in digests if d]
        if len(set(real)) > 1:
            changes.append((key, sorted(set(real))))
        elif len(real) >= 2:
            eligible += 1
        elif len(real) == 1 and len(digests) > len(real):
            upgrades += 1
    return eligible, upgrades, changes


def main(argv=None):
    ap = argparse.ArgumentParser(prog="same_version_bytes")
    ap.add_argument("--store", default="dataset/attestations")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    files, per_version, commits, parse_errors = scan(args.store)
    eligible, upgrades, changes = summarise(per_version)

    by_reg = summarise_by_registry(per_version, commits)
    report = {
        "by_registry": by_reg,
        "bundles": len(files),
        "parse_errors": parse_errors,
        "component_versions": len(per_version),
        "pinned_and_bound": eligible,
        "binding_upgrades": upgrades,
        "same_version_different_bytes": len(changes),
        "examples": [
            {"component": "%s:%s@%s" % k, "digests": [d[:16] for d in v]}
            for k, v in changes[:10]
        ],
    }

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("bundles                      %d" % report["bundles"])
    print("parse errors                 %d" % report["parse_errors"])
    print("component-versions           %d" % report["component_versions"])
    print("  pinned AND bound           %d" % report["pinned_and_bound"])
    print("  binding upgrades           %d" % report["binding_upgrades"])
    print("same version, different bytes %d" % report["same_version_different_bytes"])
    print()
    print("registry".ljust(16) + "versions  bound  multi  commit")
    for reg in sorted(by_reg):
        row = by_reg[reg]
        print(reg.ljust(16) + str(row["versions"]).rjust(8) + str(row["bound"]).rjust(7) + str(row["multi"]).rjust(7) + str(row["commit"]).rjust(8))
    for ex in report["examples"]:
        print("   %s  %s" % (ex["component"], ex["digests"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
