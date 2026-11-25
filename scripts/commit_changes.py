#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Compare consecutive observations of the same (registry, name, version) and
# report where the declared git commit changed.
#
# Usage: python scripts/commit_changes.py [--store DIR] [--json]
import argparse
import glob
import json
import os

HEX = "0123456789abcdefABCDEF"


def extract_commit(payload):
    # Reads both shapes we emit: an evidence ref "dsh-so:commit=<hex>" and a
    # check carrying the commit, so the detector survives either representation.
    parts = []
    for ref in payload.get("evidence_refs") or []:
        if isinstance(ref, str):
            parts.append(ref)
    for chk in payload.get("checks") or []:
        if isinstance(chk, dict):
            for key in ("evidence_ref", "commit"):
                val = chk.get(key)
                if isinstance(val, str):
                    parts.append(val)
    for text in parts:
        i = text.find("commit=")
        if i < 0:
            continue
        j = i + len("commit=")
        k = j
        while k < len(text) and text[k] in HEX:
            k += 1
        cand = text[j:k].lower()
        if len(cand) == 40:
            return cand
    return ""


def scan(store):
    files = sorted(glob.glob(os.path.join(store, "*.bundle.json")))
    series = {}
    errors = 0
    for path in files:
        try:
            with open(path, encoding="utf-8") as fh:
                bundle = json.load(fh)
        except Exception:
            errors += 1
            continue
        payload = bundle.get("payload") or {}
        subject = payload.get("subject") or {}
        if not isinstance(subject, dict):
            continue
        key = (subject.get("registry"), subject.get("name"), subject.get("version"))
        if not all(key):
            continue
        commit = extract_commit(payload)
        if not commit:
            continue
        series.setdefault(key, []).append((payload.get("generated_at") or "", commit))
    return files, series, errors


def find_changes(series):
    changed = []
    for key in series:
        rows = sorted(series[key])
        seen = []
        for at, commit in rows:
            if seen and seen[-1][1] != commit:
                changed.append((key, seen[-1], (at, commit)))
            seen.append((at, commit))
    return changed


def main(argv=None):
    ap = argparse.ArgumentParser(prog='commit_changes')
    ap.add_argument('--store', default='dataset/attestations')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args(argv)
    files, series, errors = scan(args.store)
    changed = find_changes(series)
    observed = 0
    for key in series:
        observed = observed + len(series[key])
    examples = []
    for item in changed[:10]:
        key = item[0]
        label = str(key[0]) + ':' + str(key[1]) + '@' + str(key[2])
        examples.append({'component': label, 'from': item[1][1][:12], 'to': item[2][1][:12]})
    report = {'bundles': len(files), 'parse_errors': errors, 'series': len(series),
              'observations_with_commit': observed, 'commit_changes': len(changed),
              'examples': examples}
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print('bundles                      ', report['bundles'])
    print('parse errors                 ', report['parse_errors'])
    print('component-versions w/ commit ', report['series'])
    print('observations with commit     ', report['observations_with_commit'])
    print('versions whose commit changed', report['commit_changes'])
    for ex in examples:
        print('   ' + ex['component'] + '  ' + ex['from'] + ' -> ' + ex['to'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())