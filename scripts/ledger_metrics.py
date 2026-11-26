#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Record the measurement instruments' output once per scan, as JSONL.
import argparse
import datetime
import importlib.util
import json
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NEWLINE = chr(10)


def _load(alias, filename):
    path = os.path.join(HERE, 'scripts', filename)
    spec = importlib.util.spec_from_file_location(alias, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def collect(store):
    svb = _load('svb', 'same_version_bytes.py')
    cc = _load('cc', 'commit_changes.py')
    files, per_version, commits, err1 = svb.scan(store)
    eligible, upgrades, changes = svb.summarise(per_version)
    by_reg = svb.summarise_by_registry(per_version, commits)
    _f2, series, err2 = cc.scan(store)
    cc_changes = cc.find_changes(series)
    observations = 0
    for key in series:
        observations = observations + len(series[key])
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
    stamp = stamp.replace('+00:00', 'Z')
    out = {}
    out['generated_at'] = stamp
    out['bundles'] = len(files)
    out['parse_errors'] = err1 + err2
    out['component_versions'] = len(per_version)
    out['pinned_and_bound'] = eligible
    out['binding_upgrades'] = upgrades
    out['same_version_different_bytes'] = len(changes)
    out['by_registry'] = by_reg
    out['commit_series'] = len(series)
    out['commit_observations'] = observations
    out['commit_changes'] = len(cc_changes)
    # How was the PyPI name list obtained this run? A stale cache means the
    # denominator froze, so a coverage percentage computed from it describes an
    # older day. Absent on runs that did not enumerate PyPI.
    # The scan writes this next to its working store (out/), while the metrics
    # step reads the COMMITTED dataset. Looking only in one place meant the
    # provenance never reached a single metrics line (measured 2026-11-26:
    # every line had an empty pypi_index). Try every place it can legitimately
    # be, relative to the repo root as well as the store.
    for _cand in (os.path.join(store, '..', 'npm_search_state.json'),
                  os.path.join('out', 'npm_search_state.json'),
                  os.path.join(HERE, 'out', 'npm_search_state.json')):
        if _cand and os.path.exists(_cand):
            try:
                with open(_cand, encoding='utf-8') as f:
                    out['npm_search'] = json.load(f)
                break
            except (OSError, ValueError):
                continue
    for _cand in (os.path.join(store, '..', 'pypi_index_state.json'),
                  os.path.join('out', 'pypi_index_state.json'),
                  os.path.join(HERE, 'out', 'pypi_index_state.json')):
        if _cand and os.path.exists(_cand):
            try:
                with open(_cand, encoding='utf-8') as f:
                    out['pypi_index'] = json.load(f)
                out['pypi_index']['read_from'] = os.path.normpath(_cand)
                break
            except (OSError, ValueError):
                continue
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog='ledger_metrics')
    ap.add_argument('--store', default='dataset/attestations')
    ap.add_argument('--append')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args(argv)
    out = collect(args.store)
    line = json.dumps(out, sort_keys=True)
    if args.append:
        parent = os.path.dirname(args.append)
        if parent:
            os.makedirs(parent, exist_ok=True)
        fh = open(args.append, 'a', encoding='utf-8', newline=NEWLINE)
        fh.write(line + NEWLINE)
        fh.close()
        print('appended to ' + args.append)
        return 0
    print(json.dumps(out, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
