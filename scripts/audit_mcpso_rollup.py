
# -*- coding: utf-8 -*-
"""Entry-level rollup: of N sampled entries, how many reference a package the
registry has never heard of?

Deliberately reuses clean_npm / clean_pypi from audit_mcpso_registry.py instead of
re-implementing them. The first version of this rollup did not, looked raw names
up in a dict keyed by cleaned names, and silently bucketed every name with an
@latest suffix as 'unknown'.
"""
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, 'scripts'))

from audit_mcpso_registry import clean_npm, clean_pypi  # noqa: E402

pkgs = json.load(open(os.path.join(HERE, 'scripts', 'audit_mcpso_packages.json'), encoding='utf-8'))
probe = json.load(open(os.path.join(HERE, 'scripts', 'audit_mcpso_registry_probe.json'), encoding='utf-8'))

npm_state = {n: st for n, st, _ in probe['npm']}
pypi_state = {n: st for n, st, _ in probe['pypi']}

per = pkgs['per_entry']
total = len(per)

by_kind = collections.Counter()
ok = missing = undecidable = 0
missing_list = []
undecidable_examples = []

for slug, kind, raw in per:
    by_kind[kind] += 1
    if kind == 'npm':
        name, why = clean_npm(raw)
        st = npm_state.get(name) if name else None
    elif kind == 'pypi':
        name, why = clean_pypi(raw)
        st = pypi_state.get(name) if name else None
    else:
        continue
    if st == 'EXISTS':
        ok += 1
    elif st == 'NOT_FOUND':
        missing += 1
        missing_list.append((kind, name, slug))
    else:
        undecidable += 1
        if len(undecidable_examples) < 12:
            undecidable_examples.append((kind, raw, why, slug))

print('sample entries:', total)
print()
print('how the entry can be installed:')
for k, v in by_kind.most_common():
    print('  %-14s %3d  (%5.1f%%)' % (k, v, 100.0 * v / total))
print()
print('among entries that name a package (npm+pypi = %d):' % (by_kind['npm'] + by_kind['pypi']))
print('  package EXISTS in registry : %d' % ok)
print('  package NOT FOUND          : %d' % missing)
print('  undecidable (not a package): %d' % undecidable)
print()
print('=== NOT FOUND: the install command cannot work (n=%d, %.1f%% of all entries) ==='
      % (missing, 100.0 * missing / total))
for kind, name, slug in missing_list:
    print('   %-6s %-42s %s' % (kind, name, slug))
print()
print('=== undecidable examples (placeholder / path / subcommand) ===')
for kind, raw, why, slug in undecidable_examples:
    print('   %-6s %-40s why=%-24s %s' % (kind, str(raw)[:40], str(why), slug))
