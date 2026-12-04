
# -*- coding: utf-8 -*-
"""Strict-clean extracted names, then ask npm and PyPI whether they exist.

Two different numbers matter:
  1. how many entries point at a registry-shaped package at all (after cleaning)
  2. of those, how many the registry has never heard of

Anything not registry-shaped is dropped WITH A REASON, and the reasons are
printed. Without that, every placeholder such as /path/to/server turns into a
fake "package not found" and the missing-rate is meaningless.
"""
import collections
import concurrent.futures as cf
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

UA = 'canari-audit/1.0 (+https://github.com/lanbass869-cell/canari)'
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKSLASH = chr(92)

NPM_RE = re.compile(r'^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*')
PYPI_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*')
SUBCMD = {'init', 'sync', 'run', 'install', 'add', 'start', 'serve', 'create', 'new',
          'build', 'test', 'update', 'upgrade', 'list', 'help', 'version', 'venv', 'python'}


def clean_npm(raw):
    if not isinstance(raw, str):
        return None, 'not-a-string'
    s = raw.strip()
    if not s:
        return None, 'empty'
    if '<' in s or '>' in s:
        return None, 'placeholder'
    if s.startswith(('/', '.', BACKSLASH, '-')):
        return None, 'path'
    if re.match(r'^[A-Za-z]:', s):
        return None, 'path'
    if ' ' in s or BACKSLASH in s:
        return None, 'path-or-space'
    # strip a trailing @tag (a version or a dist-tag such as @latest),
    # keeping a leading @scope/
    if s.count('@') > (1 if s.startswith('@') else 0):
        head, _, tag = s.rpartition('@')
        if tag and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', tag):
            s = head
    s = s.lower()
    if not re.fullmatch(NPM_RE, s):
        return None, 'not-npm-shaped'
    return s, None


def clean_pypi(raw):
    if not isinstance(raw, str):
        return None, 'not-a-string'
    s = raw.strip()
    if not s:
        return None, 'empty'
    if s.startswith('git+') or '://' in s:
        return None, 'vcs-or-url'
    if s.startswith(('/', '.', BACKSLASH, '-')):
        return None, 'path'
    if re.match(r'^[A-Za-z]:', s):
        return None, 'path'
    if BACKSLASH in s or '/' in s:
        return None, 'path'
    if re.fullmatch(r'[0-9]+([.][0-9]+)*', s):
        return None, 'version-number'
    if s.lower() in SUBCMD:
        return None, 'subcommand-not-package'
    if not re.fullmatch(PYPI_RE, s):
        return None, 'not-pypi-shaped'
    return s, None


def _npm_get(name):
    url = 'https://registry.npmjs.org/' + urllib.parse.quote(name, safe='')
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=25) as f:
            f.read(200)
        return 'EXISTS'
    except urllib.error.HTTPError as e:
        return 'NOT_FOUND' if e.code == 404 else 'HTTP%d' % e.code
    except Exception:
        return 'NETERR'


def probe_npm(name):
    st = _npm_get(name)
    if st == 'NOT_FOUND':
        alt = _npm_get(name.lower())
        if alt == 'EXISTS':
            return name, 'EXISTS', 'case-folded'
    return name, st, None


def probe_pypi(name):
    url = 'https://pypi.org/pypi/%s/json' % urllib.parse.quote(name, safe='')
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=25) as f:
            f.read(200)
        return name, 'EXISTS', None
    except urllib.error.HTTPError as e:
        return name, ('NOT_FOUND' if e.code == 404 else 'HTTP%d' % e.code), None
    except Exception:
        return name, 'NETERR', None


def main():
    data = json.load(open(os.path.join(HERE, 'scripts', 'audit_mcpso_packages.json'), encoding='utf-8'))
    drops = collections.Counter()
    npm_clean, pypi_clean = [], []
    for raw in data.get('npm', []):
        name, why = clean_npm(raw)
        if name:
            npm_clean.append(name)
        else:
            drops['npm:' + str(why)] += 1
    for raw in data.get('pypi', []):
        name, why = clean_pypi(raw)
        if name:
            pypi_clean.append(name)
        else:
            drops['pypi:' + str(why)] += 1
    npm_clean = sorted(set(npm_clean))
    pypi_clean = sorted(set(pypi_clean))

    print('npm candidates %d -> clean %d' % (len(data.get('npm', [])), len(npm_clean)))
    print('pypi candidates %d -> clean %d' % (len(data.get('pypi', [])), len(pypi_clean)))
    print()
    print('dropped, by reason:')
    for k, v in drops.most_common():
        print('   %-34s %d' % (k, v))

    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        npm_res = list(ex.map(probe_npm, npm_clean))
    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        pypi_res = list(ex.map(probe_pypi, pypi_clean))

    for label, res in (('npm', npm_res), ('pypi', pypi_res)):
        c = collections.Counter(st for _, st, _ in res)
        print()
        print('=== %s: %d unique names ===' % (label, len(res)))
        for k, v in c.most_common():
            print('   %-12s %d  (%.1f%%)' % (k, v, 100.0 * v / max(1, len(res))))
        missing = [n for n, st, _ in res if st == 'NOT_FOUND']
        if missing:
            print('   not found:', missing)

    json.dump({'npm': npm_res, 'pypi': pypi_res, 'drops': dict(drops)},
              open(os.path.join(HERE, 'scripts', 'audit_mcpso_registry_probe.json'), 'w', encoding='utf-8'),
              ensure_ascii=False, indent=1)
    print()
    print('saved scripts/audit_mcpso_registry_probe.json')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
