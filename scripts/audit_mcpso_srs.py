
# -*- coding: utf-8 -*-
"""audit_mcpso_srs.py - simple-random-sample dead-repo audit of the mcp.so directory.

Why this replaced an offset-based approach (the earlier one is documented, and
retracted, in docs/research/mcpso-deadlinks-20261204.md):

  mcp.so's /api/mcp-servers pagination is UNSTABLE. Requesting the same offset
  twice returns different rows (measured 2026-12-04: offset 5000 overlapped 37/100
  across two calls; offset 12000 overlapped 0/100). Walking 12 pages yielded 1,200
  rows but only 626 unique slugs. So an offset walk is not a sampling frame, and
  any "weighted to the whole directory" number built on it is invalid.

  The stable frame is the sitemap: sitemap.xml?section=servers&page=1..21 lists
  ~20.4k unique server-detail URLs. (Note: the locs contain XML-escaped &amp; -
  html.unescape is required or every page request silently returns page 1.)

Reproducibility - two different things, and only one of them is exact:
  * the FRAME and the SAMPLE are byte-reproducible: the 20,420-slug snapshot is
    committed in audit_mcpso_frame.json.gz (sha256 8485168d975cd706...) and the
    400 entries are drawn with seed=20261204. --offline reuses the committed
    frame, so it selects the identical 400 slugs.
  * the MEASUREMENT is NOT bit-reproducible, because it asks GitHub and mcp.so
    live. Re-running on the same sample gave 51/369 = 13.82% and, once with a
    single transient NETERR, 51/368 = 13.86%. Same numerator, different
    denominator. So quote the CI, not the point estimate to 2 decimals, and treat
    NETERR/MALFORMED rows as excluded rather than alive.
The directory also grows (API total 21,058 -> 21,059 during the audit), so the
absolute entry counts are a 2026-12-04 snapshot, not a constant.

Cost: free (public endpoints, no key). Runtime ~2 min for the default sample.
"""
import argparse
import collections
import concurrent.futures as cf
import gzip
import hashlib
import html
import json
import os
import random
import re
import sys
import urllib.error
import urllib.request

UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
HERE = os.path.dirname(os.path.abspath(__file__))
FRAME_PATH = os.path.join(HERE, 'audit_mcpso_frame.json.gz')
API_TOTAL = 21059  # reported by the API on 2026-12-04; the directory grows.


def fetch(url, timeout=45, accept='application/xml,text/xml'):
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': accept})
    with urllib.request.urlopen(req, timeout=timeout) as f:
        return f.read().decode('utf-8', 'replace')


def get_json(url, timeout=30):
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as f:
            return json.loads(f.read().decode('utf-8', 'replace'))
    except Exception:
        return {}


def build_frame():
    """Unique server slugs from the sitemap - the only stable frame we found."""
    idx = fetch('https://mcp.so/sitemap.xml')
    pages = sorted(
        [html.unescape(u) for u in re.findall(r'<loc>([^<]+)</loc>', idx) if 'section=servers' in u],
        key=lambda u: int(re.search(r'page=(\d+)', u).group(1)))
    slugs, seen = [], set()
    for page in pages:
        for loc in [html.unescape(v) for v in re.findall(r'<loc>([^<]+)</loc>', fetch(page))]:
            slug = loc.rstrip('/').split('/servers/')[-1]
            if slug and slug not in seen:
                seen.add(slug)
                slugs.append(slug)
    return slugs


def load_frame(offline):
    if offline and os.path.exists(FRAME_PATH):
        with gzip.open(FRAME_PATH, 'rt', encoding='utf-8') as f:
            return json.load(f)['slugs']
    slugs = build_frame()
    with gzip.open(FRAME_PATH, 'wt', encoding='utf-8') as f:
        json.dump({'slugs': slugs, 'n': len(slugs),
                   'sha256': hashlib.sha256(json.dumps(slugs).encode()).hexdigest()}, f)
    return slugs


def repo_state(url):
    """ALIVE / ARCHIVED / HTTP404 / MALFORMED / HTTP<code> / NETERR."""
    m = re.match(r'https?://github\.com/([^/\s]+)/([^/\s#?]+)', url or '')
    if not m:
        return 'MALFORMED'
    owner, name = m.group(1), m.group(2).removesuffix('.git')
    req = urllib.request.Request('https://github.com/%s/%s' % (owner, name),
                                 headers={'User-Agent': UA})
    try:
        with urllib.request.urlopen(req, timeout=25) as f:
            body = f.read(40000).decode('utf-8', 'replace')
        return 'ARCHIVED' if 'This repository has been archived by the owner' in body else 'ALIVE'
    except urllib.error.HTTPError as e:
        return 'HTTP404' if e.code == 404 else 'HTTP%d' % e.code
    except Exception:
        return 'NETERR'


def wilson(k, n, z=1.959963984540054):
    if not n:
        return 0.0, 0.0, 0.0
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    half = (z / den) * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return p, max(0.0, c - half), min(1.0, c + half)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='audit-mcpso-srs')
    ap.add_argument('--sample', type=int, default=400)
    ap.add_argument('--seed', type=int, default=20261204)
    ap.add_argument('--offline', action='store_true', help='use the committed frame snapshot')
    a = ap.parse_args(argv)

    slugs = load_frame(a.offline)
    frame_digest = hashlib.sha256(json.dumps(slugs).encode()).hexdigest()[:16]
    print('frame: %d slugs  sha256[:16]=%s  (API total on 2026-12-04: %d)'
          % (len(slugs), frame_digest, API_TOTAL))

    random.seed(a.seed)
    sample = random.sample(slugs, min(a.sample, len(slugs)))
    print('SRS: %d slugs (seed=%d, rate %.2f%%)' % (len(sample), a.seed, 100.0 * len(sample) / len(slugs)))

    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        rows = [d for d in ex.map(lambda s: get_json('https://mcp.so/api/mcp-servers/' + s).get('data'), sample)]
    rows = [d for d in rows if isinstance(d, dict) and d]
    print('details returned: %d/%d' % (len(rows), len(sample)))

    for field in ('version', 'install', 'qualityScore', 'qualityDetails', 'lastSyncedAt', 'tools'):
        empty = sum(1 for d in rows if d.get(field) in (None, '', '{}', '[]'))
        print('  %-16s empty %3d/%d = %5.1f%%' % (field, empty, len(rows), 100.0 * empty / len(rows)))

    repos = [d.get('repoUrl') for d in rows if d.get('repoUrl')]
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        states = collections.Counter(ex.map(repo_state, repos))
    print('\nrepoUrl present: %d/%d' % (len(repos), len(rows)))
    for k, v in states.most_common():
        print('  %-10s %d' % (k, v))

    classifiable = states['ALIVE'] + states['ARCHIVED'] + states['HTTP404']
    # classifiable excludes NETERR/MALFORMED on purpose: an unreachable repo is not a
    # dead one, and counting it either way would make the rate depend on our network.
    dead = states['ARCHIVED'] + states['HTTP404']
    p, lo, hi = wilson(dead, classifiable)
    print('\nDEAD among classifiable: %d/%d = %.2f%%  (Wilson 95%% CI %.2f%% - %.2f%%)'
          % (dead, classifiable, 100 * p, 100 * lo, 100 * hi))
    unclassifiable = {k: v for k, v in states.items() if k not in ('ALIVE', 'ARCHIVED', 'HTTP404')}
    if unclassifiable:
        print('unclassifiable (NOT counted as alive or dead): %s' % unclassifiable)
    return 0


if __name__ == '__main__':
    sys.exit(main())
