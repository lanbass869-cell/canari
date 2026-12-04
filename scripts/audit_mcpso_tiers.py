import json, urllib.request, urllib.error, re, collections, concurrent.futures as cf

UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

def get_json(u, timeout=30):
    r = urllib.request.Request(u, headers={'User-Agent': UA, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(r, timeout=timeout) as f:
            return json.loads(f.read().decode('utf-8', 'replace'))
    except Exception:
        return {}

def slugs_for(offsets):
    out = []
    for off in offsets:
        d = get_json('https://mcp.so/api/mcp-servers?limit=30&offset=%d' % off)
        for s in ((d.get('data') or {}).get('servers') or []):
            out.append(s['slug'])
    return list(dict.fromkeys(out))

def detail(slug):
    d = get_json('https://mcp.so/api/mcp-servers/' + slug)
    return slug, (d.get('data') if isinstance(d.get('data'), dict) else {})

def repo_state(u):
    m = re.match(r'https?://github\.com/([^/\s]+)/([^/\s#?]+)', u or '')
    if not m:
        return u, 'MALFORMED'
    owner, name = m.group(1), m.group(2).removesuffix('.git')
    r = urllib.request.Request('https://github.com/%s/%s' % (owner, name), headers={'User-Agent': UA})
    try:
        with urllib.request.urlopen(r, timeout=25) as f:
            body = f.read(40000).decode('utf-8', 'replace')
        return u, ('ARCHIVED' if 'This repository has been archived by the owner' in body else 'ALIVE')
    except urllib.error.HTTPError as e:
        return u, ('HTTP404' if e.code == 404 else 'HTTP%s' % e.code)
    except Exception:
        return u, 'ERR'

tiers = {
    'featured/verified 层': (0, 300, 1000, 1500),
    '未策展长尾层':        (2500, 5000, 9000, 14000, 19000, 21000),
}
print('%-22s %-7s %-7s %-9s %-9s %s' % ('tier', 'n', 'repo', '404', 'dead%', 'notes'))
for label, offs in tiers.items():
    sl = slugs_for(offs)
    with cf.ThreadPoolExecutor(max_workers=10) as ex:
        rows = list(ex.map(detail, sl))
    rows = [(s, d) for s, d in rows if d]
    repos = [d.get('repoUrl') for _, d in rows if d.get('repoUrl')]
    no_repo = len(rows) - len(repos)
    with cf.ThreadPoolExecutor(max_workers=10) as ex:
        states = list(ex.map(repo_state, repos))
    c = collections.Counter(st for _, st in states)
    dead = c['HTTP404'] + c['ARCHIVED']
    pct = 100.0 * dead / len(repos) if repos else 0
    print('%-22s %-7d %-7d %-9d %-9.1f no_repo=%d 404=%d archived=%d other=%d' % (
        label, len(rows), len(repos), dead, pct, no_repo, c['HTTP404'], c['ARCHIVED'],
        sum(v for k, v in c.items() if k not in ('HTTP404', 'ARCHIVED'))))
