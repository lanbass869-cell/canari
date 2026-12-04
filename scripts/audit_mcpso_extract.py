
# -*- coding: utf-8 -*-
"""What package references do the 400 sampled mcp.so entries actually expose?"""
import gzip, json, os, random, re, collections
import concurrent.futures as cf
import urllib.request

UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRAME = os.path.join(HERE, 'scripts', 'audit_mcpso_frame.json.gz')

def get_json(url, timeout=30):
    r = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(r, timeout=timeout) as f:
            return json.loads(f.read().decode('utf-8', 'replace'))
    except Exception:
        return {}

frame = json.load(gzip.open(FRAME, 'rt', encoding='utf-8'))['slugs']
random.seed(20261204)
sample = random.sample(frame, 400)

with cf.ThreadPoolExecutor(max_workers=8) as ex:
    rows = [(s, d) for s, d in zip(sample, ex.map(
        lambda s: get_json('https://mcp.so/api/mcp-servers/' + s).get('data'), sample))]
rows = [(s, d) for s, d in rows if isinstance(d, dict) and d]
print('details:', len(rows))

def as_obj(v):
    if isinstance(v, dict): return v
    if isinstance(v, str) and v.strip():
        try: return json.loads(v)
        except Exception: return None
    return None

stats = collections.Counter()
examples = collections.defaultdict(list)
for slug, d in rows:
    inst = as_obj(d.get('install'))
    cfg  = as_obj(d.get('config'))
    has_inst = bool(inst) and inst != {}
    has_cfg  = bool(cfg)  and cfg != {}
    if has_inst:
        stats['install 有结构化内容'] += 1
        if len(examples['install']) < 6:
            examples['install'].append((slug, json.dumps(inst, ensure_ascii=False)[:220]))
    else:
        stats['install 空'] += 1
    if has_cfg:
        stats['config 有结构化内容'] += 1
        text = json.dumps(cfg, ensure_ascii=False)
        cmds = re.findall(r'"command"\s*:\s*"([^"]+)"', text)
        npx  = re.findall(r'(npx|uvx|pipx|docker)\s+[-y\s]*([@A-Za-z0-9_./-]+)', text)
        if cmds or npx:
            stats['config 里有可执行命令'] += 1
            if len(examples['config_cmd']) < 6:
                examples['config_cmd'].append((slug, (cmds[:2], npx[:2])))
    else:
        stats['config 空'] += 1
    if d.get('repoUrl'):
        stats['有 repoUrl'] += 1
    if d.get('websiteUrl') or d.get('docsUrl'):
        stats['有官网或文档链接'] += 1

print()
for k, v in stats.most_common():
    print('  %-28s %3d  (%.1f%%)' % (k, v, 100.0*v/len(rows)))
print()
for kind in ('install', 'config_cmd'):
    print('=== %s 样例 ===' % kind)
    for slug, val in examples[kind]:
        print('   %-34s %s' % (slug[:34], val))

out = [{'slug': s, 'name': d.get('name'), 'install': d.get('install'),
        'config': d.get('config'), 'repoUrl': d.get('repoUrl'),
        'websiteUrl': d.get('websiteUrl')} for s, d in rows]
with open(os.path.join(HERE, 'scripts', 'audit_mcpso_sample.json'), 'w', encoding='utf-8') as f:
    json.dump(out, f, ensure_ascii=False, indent=0)
print()
print('样本快照已存 scripts/audit_mcpso_sample.json')
