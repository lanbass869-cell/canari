
# -*- coding: utf-8 -*-
"""Classify how each sampled mcp.so entry can be installed, structurally.

The config is mcpServers.<name>.{command,args,url,type}. Flattening it into one
command line and regexing produced zero hits (command and args are separate
fields), so this walks the structure instead.

Classes, in the order they are decided:
  remote-url     type=http / has url, no command   -> no package to check
  docker         command=docker                    -> container ref, not npm/PyPI
  local-script   node / python / .sh / absolute    -> runs code from a repo, no package
  npm            npx/bunx/pnpm-dlx/yarn-dlx        -> package = first non-flag arg
                 (and for 'npx -y @smithery/cli install X' the package is X)
  pypi           uvx / pip(x) / uv tool run        -> package = target
  no-config      config empty or unparseable
"""
import json, os, re, collections

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
rows = json.load(open(os.path.join(HERE, 'scripts', 'audit_mcpso_sample.json'), encoding='utf-8'))

NPM_RUNNERS = {'npx', 'bunx', 'pnpx'}
DLX = {'pnpm', 'yarn'}          # only if next token is dlx
PY_RUNNERS = {'uvx'}
SCRIPTS = {'node', 'nodejs', 'python', 'python3', 'bash', 'sh', 'deno', 'tsx', 'ts-node'}
FLAGS = {'-y', '--yes', '--no-install', '-q', '--quiet'}

def parse_cfg(v):
    if isinstance(v, dict): return v
    if isinstance(v, str) and v.strip():
        try:
            o = json.loads(v)
            return o if isinstance(o, dict) else None
        except Exception:
            return None
    return None

def first_non_flag(args):
    for a in args:
        if not isinstance(a, str): continue
        if a in FLAGS or a.startswith('-'): continue
        return a
    return None

cls = collections.Counter()
packages = {'npm': [], 'pypi': []}
examples = collections.defaultdict(list)
per_entry = []

for row in rows:
    cfg = parse_cfg(row.get('config'))
    servers = (cfg or {}).get('mcpServers') if isinstance(cfg, dict) else None
    if not isinstance(servers, dict) or not servers:
        cls['no-config'] += 1
        per_entry.append((row['slug'], 'no-config', None))
        continue
    decided = None
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        cmd = (spec.get('command') or '').strip()
        args = spec.get('args') if isinstance(spec.get('args'), list) else []
        url = spec.get('url')
        c = os.path.basename(cmd).lower() if cmd else ''
        if not cmd:
            decided = ('remote-url', None) if url else decided
            continue
        if c == 'docker':
            decided = ('docker', None); break
        if c in NPM_RUNNERS:
            idx = next((i for i, a in enumerate(args) if isinstance(a, str) and not a.startswith('-')), None)
            if idx is None:
                decided = ('npm', None); break
            cand = args[idx]
            # 'npx -y @smithery/cli install <pkg>' -> the server package is after install/run
            if cand.lower() in ('@smithery/cli', 'smithery') or 'smithery' in cand.lower():
                after = [a for a in args[idx+1:] if isinstance(a, str)]
                tgt = None
                for i, a in enumerate(after):
                    if a in ('install', 'run', 'add') and i + 1 < len(after):
                        tgt = after[i+1]; break
                cand = tgt or cand
            decided = ('npm', cand); break
        if c in DLX and args and str(args[0]).lower() == 'dlx':
            decided = ('npm', first_non_flag(args[1:])); break
        if c in PY_RUNNERS:
            decided = ('pypi', first_non_flag(args)); break
        if c in ('pip', 'pip3'):
            rest = [a for a in args if not str(a).startswith('-')]
            decided = ('pypi', rest[0] if rest else None); break
        if c == 'uv':
            rest = [a for a in args if not str(a).startswith('-')]
            if rest and rest[0] in ('tool', 'run'):
                rest = [a for a in rest[1:] if a != 'run']
            decided = ('pypi', rest[0] if rest else None); break
        if c in SCRIPTS or c.endswith(('.sh', '.py', '.js', '.mjs', '.cjs')) or cmd.startswith('/') or cmd.startswith('.'):
            decided = ('local-script', None); break
        decided = decided or ('other-command', cmd)
    if decided is None:
        decided = ('no-config', None)
    kind, pkg = decided
    cls[kind] += 1
    per_entry.append((row['slug'], kind, pkg))
    if pkg:
        packages['npm' if kind == 'npm' else 'pypi' if kind == 'pypi' else 'npm'].append(pkg)
    if len(examples[kind]) < 5:
        examples[kind].append((row['slug'], pkg))

print('样本条目:', len(rows))
print()
for k, v in cls.most_common():
    print('  %-14s %3d  (%.1f%%)' % (k, v, 100.0 * v / len(rows)))
print()
for k in ('npm', 'pypi', 'other-command', 'docker'):
    if examples.get(k):
        print('=== %s 样例 ===' % k)
        for slug, pkg in examples[k]:
            print('   %-34s %s' % (slug[:34], pkg))
        print()

npm_u = sorted(set(p for p in packages['npm'] if p))
py_u = sorted(set(p for p in packages['pypi'] if p))
print('唯一 npm 包名:', len(npm_u))
print('唯一 pypi 包名:', len(py_u))
print('npm 样例:', npm_u[:18])
print('pypi 样例:', py_u[:18])

json.dump({'classes': dict(cls), 'npm': npm_u, 'pypi': py_u,
           'per_entry': per_entry},
          open(os.path.join(HERE, 'scripts', 'audit_mcpso_packages.json'), 'w', encoding='utf-8'),
          ensure_ascii=False, indent=1)
print()
print('已存 scripts/audit_mcpso_packages.json')
