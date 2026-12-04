import json, urllib.request, urllib.error, re, time

UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
dead = [
 'https://github.com/dperussina/mssql-mcp-server','https://github.com/dend/halo-infinite-mcp',
 'https://github.com/rashee1997/orchestrator','https://github.com/junter1989k-ai/italy-payments-mcp',
 'https://github.com/avantjohn/mcp-server-test-01','https://github.com/learntocloud/mcp-server',
 'https://github.com/hshintelligence/data-on-demand','https://github.com/cnoe-io/agent-github',
 'https://github.com/MCP-Mirror/philgei_mcp_server_filesystem','https://github.com/MCP-Mirror/Noveum_api-market-mcp-server',
 'https://github.com/Jacques-Murray/sonarr-mcp-server','https://github.com/bdentech/chiefmo-agent',
]
ok = 0
for u in dead:
    m = re.match(r'https?://github\.com/([^/]+)/([^/]+)', u)
    api = 'https://api.github.com/repos/%s/%s' % (m.group(1), m.group(2))
    r = urllib.request.Request(api, headers={'User-Agent': UA, 'Accept': 'application/vnd.github+json'})
    try:
        with urllib.request.urlopen(r, timeout=25) as f:
            d = json.load(f)
        print('  API SAYS EXISTS: %-58s archived=%s pushed=%s' % (u[18:], d.get('archived'), (d.get('pushed_at') or '')[:10]))
        ok += 1
    except urllib.error.HTTPError as e:
        print('  API %-5s %s' % (e.code, u[18:]))
    except Exception as e:
        print('  ERR  %s %s' % (type(e).__name__, u[18:]))
    time.sleep(1.2)
print()
print('复核：API 认为仍存在的 =', ok, '/', len(dead))
