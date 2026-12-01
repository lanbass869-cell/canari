
"""Append one row of GitHub traffic (views/clones) to docs/metrics/traffic-history.jsonl.

Why this exists: the project's only public numbers are stars and forks, and both
have been 0 for 23 days. Traffic is the one metric that separates "nobody looked"
from "looked and did not care" -- and it is only readable with push-scoped
credentials, i.e. from CI, never from an anonymous machine.

The same row also carries stars/forks/watchers, so the file becomes a promotion
time series instead of a single point-in-time observation.

Env: GITHUB_TOKEN, GITHUB_REPOSITORY (owner/name).
"""
import datetime
import json
import os
import sys
import urllib.error
import urllib.request

OUT = os.path.join("docs", "metrics", "traffic-history.jsonl")
REF_DIR = os.path.join("docs", "metrics", "traffic-referrers")



PROBE_PATH = os.environ.get("CANARI_PROBE_PATH") or os.path.join(
    "docs", "metrics", "traffic-probe.json")


def _write_probe(path, code, detail):
    """把一次失败的读请求落到文件里。

    日志要认证才能读（/logs 返回 401/403），job annotation 的接口在这台机器上
    也 404。写进被提交的仓库文件是唯一能确认读到的通道，失败才真的可见。
    """
    try:
        os.makedirs(os.path.dirname(PROBE_PATH), exist_ok=True)
        with open(PROBE_PATH, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"failed_endpoint": path, "http_status": code, "body": detail},
                      f, ensure_ascii=False, indent=1)
            f.write("\n")
    except OSError:
        pass
def api(path):
    repo = os.environ["GITHUB_REPOSITORY"]
    url = "https://api.github.com/repos/%s%s" % (repo, path)
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
            "Accept": "application/vnd.github+json",
            "User-Agent": "canari-traffic",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as f:
            return json.load(f)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:400]
        _write_probe(path, exc.code, detail)
        print("::error::GET %s returned HTTP %s: %s" % (url, exc.code, detail),
              file=sys.stderr)
        raise
    except Exception as exc:
        # 非 HTTP 的失败（缺环境变量、解析错误、网络层异常）同样要留下证据：
        # 只有 HTTP 失败写 probe 的话，其它崩溃在日志里，而日志要认证才能读。
        _write_probe(path, None, "%s: %s" % (type(exc).__name__, exc))
        print("::error::GET %s failed with %s: %s" % (url, type(exc).__name__, exc),
              file=sys.stderr)
        raise


def main():
    repo = api("")
    views = api("/traffic/views")
    clones = api("/traffic/clones")
    row = {
        "captured_at": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "views_14d": views.get("count"),
        "views_uniques_14d": views.get("uniques"),
        "clones_14d": clones.get("count"),
        "clones_uniques_14d": clones.get("uniques"),
        "stars": repo.get("stargazers_count"),
        "forks": repo.get("forks_count"),
        "watchers": repo.get("subscribers_count"),
        "open_issues": repo.get("open_issues_count"),
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(json.dumps(row, indent=1))

    # Referrers and popular paths are the only way to tell WHICH channel sent
    # the eyes: an awesome-list merge and a direct search both raise views, but
    # only one of them shows up as a referrer.
    refs = api("/traffic/popular/referrers")
    paths = api("/traffic/popular/paths")
    os.makedirs(REF_DIR, exist_ok=True)
    day = row["captured_at"][:10]
    with open(os.path.join(REF_DIR, day + ".json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(
            {
                "captured_at": row["captured_at"],
                "views_14d": row["views_14d"],
                "views_uniques_14d": row["views_uniques_14d"],
                "referrers": refs,
                "paths": paths,
            },
            f,
            ensure_ascii=False,
            indent=1,
        )
        f.write("\n")
    print("referrers:", [(r.get("referrer"), r.get("count"), r.get("uniques")) for r in refs])
    return 0


if __name__ == "__main__":
    sys.exit(main())
