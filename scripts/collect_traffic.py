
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
import urllib.request

OUT = os.path.join("docs", "metrics", "traffic-history.jsonl")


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
    with urllib.request.urlopen(req, timeout=30) as f:
        return json.load(f)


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
    return 0


if __name__ == "__main__":
    sys.exit(main())
