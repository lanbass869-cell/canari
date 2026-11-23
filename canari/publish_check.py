# -*- coding: utf-8 -*-
"""publish_check.py - canari-publish-check: did the version I just published land?

A green `mcp-publisher publish` only means the registry accepted the version in
`server.json`. It does not mean that version is the one you tagged: if `server.json`
still carries the previous number, the publish succeeds under that number and the
job stays green. That is registry issue #1871, and it cost one publisher ~20
releases worth of confusion before the records turned out to be there all along.

This asks the registry what a consumer sees, for one server, and exits non-zero
when the version is missing.

Usage:
  canari-publish-check io.github.owner/name 0.80.0
  canari-publish-check io.github.owner/name v0.80.0 --json
  canari-publish-check io.github.owner/name 0.80.0 --retries 6 --wait 5

Exit codes:
  0  the version is present
  1  the version is absent after every retry
  2  usage error, or the registry could not be read

Why the per-server endpoint: `GET /v0.1/servers` pages at 30 by default and
returns `metadata.nextCursor`, which is the trap that produced #1871 in the first
place. `GET /v0.1/servers/{name}/versions` returns every version of one server in
a single response, so there is nothing to page and nothing to get wrong.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://registry.modelcontextprotocol.io"
UA = "canari-publish-check/1.0 (+https://github.com/lanbass869-cell/canari)"


# ------------------------------------------------------------------ pure

def normalize_version(text):
    """'v0.80.0' -> '0.80.0'; everything else is returned stripped."""
    v = (text or "").strip()
    if len(v) > 1 and v[0] in "vV" and v[1].isdigit():
        v = v[1:]
    return v


def parse_versions(payload):
    """Registry /versions payload -> [{version, status, published_at, is_latest}].

    Unknown fields are kept out on purpose: this only needs what the check reports.
    """
    out = []
    for item in (payload or {}).get("servers") or []:
        server = item.get("server") or {}
        meta = (item.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
        out.append({
            "version": server.get("version"),
            "status": meta.get("status"),
            "published_at": meta.get("publishedAt"),
            "is_latest": bool(meta.get("isLatest")),
        })
    return out


def find_version(records, want):
    """First record whose version equals `want` (exact string compare)."""
    for r in records or []:
        if r.get("version") == want:
            return r
    return None


def versions_url(name, base=BASE):
    return "%s/v0.1/servers/%s/versions" % (base.rstrip("/"), urllib.parse.quote(name, safe=""))


# ---------------------------------------------------------------- network

def fetch_versions(name, base=BASE, timeout=20):
    """One GET against the per-server versions endpoint."""
    req = urllib.request.Request(versions_url(name, base), headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def check(name, version, retries=3, wait=2.0, fetcher=None, sleep=time.sleep, log=None):
    """Poll until the version shows up. Returns (found_record, records, error).

    A network error is retried like a miss: a publish can be visible a moment after
    the CLI returns, and a flaky read must not be reported as an absent version.
    """
    fetcher = fetcher or fetch_versions
    log = log or (lambda *_: None)
    want = normalize_version(version)
    records, error = [], None
    for attempt in range(max(1, retries)):
        try:
            records = parse_versions(fetcher(name))
            error = None
            hit = find_version(records, want)
            if hit:
                return hit, records, None
            log("attempt %d: %s has %d versions, none is %s"
                % (attempt + 1, name, len(records), want))
        except urllib.error.HTTPError as exc:
            error = "HTTP %s" % exc.code
            log("attempt %d: HTTP %s" % (attempt + 1, exc.code))
        except Exception as exc:  # noqa: BLE001 - the CLI must never traceback
            error = "%s: %s" % (type(exc).__name__, exc)
            log("attempt %d: %s" % (attempt + 1, error))
        if attempt < max(1, retries) - 1:
            sleep(wait)
    return None, records, error


# ------------------------------------------------------------------- cli

def main(argv=None, fetcher=None):
    ap = argparse.ArgumentParser(
        prog="canari-publish-check",
        description="Assert that a version you just published is actually in the MCP registry.")
    ap.add_argument("name", help="server name, e.g. io.github.owner/name")
    ap.add_argument("version", help="version or tag, e.g. 0.80.0 or v0.80.0")
    ap.add_argument("--retries", type=int, default=3, help="attempts (default 3)")
    ap.add_argument("--wait", type=float, default=2.0, help="seconds between attempts")
    ap.add_argument("--base", default=BASE, help="registry base URL")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    a = ap.parse_args(argv)

    want = normalize_version(a.version)
    if not a.name or "/" not in a.name:
        print("error: name must look like io.github.owner/name", file=sys.stderr)
        return 2
    if not want:
        print("error: version is empty", file=sys.stderr)
        return 2

    hit, records, error = check(
        a.name, want, retries=a.retries, wait=a.wait,
        fetcher=(lambda n: fetch_versions(n, base=a.base)) if fetcher is None else fetcher,
        log=lambda m: print(m, file=sys.stderr),
    )

    if hit:
        if a.json:
            print(json.dumps({"ok": True, "name": a.name, "version": want,
                              "record": hit, "versions_seen": len(records)},
                             ensure_ascii=False, sort_keys=True))
        else:
            print("OK  %s %s  publishedAt=%s  status=%s%s"
                  % (a.name, want, hit.get("published_at"), hit.get("status"),
                     "  (latest)" if hit.get("is_latest") else ""))
        return 0

    latest = [r["version"] for r in records if r.get("is_latest")]
    if a.json:
        print(json.dumps({"ok": False, "name": a.name, "version": want,
                          "versions_seen": len(records), "latest": latest,
                          "error": error}, ensure_ascii=False, sort_keys=True))
    else:
        seen = "registry returned %d versions" % len(records) if records else "registry unreadable"
        print("FAIL  %s %s  not found (%s%s)"
              % (a.name, want, seen, ", latest %s" % latest[0] if latest else ""),
              file=sys.stderr)
        print("hint: a green publish does not prove the tag landed. If server.json still "
              "carries the previous version the publish succeeds under that number. Assert "
              "the version echoed by mcp-publisher against the tag.", file=sys.stderr)
    return 1 if records else 2


if __name__ == "__main__":
    sys.exit(main())
