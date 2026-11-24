# -*- coding: utf-8 -*-
"""toolset_cli.py - canari-toolset-digest: mcp-tool-set-digest/1 from the shell.

    canari-toolset-digest tools.json          # array, tools/list result, or JSON-RPC response
    curl -s ... | canari-toolset-digest -     # from stdin
    canari-toolset-digest --json -            # machine-readable

Exit codes: 0 both digests computed, 1 contract digest unavailable, 2 usage/IO.
"""
import argparse
import json
import sys

from canari.toolset_digest import both, DigestError

PROFILE = "mcp-tool-set-digest/1"


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="canari-toolset-digest",
        description="Compute mcp-tool-set-digest/1 (contract + extras) from a tools/list answer.")
    ap.add_argument("path", nargs="?", default="-",
                    help="JSON file, or - for stdin (default)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--quiet", action="store_true", help="print only the contract digest")
    a = ap.parse_args(argv)

    try:
        if a.path == "-":
            text = sys.stdin.read()
        else:
            with open(a.path, "r", encoding="utf-8") as f:
                text = f.read()
    except OSError as e:
        print("cannot read input: %s" % e, file=sys.stderr)
        return 2

    try:
        r = both(text)
    except DigestError as e:
        print("%s %s" % (e.code, e.detail), file=sys.stderr)
        return 1

    c, x = r["contract"], r["extras"]
    if a.quiet:
        print(c.get("digest") or c.get("error"))
        return 0 if "digest" in c else 1

    if a.json:
        out = {
            "profile": PROFILE,
            "contract": {"digest": c.get("digest"), "hex": c.get("hex"),
                         "error": c.get("error")},
            "extras": {"digest": x.get("digest"), "hex": x.get("hex"),
                       "error": x.get("error"), "absent": x.get("digest") is None and "error" not in x},
        }
        print(json.dumps(out, indent=1))
    else:
        print("profile:  %s" % PROFILE)
        if "digest" in c:
            print("contract: %s" % c["digest"])
            print("          %s" % c["hex"])
        else:
            print("contract: (no digest) %s" % c.get("error"))
        if x.get("digest"):
            print("extras:   %s" % x["digest"])
            print("          %s" % x["hex"])
        elif "error" in x:
            print("extras:   (no digest) %s" % x["error"])
        else:
            print("extras:   none (no tool carries a member outside the contract)")

    return 0 if "digest" in c else 1


if __name__ == "__main__":
    sys.exit(main())
