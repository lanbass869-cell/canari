# -*- coding: utf-8 -*-
"""check_server_json_conformance.py - is our receipt block legal in server.json?

    python scripts/check_server_json_conformance.py            # use the pinned schema
    python scripts/check_server_json_conformance.py --refresh   # fetch the live one

The pinned copy lives at tests/fixtures/server.schema.json so the test suite
never needs the network. --refresh updates it and tells you whether the property
we depend on still holds: ServerDetail._meta must remain an open object, or a
publisher cannot add a reverse-DNS block the schema has never heard of.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

SCHEMA_URL = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
FIXTURE = os.path.join(HERE, "tests", "fixtures", "server.schema.json")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="check-server-json")
    ap.add_argument("--refresh", action="store_true", help="re-fetch the schema")
    a = ap.parse_args(argv)

    if a.refresh:
        import urllib.request
        req = urllib.request.Request(SCHEMA_URL, headers={"User-Agent": "canari/1"})
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode("utf-8")
        json.loads(raw)
        with open(FIXTURE, "w", encoding="utf-8", newline="\n") as f:
            f.write(raw)
        print("schema refreshed: %d bytes" % len(raw))

    schema = json.load(open(FIXTURE, encoding="utf-8"))
    meta = schema["definitions"]["ServerDetail"]["properties"]["_meta"]
    open_meta = meta.get("additionalProperties") is not False
    print("schema $id:", schema.get("$id"))
    print("ServerDetail._meta open to extra keys:", open_meta)
    if not open_meta:
        print("BLOCKED: the registry now restricts _meta; the security-scan block "
              "needs a schema change upstream", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())