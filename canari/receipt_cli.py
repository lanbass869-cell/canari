# -*- coding: utf-8 -*-
"""receipt_cli.py - canari-receipt: emit a registry security-scan receipt.

    canari-receipt bundle.json --policy default
    canari-receipt bundle.json --meta      # wrap in the server.json _meta block

The output uses the field names from modelcontextprotocol/registry #1404, so a
consumer that implements that proposal can read us without knowing Canari.
"""
import argparse
import json
import sys

from canari.receipt import receipt_from_payload, registry_meta


def main(argv=None):
    ap = argparse.ArgumentParser(prog="canari-receipt",
                                 description="Project a Canari bundle into the registry #1404 receipt shape.")
    ap.add_argument("bundle", help="path to a canari bundle JSON")
    ap.add_argument("--policy", default="default",
                    help="gate policy label to record (default/strict/...)")
    ap.add_argument("--meta", action="store_true",
                    help="emit the server.json _meta block instead of a bare receipt")
    ap.add_argument("--json", action="store_true", help="compact single-line output")
    a = ap.parse_args(argv)

    try:
        with open(a.bundle, "r", encoding="utf-8") as f:
            bundle = json.load(f)
    except (OSError, ValueError) as e:
        print("cannot read bundle: %s" % e, file=sys.stderr)
        return 2

    payload = bundle.get("payload")
    if not isinstance(payload, dict):
        print("bundle has no payload", file=sys.stderr)
        return 2

    receipt = receipt_from_payload(payload, bundle=bundle, policy=a.policy)
    out = registry_meta([receipt]) if a.meta else receipt
    if a.json:
        print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
    else:
        print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
