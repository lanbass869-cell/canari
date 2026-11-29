# -*- coding: utf-8 -*-
"""write_store_head.py - sign the set of bundles, or verify an existing head.

    python scripts/write_store_head.py --store out            # sign + write
    python scripts/write_store_head.py --store dataset --verify-only

Why this exists: a bundle's signature covers that bundle. Nothing covers the
question "is this the complete set?". On 2026-11-29 four mutations of the newest
bundle (delete, truncate, strip the envelope, rename it away from
*.bundle.json) each made the consumer fall back to the previous record and
answer ALLOW where the true newest record said fail.

The head is chained: its `prev` is the sha256 of the previous head body, so a
publisher cannot quietly re-sign a different history without breaking the link
a consumer already recorded.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canari import store_head as sh
from canari.logstore import check_head_body, verify_head_signature


def _prev_digest(head):
    if not head:
        return None
    from canari.logstore import head_body_digest
    body = head.get("body")
    if not isinstance(body, dict):
        return None
    return head_body_digest(body)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="write_store_head",
                                 description="Sign or verify the bundle-set head.")
    ap.add_argument("--store", default="out", help="store dir holding attestations/")
    ap.add_argument("--key", default=None, help="private key PEM (default: <store>/private_key.pem)")
    ap.add_argument("--out", default=None, help="output path (default: <store>/store_head.json)")
    ap.add_argument("--verify-only", action="store_true", help="verify instead of signing")
    ap.add_argument("--suffix", default=sh.SUFFIX)
    a = ap.parse_args(argv)

    if a.verify_only:
        head, err = sh.load_head(a.store)
        if head is None:
            print(json.dumps({"ok": False, "reason": err}))
            return 1
        pub_path = os.path.join(a.store, "public_key.json")
        if not os.path.isfile(pub_path):
            print(json.dumps({"ok": False, "reason": "no public_key.json in store"}))
            return 1
        pub = json.load(open(pub_path, encoding="utf-8"))
        body = head.get("body") or {}
        bad = check_head_body(body, log_id=sh.LOG_ID)
        if bad:
            print(json.dumps({"ok": False, "reason": "malformed: %s" % bad}))
            return 1
        if not verify_head_signature(head, pub):
            print(json.dumps({"ok": False, "reason": "signature failed"}))
            return 1
        ok, reason = sh.verify_head(a.store, head, pub, suffix=a.suffix)
        print(json.dumps({"ok": ok, "size": body.get("size"), "root": body.get("root"),
                          "reason": reason}, ensure_ascii=False))
        return 0 if ok else 1

    key_path = a.key or os.path.join(a.store, "private_key.pem")
    if not os.path.isfile(key_path):
        print(json.dumps({"ok": False, "reason": "no private key at %s" % key_path}))
        return 1
    from canari.signing import load_private_key
    signer = load_private_key(key_path)
    old, _err = sh.load_head(a.store)
    prev = _prev_digest(old)
    head = sh.write_head(a.store, signer, out_name=a.out or sh.HEAD_NAME,
                         prev=prev, suffix=a.suffix)
    body = head["body"]
    print(json.dumps({"ok": True, "size": body["size"], "root": body["root"],
                      "prev": body.get("prev"), "path": os.path.join(a.store, a.out or sh.HEAD_NAME)},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
