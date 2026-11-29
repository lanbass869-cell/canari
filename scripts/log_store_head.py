# -*- coding: utf-8 -*-
"""log_store_head.py - commit the signed store head into the append-only log.

The store head (canari/store_head.py) pins the SET of published bundles, but it
is signed by the same issuer that signs the bundles: anyone holding that key can
re-sign a smaller history and the head will still verify. A witness fixes this
only if it signs something the issuer cannot rewrite afterwards.

This script puts the store head inside the append-only log, so the log's
checkpoint -- the object witnesses cosign -- transitively commits to the bundle
set. Sequence:

    bundles -> store head (size, root) -> log entry (kind=store-head)
            -> signed checkpoint -> witness cosignature

Idempotent: if the newest store-head entry already carries the same root, the
script does nothing.
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from canari.logstore import open_log, verify_head_signature  # noqa: E402

LOG_ID = "canari-snapshot-log"


def load_store_head(path, public_key_path):
    with open(path, "r", encoding="utf-8") as f:
        head = json.load(f)
    body = head.get("body") or {}
    for field in ("size", "root", "timestamp"):
        if field not in body:
            raise SystemExit("store head %s has no %s" % (path, field))
    if public_key_path and os.path.isfile(public_key_path):
        pub = json.load(open(public_key_path, encoding="utf-8"))
        if not verify_head_signature(head, pub):
            raise SystemExit("store head signature FAILED against %s" % public_key_path)
    return body


def last_store_head(log):
    for raw in reversed(log.entries()):
        try:
            entry = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        except Exception:                                     # noqa: BLE001
            continue
        if isinstance(entry, dict) and entry.get("kind") == "store-head":
            return entry
    return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--log-dir", default="docs/log")
    ap.add_argument("--head", default="dataset/store_head.json")
    ap.add_argument("--public-key", default="dataset/public_key.json")
    ap.add_argument("--log-id", default=LOG_ID)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)

    if not os.path.isfile(a.head):
        print(json.dumps({"ok": False, "reason": "no store head at %s" % a.head}))
        return 1
    body = load_store_head(a.head, a.public_key)
    log = open_log(a.log_dir, log_id=a.log_id,
                   private_key_path=os.path.join(a.log_dir, "signing_key.pem"))
    prev = last_store_head(log)
    if prev and (prev.get("payload") or {}).get("root") == body["root"]:
        print(json.dumps({"ok": True, "appended": False,
                          "reason": "newest store-head entry already has this root",
                          "root": body["root"], "size": body["size"]}))
        return 0
    payload = {"kind": "store-head", "store": os.path.basename(os.path.dirname(a.head)),
               "size": body["size"], "root": body["root"],
               "generated_at": body["timestamp"]}
    if a.dry_run:
        print(json.dumps({"ok": True, "appended": False, "dry_run": True,
                          "would_append": payload}, ensure_ascii=False))
        return 0
    entry = log.append(payload, kind="store-head")
    print(json.dumps({"ok": True, "appended": True, "seq": entry.get("seq"),
                      "root": body["root"], "size": body["size"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
