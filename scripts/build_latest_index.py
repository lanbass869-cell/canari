# -*- coding: utf-8 -*-
"""build_latest_index.py - publish a stable pointer per component.

Why this exists (measured 2026-11-24): the dataset holds the full history, so
pointing a consumer at a bundle path from dataset/ can hand them an EXPIRED
record - the first end-to-end test fetched a 2026-11-15 bundle over HTTPS,
verified the signature fine, and the gate correctly answered BLOCK/stale.
The newest bundle works, but its filename carries a timestamp, so it changes
every week.

So a publisher needs one URL that keeps pointing at the current record:

    docs/latest.json  ->  {"components": {"pypi:foo": {"file": ..., "url": ...}}}

and a server.json can carry that stable URL in its _meta block without ever
going stale.
"""
import json
import os
import sys
from datetime import datetime, timezone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_BASE = ("https://raw.githubusercontent.com/lanbass869-cell/canari/main/"
            "canari/_snapshot/attestations/")


def build(store_dir=None, out_path=None, base_url=RAW_BASE):
    store_dir = store_dir or os.path.join(REPO, "canari", "_snapshot", "attestations")
    out_path = out_path or os.path.join(REPO, "docs", "latest.json")

    newest = {}
    for fn in sorted(os.listdir(store_dir)):
        if not fn.endswith(".json"):
            continue
        try:
            payload = json.load(open(os.path.join(store_dir, fn), encoding="utf-8"))
            payload = payload.get("payload") or payload.get("predicate") or payload
        except Exception:
            continue
        subj = payload.get("subject") or {}
        reg, name = subj.get("registry"), subj.get("name")
        if not reg or not name:
            continue
        key = "%s:%s" % (reg, name)
        gen = payload.get("generated_at") or ""
        cur = newest.get(key)
        if cur is None or gen > cur["generated_at"]:
            newest[key] = {
                "generated_at": gen,
                "file": fn,
                "url": base_url + fn,
                "expires_at": payload.get("expires_at") or "",
                "verdict": payload.get("verdict") or "",
                "artifact_sha256": subj.get("artifact_sha256") or "",
            }

    doc = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": ("Stable pointer to the newest signed attestation per component. "
                 "Point your server.json _meta at .url; verify with canari-verify "
                 "and dataset/public_key.json."),
        "public_key": ("https://raw.githubusercontent.com/lanbass869-cell/canari/"
                       "main/dataset/public_key.json"),
        "components": newest,
    }
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
    os.replace(tmp, out_path)
    return len(newest)


if __name__ == "__main__":
    n = build()
    print(json.dumps({"components": n, "out": "docs/latest.json"}))
