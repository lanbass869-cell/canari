# -*- coding: utf-8 -*-
"""check_checkpoint.py - what does our published checkpoint actually attest?

Answers three questions with evidence, not adjectives:

  1. is the note's signature ours, over the exact bytes published?
  2. does the (size, root) it claims match the log on disk?
  3. has any independent party cosigned it, and when?

Question 3 is the one that decides whether "tamper-evident against the key
holder" is true. A checkpoint with only our own signature means the issuer can
still rewrite history; that is not a flaw in the format, it is the absence of a
witness, and the report says so instead of implying coverage.
"""
import argparse
import base64
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from canari import checkpoint as c2sp            # noqa: E402
from canari.logstore import open_log             # noqa: E402


def vkey_from_public_key(path, origin):
    pub = json.load(open(path, encoding="utf-8"))
    key = pub.get("key") or {}
    raw = bytes.fromhex(key["keyval"]["public"])
    return c2sp.vkey(origin, c2sp.LOG_KEY_TYPE, raw)


def classify(lines, our_key_id):
    """A log signature is 64 bytes; a cosignature/v1 is 8-byte time + 64-byte sig.

    The type byte lives in the KEY ID line, not in the signature, so classifying
    by raw[0] -- which this script did first -- was wrong and reported our own
    signature as "not a log signature".
    """
    out = []
    for line in lines:
        raw = line.signature if isinstance(line.signature, (bytes, bytearray)) \
            else base64.b64decode(line.signature)
        if len(raw) == 72:
            ts = int.from_bytes(raw[:8], "big")
            out.append({"name": line.name, "type": "cosignature/v1", "time": ts,
                        "time_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)),
                        "age_days": round((time.time() - ts) / 86400.0, 1)})
        elif len(raw) == 64:
            out.append({"name": line.name,
                        "type": "log-signature" if line.key_id == our_key_id else "foreign-64"})
        else:
            out.append({"name": line.name, "type": "unknown(%d bytes)" % len(raw)})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkpoint", default="docs/log/checkpoint.txt")
    ap.add_argument("--log-dir", default="docs/log")
    ap.add_argument("--log-id", default="canari-snapshot-log")
    ap.add_argument("--witness-config", default="docs/log/witnesses.json")
    a = ap.parse_args(argv)

    data = open(a.checkpoint, "rb").read()
    note = data.decode("utf-8")
    if "\r" in note:
        return {"ok": False, "reason": "checkpoint contains CR; c2sp notes are LF-only"}

    text, lines = c2sp.parse_note(note)
    origin, size, root = c2sp.parse_checkpoint(text)
    vkey = vkey_from_public_key(os.path.join(a.log_dir, "public_key.json"), origin)
    sig_ok = c2sp.verify_log_signature(text, lines, c2sp.VerifierKey.parse(vkey))

    # A checkpoint is over a SIGNED HEAD, not over every byte on disk: entries
    # appended after the last seal are deliberately not covered until the next
    # seal. Comparing against log.size() reported a false mismatch the first
    # time this script ran (size 67 in the note vs 68 on disk).
    log = open_log(a.log_dir, log_id=a.log_id)
    head = log.last_head()
    head_body = (head or {}).get("body") or {}
    log_size, log_root = log.size(), log.root()
    matches = (size == head_body.get("size") and root.hex() == head_body.get("root"))
    head_pub = json.load(open(os.path.join(a.log_dir, "public_key.json"), encoding="utf-8"))["key"]
    from canari.logstore import verify_head_signature
    head_sig_ok = verify_head_signature(head, head_pub) if head else False

    sigs = classify(lines, c2sp.VerifierKey.parse(vkey).key_id)
    cosigs = [s for s in sigs if s["type"] == "cosignature/v1"]

    # A 72-byte line proves nothing by itself: anyone can paste one in. Verify
    # each against the witness key we pinned before the push happened.
    pinned = {}
    if os.path.isfile(a.witness_config):
        for w in json.load(open(a.witness_config, encoding="utf-8")):
            try:
                pinned[w["name"]] = c2sp.VerifierKey.parse(w["vkey"])
            except Exception:                                 # noqa: BLE001
                continue
    by_ident = {(l.name, l.key_id): l for l in lines}
    for c in cosigs:
        verifier = pinned.get(c["name"])
        line = by_ident.get((c["name"], verifier.key_id)) if verifier else None
        if verifier is None:
            c["verified"] = None
            c["pinned"] = False
            continue
        ts = c2sp.verify_cosignature(text, line, verifier) if line else None
        c["verified"] = bool(ts)
        c["pinned"] = True
    verified = [c for c in cosigs if c.get("verified")]

    result = {
        "ok": bool(sig_ok and head_sig_ok and matches),
        "origin": origin,
        "size": size,
        "root": root.hex(),
        "head_size": head_body.get("size"),
        "head_root": head_body.get("root"),
        "head_signature_valid": head_sig_ok,
        "unsealed_entries": log_size - (head_body.get("size") or 0),
        "log_size": log_size,
        "log_root": log_root,
        "signature_valid": sig_ok,
        "matches_signed_head": matches,
        "signature_lines": len(lines),
        "log_signatures": sum(1 for s in sigs if s["type"] == "log-signature"),
        "cosignatures": cosigs,
        "witnesses_verified": len(verified),
        "verdict": ("witnessed by %d verified independent signer(s)" % len(verified))
                   if verified else
                   ("cosignature lines present but NONE verify against a pinned key"
                    if cosigs else "self-signed only: no witness has cosigned this checkpoint"),
    }
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

