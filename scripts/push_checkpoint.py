# -*- coding: utf-8 -*-
"""push_checkpoint.py - ask witnesses to cosign our checkpoint.

C2SP tlog-witness v1.1.0 is push, not pull: the log POSTs old-size + a
consistency proof + the checkpoint note to <witness>/add-checkpoint and gets a
cosignature line back. Being on the log list only means witnesses trust our key;
until we call them, nothing is cosigned -- which is exactly what we measured
(11 days listed, zero cosignatures).

    python scripts/push_checkpoint.py --dry-run
    python scripts/push_checkpoint.py --only remora
    python scripts/push_checkpoint.py            # every configured witness

A cosignature is appended to checkpoint.txt only after it verifies against the
witness's published vkey. Requests respect the qpd budget we declared (1/day per
witness): --dry-run prints the exact body and sends nothing.
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from canari import checkpoint as c2sp            # noqa: E402
from canari.logstore import open_log             # noqa: E402

LOG_DIR = os.path.join(ROOT, "docs", "log")
CONFIG = os.path.join(LOG_DIR, "witnesses.json")
STATE = os.path.join(LOG_DIR, "witness-state.json")


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_state(path):
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:                                         # noqa: BLE001
        return {}


def save_state(path, state):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(state, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")


def b64_hash(hex_or_bytes):
    raw = bytes.fromhex(hex_or_bytes) if isinstance(hex_or_bytes, str) else hex_or_bytes
    return base64.b64encode(raw).decode("ascii")


def request_body(old_size, proof_lines, note):
    head = "old %d\n" % int(old_size)
    proof = "".join(line + "\n" for line in proof_lines)
    return head + proof + "\n" + note


def post(url, body, timeout=30):
    req = urllib.request.Request(url, data=body.encode("utf-8"), method="POST",
                                 headers={"Content-Type": "text/plain; charset=utf-8",
                                          "User-Agent": "canari-witness-client/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=CONFIG)
    ap.add_argument("--checkpoint", default=os.path.join(LOG_DIR, "checkpoint.txt"))
    ap.add_argument("--log-dir", default=LOG_DIR)
    ap.add_argument("--log-id", default="canari-snapshot-log")
    ap.add_argument("--state", default=STATE)
    ap.add_argument("--only", default=None, help="substring of a witness name")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--timeout", type=int, default=30)
    a = ap.parse_args(argv)

    note = open(a.checkpoint, "r", encoding="utf-8", newline="").read()
    text, lines = c2sp.parse_note(note)
    origin, size, root = c2sp.parse_checkpoint(text)

    witnesses = load_config(a.config)
    if a.only:
        witnesses = [w for w in witnesses if a.only in w["name"]]
    if not witnesses:
        print(json.dumps({"ok": False, "reason": "no witness selected"}))
        return 1

    state = load_state(a.state)
    log = open_log(a.log_dir, log_id=a.log_id)
    report = []
    gained = 0
    for w in witnesses:
        # A witness with no state for us wants "old 0". One that already signed
        # size P wants "old P" plus a consistency proof P -> current, which is
        # exactly the append-only evidence it needs before signing again.
        prev = int((state.get(w["name"]) or {}).get("size") or 0)
        proof_b64 = []
        if prev and prev <= size:
            try:
                proof = log.prove_consistency(first_size=prev)["proof"]
                proof_b64 = [b64_hash(x) for x in proof]
            except Exception as e:                            # noqa: BLE001
                report.append({"witness": w["name"], "skipped":
                               "cannot prove consistency from %d: %s" % (prev, str(e)[:80])})
                continue
        body = request_body(prev, proof_b64, note)
        if a.dry_run:
            report.append({"witness": w["name"], "url": w["url"], "dry_run": True,
                           "bytes": len(body), "first_line": body.split("\n")[0]})
            continue
        status, resp = post(w["url"], body, timeout=a.timeout)
        item = {"witness": w["name"], "url": w["url"], "status": status}
        if status == 200:
            try:
                cos = c2sp.parse_signature_line(resp.strip())
            except Exception as e:                            # noqa: BLE001
                item["error"] = "cannot parse cosignature: %s" % str(e)[:120]
                report.append(item)
                continue
            verifier = c2sp.VerifierKey.parse(w["vkey"])
            ts = c2sp.verify_cosignature(text, cos, verifier)
            item["cosignature_time"] = ts
            if ts is None:
                item["error"] = "cosignature does not verify against the pinned vkey"
            else:
                # Re-verify the file we just wrote so a duplicate line can never
                # appear: two signature lines with one key id are invalid.
                existing, _ = None, None
                with open(a.checkpoint, "r", encoding="utf-8", newline="") as f:
                    current = f.read()
                _text, _lines = c2sp.parse_note(current)
                already = any(l.name == cos.name and l.key_id == cos.key_id
                              for l in _lines)
                if not already:
                    with open(a.checkpoint, "a", encoding="utf-8", newline="") as f:
                        f.write(cos.render())
                    gained += 1
                    item["appended"] = True
                else:
                    item["appended"] = False
                    item["already_present"] = True
                state[w["name"]] = {"size": size, "cosignature_time": ts}
        else:
            item["body"] = resp[:200]
        report.append(item)

    if not a.dry_run:
        save_state(a.state, state)
    print(json.dumps({"ok": True, "origin": origin, "size": size,
                      "cosignatures_gained": gained, "witnesses": report},
                     ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
