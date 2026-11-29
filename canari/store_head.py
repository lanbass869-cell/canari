# -*- coding: utf-8 -*-
"""store_head.py - a signed head over the *set* of attestation bundles.

A per-record signature proves that a record was signed. It says nothing about
which records are present. Delete the newest record and every remaining record
still verifies, so a consumer that reads the directory decides on a rollback.
Measured 2026-11-29 on this codebase: four different mutations of the newest
bundle -- delete it, truncate it, strip its DSSE envelope, rename it away from
``*.bundle.json`` -- each turned a BLOCK into an ALLOW, because the consumer
silently skipped the unreadable record and picked the older one.

The fix is to sign the set, not just the members: leaves are
``sha256(relpath NUL sha256(bytes))`` over every bundle, sorted by relpath; the
root is a Merkle tree over them (canari.merkle); the head reuses the append-only
log's signed-head format (canari.logstore.sign_head) under ``log_id``
``canari-store``. Any addition, deletion, rename, truncation or edit changes the
root, and a consumer that verifies the head refuses to decide on a store that
does not match it.

A store without a head still works (the format is additive), but the decision
carries a warning: omission is not detectable without one. ``require_head``
turns that warning into a BLOCK for callers who would rather fail closed.
"""
import hashlib
import json
import os
import time

from canari.merkle import leaf_hash, merkle_root
from canari.logstore import (SPEC, check_head_body, head_body, sign_head,
                             verify_head_signature)

LOG_ID = "canari-store"
SUFFIX = ".bundle.json"
HEAD_NAME = "store_head.json"


def _utc(ts=None):
    if ts is None:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return ts


def iter_store_files(store_dir, suffix=SUFFIX):
    """Yield (relpath, bytes) for every bundle under <store>/attestations.

    Sorted by relpath so the leaf order is deterministic across filesystems.
    Unreadable files are yielded with ``None`` bytes rather than skipped: a
    store that cannot be read is a store that cannot be vouched for, and the
    caller needs to know it existed.
    """
    att = os.path.join(store_dir, "attestations")
    if not os.path.isdir(att):
        return
    for root, _dirs, files in os.walk(att):
        for fn in files:
            if not fn.endswith(suffix):
                continue
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, att).replace("\\", "/")
            try:
                with open(fp, "rb") as f:
                    yield rel, f.read()
            except OSError:
                yield rel, None


def store_leaves(store_dir, suffix=SUFFIX):
    """Ordered leaf hashes plus the identifiers they were built from."""
    pairs = []
    for rel, data in iter_store_files(store_dir, suffix=suffix):
        if data is None:
            # An unreadable member cannot be hashed; represent it by name only
            # so that its presence still changes the root.
            pairs.append((rel, None))
            continue
        pairs.append((rel, data))
    pairs.sort(key=lambda p: p[0])
    leaves = []
    for rel, data in pairs:
        rel_b = rel.encode("utf-8")
        if data is None:
            leaves.append(leaf_hash(rel_b + b"\x00" + b"unreadable"))
        else:
            leaves.append(leaf_hash(rel_b + b"\x00" + hashlib.sha256(data).digest()))
    return leaves


def compute_body(store_dir, prev=None, timestamp=None, suffix=SUFFIX):
    leaves = store_leaves(store_dir, suffix=suffix)
    root = merkle_root(leaves)
    return head_body(LOG_ID, len(leaves), root.hex(), _utc(timestamp), prev=prev)


def write_head(store_dir, signer, out_name=HEAD_NAME, prev=None, timestamp=None,
               suffix=SUFFIX):
    """Sign a head over the current contents and write it next to attestations/."""
    body = compute_body(store_dir, prev=prev, timestamp=timestamp, suffix=suffix)
    head = sign_head(body, signer)
    path = os.path.join(store_dir, out_name)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(head, f, ensure_ascii=False, indent=1)
    return head


def load_head(store_dir, name=HEAD_NAME):
    path = os.path.join(store_dir, name)
    if not os.path.isfile(path):
        return None, "no store head published (%s absent)" % name
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f), None
    except Exception as e:
        return None, "store head is unreadable: %s" % str(e)[:120]


def verify_head(store_dir, head, public_key_dict, suffix=SUFFIX):
    """Return (ok, reason). Never raises."""
    if not isinstance(head, dict):
        return False, "store head is not an object"
    body = head.get("body")
    err = check_head_body(body, log_id=LOG_ID)
    if err:
        return False, "store head malformed: %s" % err
    if not verify_head_signature(head, public_key_dict):
        return False, "store head signature FAILED"
    actual = compute_body(store_dir, prev=body.get("prev"), timestamp=body.get("timestamp"),
                          suffix=suffix)
    if actual["size"] != body["size"] or actual["root"] != body["root"]:
        return False, ("store does not match the signed head: %d record(s) on disk vs %d "
                       "in the head; %d file(s) differ from the signed set"
                       % (actual["size"], body["size"],
                          abs(actual["size"] - body["size"]) or 1))
    return True, None
