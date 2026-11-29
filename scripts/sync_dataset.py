# -*- coding: utf-8 -*-
"""sync_dataset.py - keep dataset/ in sync with the live store.

dataset/ is the public CC-BY-4.0 snapshot; out/ is the working store. Running
this after a scan republishes the snapshot with a MANIFEST of sha256 digests.
"""
import glob
import hashlib
import json
import os
import shutil
import sys
from datetime import datetime, timezone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)
OUT = os.path.join(REPO, "out")
DS = os.path.join(REPO, "dataset")


def _copy_tree(src, dst, pattern="*.json"):
    shutil.rmtree(dst, ignore_errors=True)
    os.makedirs(dst, exist_ok=True)
    n = 0
    for f in sorted(glob.glob(os.path.join(src, pattern))):
        shutil.copy2(f, os.path.join(dst, os.path.basename(f)))
        n += 1
    return n


def _merge_tree(src, dst, pattern="*.json"):
    """Copy in, never delete what is already published.

    ★2026-11-23: feeds and drift are dated history, not a projection of the
    current store. _copy_tree rmtree()d the destination first, and out/feed only
    ever holds the files this run produced - so every weekly CI run silently
    deleted the previous weeks' feeds. Measured: 21 published feeds became 3.
    Same failure class as the attestation shrink on 6f7f5ca; this time it hit
    the directory that commit did not seed.
    """
    os.makedirs(dst, exist_ok=True)
    n = 0
    for f in sorted(glob.glob(os.path.join(src, pattern))):
        shutil.copy2(f, os.path.join(dst, os.path.basename(f)))
        n += 1
    return n


def _rebuild_canonical_feed():
    """Rebuild feed/feed-multi-YYYYMMDD.json from the store before publishing.

    2026-11-11 (BUG-100 fallout): the published canonical feed was last built at
    08:15Z over 2093 bundles while the store had already been rescanned to 3212
    at 14:27Z. Every component whose verdict had improved *or degraded* between
    those two moments was published with a stale verdict - 232 components that
    the store marked "unsupported" did not appear in the public feed at all.
    A feed is a projection of the signed bundles, so it must be regenerated from
    them at publish time, never copied from whatever happened to be on disk.
    """
    from canari.feed import write_feed
    return write_feed(OUT)


def sync():
    fp_feed = _rebuild_canonical_feed()
    n_att = _copy_tree(os.path.join(OUT, "attestations"), os.path.join(DS, "attestations"),
                       "*.bundle.json")
    n_feed = _merge_tree(os.path.join(OUT, "feed"), os.path.join(DS, "feeds"))
    drift_src = os.path.join(OUT, "drift")
    if os.path.isdir(drift_src):
        _merge_tree(drift_src, os.path.join(DS, "drift"))
    # The endpoint monitor writes this next to the working store, so it had
    # never left this laptop - the summary quotes its numbers (60 observed,
    # 38 CONSISTENT) while the file backing them was uncommitted and therefore
    # invisible to anyone checking. Publish it like the drift report.
    verdict_src = os.path.join(OUT, "endpoint_verdicts.json")
    if os.path.exists(verdict_src):
        shutil.copy2(verdict_src, os.path.join(DS, "endpoint_verdicts.json"))
    # store_head.json pins the SET of bundles (canari/store_head.py). It must be
    # copied before MANIFEST.json is generated, or the manifest omits it and
    # test_dataset_manifest fails -- the exact drift that turned CI red on
    # 2026-11-28.
    for name in ("public_key.json", "public_key_20261108.json", "store_head.json"):
        src = os.path.join(OUT, name)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(DS, name))
    # key_registry is published, but without the operator's local private-key path
    reg_src = os.path.join(OUT, "key_registry.json")
    if os.path.exists(reg_src):
        reg = json.load(open(reg_src, encoding="utf-8"))
        reg.pop("private_key_path", None)
        with open(os.path.join(DS, "key_registry.json"), "w", encoding="utf-8") as f:
            json.dump(reg, f, ensure_ascii=False, indent=1)
    shutil.copy2(os.path.join(REPO, "canari", "attestation-v0.1.json"),
                 os.path.join(DS, "attestation-v0.1.json"))

    # Publish the metadata baseline as DATA. Attestations do not carry
    # maintainers/homepage, and out/state.json is gitignored, so without this
    # file a fresh CI runner has no previous snapshot to compare against and
    # L2.5_METADATA_ANOMALY can never produce anything but "no baseline".
    n_baseline = 0
    try:
        from canari.state import export_meta_baseline
        n_baseline = export_meta_baseline(os.path.join(OUT, "state.json"),
                                          os.path.join(DS, "meta_baseline.json"))
    except Exception as e:
        print("meta baseline export failed: %s" % e)

    # Sign the SET of published bundles. Per-record signatures do not stop a
    # rollback; measured 2026-11-29, four mutations of the newest bundle each
    # flipped BLOCK to ALLOW. The head must be written before MANIFEST is
    # generated so the manifest carries its digest.
    try:
        from canari import store_head as _sh
        from canari.signing import load_private_key as _load_key
        _kp = os.path.join(OUT, "private_key.pem")
        if os.path.isfile(_kp):
            _sh.write_head(DS, _load_key(_kp))
        else:
            print("store head skipped: no private key at %s" % _kp)
    except Exception as _e:                                   # noqa: BLE001
        print("store head failed: %s" % str(_e)[:160])

    manifest = {"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "license": "CC-BY-4.0", "attestations": n_att, "feeds": n_feed,
                "sha256": {}}
    for root, _, files in os.walk(DS):
        for fn in files:
            if fn == "MANIFEST.json":
                continue
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, DS).replace("\\", "/")
            manifest["sha256"][rel] = hashlib.sha256(open(fp, "rb").read()).hexdigest()
    with open(os.path.join(DS, "MANIFEST.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1)
    return {"attestations": n_att, "feeds": n_feed, "files": len(manifest["sha256"]),
            "canonical_feed": os.path.basename(fp_feed)}


if __name__ == "__main__":
    print(json.dumps(sync(), ensure_ascii=False))
