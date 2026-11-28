# -*- coding: utf-8 -*-
"""sync_hf_mirror.py - publish dataset/ to the Hugging Face mirror.

    python scripts/sync_hf_mirror.py           # needs HF_TOKEN in the environment

Why this exists: the mirror was last updated 2026-11-15 and had drifted into a
state where its own MANIFEST.json still described 5,196 files while the bundles
next to it were newer. A mirror that cannot verify itself is worse than no
mirror, because it looks authoritative.

Two Hugging Face limits shape the layout:
  - a directory may hold at most 10,000 files (attestations/ had 33,203)
  - binary files must go through LFS or Xet, not plain git objects
So records ship as bundles/part-NNNN.jsonl.gz, one line per bundle carrying
{path, sha256, bundle}; extracting a line to its original path reproduces the
digest MANIFEST.json lists.
"""
import filecmp
import glob
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET = os.path.join(HERE, "dataset")
REPO_ID = os.environ.get("HF_REPO_ID", "lanbass/canari-ledger")
PART_SIZE = 5000


def _git(args, cwd):
    return subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True)


def build_parts(att_dir, out_dir):
    files = sorted(glob.glob(os.path.join(att_dir, "*.json")))
    os.makedirs(out_dir, exist_ok=True)
    parts = []
    for i in range(0, len(files), PART_SIZE):
        chunk = files[i:i + PART_SIZE]
        name = "part-%04d.jsonl.gz" % (i // PART_SIZE + 1)
        path = os.path.join(out_dir, name)
        h = hashlib.sha256()
        with open(path, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
                for fp in chunk:
                    data = open(fp, "rb").read()
                    h.update(data)
                    line = json.dumps({"path": "attestations/" + os.path.basename(fp),
                                       "sha256": hashlib.sha256(data).hexdigest(),
                                       "bundle": json.loads(data.decode("utf-8"))},
                                      ensure_ascii=False, sort_keys=True).encode("utf-8")
                    gz.write(line + b"\n")
        parts.append({"file": name, "records": len(chunk),
                      "bytes": os.path.getsize(path),
                      "sha256_of_bundles": h.hexdigest()})
    return files, parts


def main():
    token = os.environ.get("HF_TOKEN", "").strip()
    if not token:
        print("HF_TOKEN is not set", file=sys.stderr)
        return 2
    att_dir = os.path.join(DATASET, "attestations")
    if not os.path.isdir(att_dir):
        print("no dataset/attestations here", file=sys.stderr)
        return 2

    work = tempfile.mkdtemp(prefix="hfmirror-")
    clone = os.path.join(work, "repo")
    url = "https://user:%s@huggingface.co/datasets/%s" % (token, REPO_ID)
    r = _git(["clone", "--depth", "1", url, clone], work)
    if r.returncode != 0:
        print("clone failed:", r.stderr[-400:], file=sys.stderr)
        return 1

    bundles = os.path.join(clone, "bundles")
    for old in glob.glob(os.path.join(bundles, "part-*.jsonl.gz")):
        os.remove(old)
    files, parts = build_parts(att_dir, bundles)

    index = {"format": "canari-hf-parts/v1",
             "generated_at": os.environ.get("HF_INDEX_STAMP", ""),
             "records": len(files), "parts": parts,
             "line_format": "{path, sha256 (of the bundle file), bundle}"}
    with open(os.path.join(clone, "INDEX.json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(index, ensure_ascii=False, indent=1) + "\n")

    # small files and the two history directories, compared explicitly - a copy
    # that skips changed files is how the mirror ended up internally inconsistent
    for name in ("MANIFEST.json", "README.md", "LICENSE", "attestation-v0.1.json",
                 "public_key.json", "public_key_20261108.json", "key_registry.json",
                 "meta_baseline.json", "endpoint_verdicts.json"):
        src, dst = os.path.join(DATASET, name), os.path.join(clone, name)
        if os.path.exists(src) and (not os.path.exists(dst)
                                    or not filecmp.cmp(src, dst, shallow=False)):
            shutil.copy2(src, dst)
    for sub in ("feeds", "drift"):
        src = os.path.join(DATASET, sub)
        if not os.path.isdir(src):
            continue
        dst = os.path.join(clone, sub)
        os.makedirs(dst, exist_ok=True)
        for fn in os.listdir(src):
            sp, dp = os.path.join(src, fn), os.path.join(dst, fn)
            if not os.path.exists(dp) or not filecmp.cmp(sp, dp, shallow=False):
                shutil.copy2(sp, dp)

    _git(["add", "-A"], clone)
    st = _git(["status", "--porcelain"], clone).stdout.strip()
    if not st:
        print("mirror already current")
        return 0
    _git(["-c", "user.name=canari-scan", "-c", "user.email=scan@users.noreply.github.com",
          "commit", "-q", "-m",
          "Sync %d records / %d parts" % (len(files), len(parts))], clone)
    p = _git(["push", "origin", "HEAD"], clone)
    if p.returncode != 0:
        print("push failed:", (p.stdout + p.stderr)[-500:], file=sys.stderr)
        return 1
    print("pushed %d records in %d parts" % (len(files), len(parts)))
    return 0


if __name__ == "__main__":
    sys.exit(main())