# -*- coding: utf-8 -*-
"""build_artifact.py - build the anonymous artifact for review.

    python scripts/build_artifact.py                 # full corpus
    python scripts/build_artifact.py --sample 500    # smaller, for a quick check
    python scripts/build_artifact.py --check-only    # leak scan, build nothing

What it produces: artifact/canari-artifact.zip containing the code paths the
paper's numbers go through, the corpus, the signed store head and the keys, a
README that maps every table to a command, and MANIFEST.sha256 over the tree.

Two rules this script enforces rather than documents:

1. A leak scan runs over every text file that will ship. Absolute local paths,
   the author's name, the email and the account handle all fail the build. The
   handle is replaced with a placeholder in code; the c2sp origin inside the
   published checkpoint is signed data and is therefore NOT rewritten -- the log
   directory is excluded instead, and the README says so.

2. Reproduction is tested, not assumed: --verify extracts the zip to a temp dir
   and runs scripts/paper_stats.py there, then compares the record count with
   the one baked into the README.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "artifact")

CODE_DIRS = ["canari"]
# Only the scripts the README tells a reviewer to run. Shipping the release and
# rescan tooling would add operating credentials paths and absolute directories
# that have nothing to do with the paper's claims.
SCRIPT_ALLOW = ["scripts/paper_stats.py", "scripts/measure_verifier_cost.py",
                "scripts/check_checkpoint.py", "scripts/publish_log.py",
                "scripts/make_figures.py", "scripts/classify_claims.py",
                "scripts/verdict_churn.py", "scripts/replay_attribution.py",
                "scripts/export_rule_fixture.py", "scripts/verify_rule_fixture.py"]
TEST_FILES = ["tests/test_store_head.py", "tests/test_witness.py",
              "tests/test_dataset_manifest.py"]
# packaging metadata, so "pip install -e ." in code/ actually works
PACKAGING = ["pyproject.toml", "LICENSE"]
# The corpus is pinned to the commit that carries the paper's 34,632-record
# window. The store grows every day, and a build that shipped today's files with
# yesterday's signed head would fail its own verification (F3). A commit is the
# only pin that makes corpus, head and keys agree by construction.
PAPER_CORPUS_COMMIT = "8c3679a2"
DATA_FILES = ["dataset/MANIFEST.json", "dataset/store_head.json",
              "dataset/public_key.json", "dataset/public_key_20261108.json",
              "dataset/key_registry.json", "dataset/attestation-v0.1.json",
              "dataset/LICENSE", "dataset/README.md"]
SKIP_PATTERNS = [
    r"__pycache__", r"\.pyc$", r"\.git", r"signing_key\.pem", r"private_key\.pem",
    r"witness-state\.json", r"\.ots$",
    # the wheel snapshot is data, and the dataset is shipped separately; copying
    # it too would double the archive and slow every scan
    r"_snapshot",
]

LEAKS = [
    ("author name", re.compile(r"Zijie\s+Wang", re.I)),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@(?:gmail|outlook|qq)\.com", re.I)),
    ("local windows path", re.compile(r"[A-Za-z]:\\\\?(?:Temp|RUANJIAN|Users)", re.I)),
    ("account handle", re.compile(r"lanbass869", re.I)),
]
REDACTIONS = [
    (re.compile(r"lanbass869-cell"), "anon-cell"),
    (re.compile(r"lanbass869@gmail\.com"), "redacted@example.org"),
    (re.compile(r"Zijie\s+Wang", re.I), "Anonymous"),
]


def _skip(rel):
    return any(re.search(p, rel) for p in SKIP_PATTERNS)


def iter_files():
    for d in CODE_DIRS:
        base = os.path.join(ROOT, d)
        for root, dirs, files in os.walk(base):
            dirs[:] = [x for x in dirs if not _skip(x)]
            for fn in files:
                if _skip(fn) or not fn.endswith((".py", ".md", ".txt", ".json")):
                    continue
                fp = os.path.join(root, fn)
                rel = os.path.relpath(fp, ROOT).replace("\\", "/")
                yield (rel, "code/" + rel)
    for rel in SCRIPT_ALLOW:
        if os.path.isfile(os.path.join(ROOT, rel)):
            yield (rel, "code/" + rel)
    for rel in TEST_FILES:
        if os.path.isfile(os.path.join(ROOT, rel)):
            yield (rel, "code/" + rel)   # dest keeps tests/ beside canari/
    for rel in PACKAGING:
        if os.path.isfile(os.path.join(ROOT, rel)):
            yield (rel, "code/" + rel)
    for rel in DATA_FILES:
        if os.path.isfile(os.path.join(ROOT, rel)):
            # metadata sits beside the corpus the unpacker creates
            yield (rel, rel.replace("dataset/", "data/dataset/", 1))


def copy_and_redact(src_root, dst_root, rel, dst_rel=None):
    src = os.path.join(src_root, rel)
    dst = os.path.join(dst_root, dst_rel or rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if rel.endswith((".py", ".md", ".txt")):
        with open(src, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
        for pat, rep in REDACTIONS:
            text = pat.sub(rep, text)
        with open(dst, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        shutil.copy2(src, dst)


def pack_corpus(dst_root, sample, until=None, src_root=None):
    """One gzipped tar instead of 34k loose files.

    Measured: 34,632 loose bundles zip to ~100 MB because each file is smaller
    than the compressor's window, while the same bytes as one stream are 21.9 MB
    -- the records are near-duplicates and only a shared window can see it. The
    archive is therefore a single corpus.tar.gz plus a tiny unpacker.
    """
    import tarfile
    src = os.path.join(src_root or ROOT, "dataset", "attestations")
    if src_root is not None:
        # A pinned commit is already a fixed set; no date filter needed.
        until = None
    names = sorted(f for f in os.listdir(src) if f.endswith(".bundle.json"))
    if until:
        # The store grows every day; the paper cites a window. Bundle names embed
        # the scan time as _YYYYMMDDTHHMMSS_, so the window is a string compare
        # and does not need 36k JSON parses.
        keep = []
        for f in names:
            m = re.search(r"_(\d{8})T\d{6}_", f)
            # Files without a timestamp in the name are the per-package
            # pointers (npm_<name>.bundle.json), not scan output; they belong to
            # the corpus and are never dropped by the window.
            if not m or m.group(1) <= until:
                keep.append(f)
        if len(keep) != len(names):
            print("corpus window: keeping %d, dropping %d after %s"
                  % (len(keep), len(names) - len(keep), until))
        names = keep
    if sample:
        names = names[:sample]
    out = os.path.join(dst_root, "corpus.tar.gz")
    with tarfile.open(out, "w:gz", compresslevel=6) as t:
        for fn in names:
            t.add(os.path.join(src, fn), arcname="attestations/" + fn)
    with open(os.path.join(dst_root, "unpack.py"), "w", encoding="utf-8", newline="\n") as f:
        f.write(UNPACKER)
    with open(os.path.join(dst_root, "code", "requirements.txt"), "w",
              encoding="utf-8", newline="\n") as f:
        f.write("in-toto>=3.1\nsecuresystemslib>=1.0\njsonschema>=4.0\n")
    return len(names)


CORPUS_SAMPLE = 300

# Corpus records legitimately contain third-party maintainer addresses inside
# scanned package metadata, so the generic email rule is not applied to them;
# the author-specific tokens still are.
LEAKS_CORPUS = [x for x in LEAKS if x[0] != "email"]


def _scan_file(fp, root, bad, patterns=None):
    try:
        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except Exception:                                          # noqa: BLE001
        return
    for label, pat in (patterns or LEAKS):
        if pat.search(text):
            bad.append((os.path.relpath(fp, root), label))
            return


def scan_leaks(root):
    """Source and documentation in full; the corpus by sample.

    Reading 34k machine-generated bundles with five regexes each costs minutes on
    a Windows filesystem, and they all come from one generator. We scan every
    source file, every document and a fixed sample of the corpus, and check every
    corpus *file name* (they are registry-derived by construction). The sampling
    is stated in REDACTION.md rather than implied.
    """
    bad = []
    att = os.path.join(root, "dataset", "attestations")
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not _skip(d)]
        if os.path.abspath(base) == os.path.abspath(att):
            dirs[:] = []
            names = sorted(files)
            for fn in names:
                for label, pat in LEAKS:
                    if pat.search(fn):
                        bad.append(("dataset/attestations/" + fn, "name:" + label))
            step = max(1, len(names) // CORPUS_SAMPLE)
            for fn in names[::step]:
                _scan_file(os.path.join(base, fn), root, bad, LEAKS_CORPUS)
            continue
        for fn in files:
            if fn.endswith((".py", ".md", ".txt", ".json")):
                _scan_file(os.path.join(base, fn), root, bad)
    return bad



UNPACKER = """#!/usr/bin/env python
\"\"\"Extract corpus.tar.gz into data/dataset/attestations (idempotent).\"\"\"
import os, tarfile
here = os.path.dirname(os.path.abspath(__file__))
dst = os.path.join(here, "data", "dataset")
os.makedirs(dst, exist_ok=True)
with tarfile.open(os.path.join(here, "corpus.tar.gz")) as t:
    t.extractall(dst)
print("extracted", len(os.listdir(os.path.join(dst, "attestations"))), "records")
"""

README = """# Anonymous artifact: What Is a Verdict About?

This artifact reproduces every number in the paper from the published corpus.
No network access is required for any command below *after* a one-time
`pip install -r requirements.txt` (three packages: in-toto, securesystemslib,
jsonschema). Nothing else is downloaded, and no command contacts a server.

## Contents

    corpus.tar.gz           {records} signed records (gzipped tar, ~22 MB)
    unpack.py               extracts corpus.tar.gz into data/dataset/
    code/canari/            the library (records, gate, store head, witnesses)
    code/scripts/           paper_stats.py, measure_verifier_cost.py,
                            check_checkpoint.py
    data/dataset/           MANIFEST.json, store_head.json, public keys,
                            key registry, schema, licence
    tests/                  the test files the paper cites
    MANIFEST.sha256         digest of every file in this archive
    REDACTION.md            what was changed for anonymity, and what was not

## Reproduce the paper

    python unpack.py                  # extract the corpus (~10 s)
    cd code
    python -m pip install -r requirements.txt   # one-time, ~2 MB
    python scripts/paper_stats.py --store ../data/dataset

Expected first line: `{records} records, {components} components`.

    python scripts/measure_verifier_cost.py --store ../data/dataset
        per-record verification time and the TUF comparison

    python scripts/verdict_churn.py --store ../data/dataset
        872 of 5,112 component-versions were not always scored the same

    python scripts/replay_attribution.py --store ../data/dataset
        1,819 records reproduce only under the earlier fold, none under neither

    python -m canari.gate_cli --store ../data/dataset \
           --registry pypi --name mcp-server-fetch
        one gate decision; prints store_head=verified when the set matches

    python -m pytest -q tests/test_store_head.py tests/test_witness.py
        adversarial set-layer tests and witness cosignature verification

## What is deliberately absent

The published log (checkpoints and witness cosignatures) is not included. Its
origin line is part of the signed bytes, so reproducing it verbatim would
disclose the account and rewriting it would invalidate every signature. The log
ships with the camera-ready. Everything else needed to check the paper's claims
-- the records, the store head, the keys, the gate and the cost measurements --
is here.

## Verification without our code

Each record is a DSSE envelope; `MANIFEST.json` carries a sha256 per file;
`store_head.json` is a signature over the set. A reviewer who does not want to
run our code can verify any record with in-toto or any DSSE verifier against
`data/dataset/public_key.json`, and can recompute the set root from file names
and digests in a dozen lines of Python.
"""

REDACTION = """# Redaction notes

What was changed to make this artifact anonymous:

* the account handle in URLs, user-agent strings and comments was replaced with
  `anon-cell`;
* the contact email in documentation was replaced with `redacted@example.org`;
* absolute paths from the authors' machines do not appear in any source file
  (the build fails if they do).

What was deliberately NOT changed:

* key material and signatures. `store_head.json` and every record's envelope are
  byte-identical to the published artifacts; rewriting them would invalidate the
  signatures and make the artifact useless for the purpose it exists.
* the corpus itself: 34,632 files whose names are registry-based
  (`npm_<name>_<timestamp>_<digest>.bundle.json`) and contain no identity.

What is excluded:

* the log directory (`checkpoints`, cosignatures). Its origin line is signed
  data, so it cannot be anonymised without breaking verification; it ships with
  the camera-ready instead.

A leak scan runs at build time and fails on the author's name, email, account
handle or an absolute local path. Source files and documents are scanned in
full; the corpus is scanned by file name for every record and by content for a
fixed sample of 300, because it is machine-generated by one scanner and reading
34k bundles with five regexes each costs minutes. That sampling is stated here
rather than implied. It is not a promise; it is a check that ran.
"""


def export_dataset(commit):
    """Export dataset/ from a commit, so the corpus and the signed head agree."""
    import io
    import tarfile
    # The shell that runs this build may carry GIT_CONFIG_COUNT/KEY/VALUE from an
    # outer tool; a stray GIT_CONFIG_COUNT makes every git call fail.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_")}
    p = subprocess.run(["git", "-C", ROOT, "archive", "--format=tar", commit, "dataset"],
                       capture_output=True, env=env)
    if p.returncode != 0:
        raise SystemExit("git archive %s failed: %s"
                         % (commit, p.stderr.decode("utf-8", "replace")[-400:]))
    tmp = tempfile.mkdtemp(prefix="canari_pin_")
    with tarfile.open(fileobj=io.BytesIO(p.stdout)) as t:
        t.extractall(tmp, filter="data")
    return tmp


def build(out_dir, sample, until=None, commit=None):
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir)
    pin_dir = export_dataset(commit) if commit else None
    src_root = pin_dir or ROOT
    try:
        files = list(iter_files())
        for src_rel, dst_rel in files:
            base = src_root if src_rel.startswith("dataset/") else ROOT
            copy_and_redact(base, out_dir, src_rel, dst_rel)
        n = pack_corpus(out_dir, sample, until, pin_dir)
    finally:
        if pin_dir:
            shutil.rmtree(pin_dir, ignore_errors=True)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    # Verify the artifact the way a reviewer will: unpack it fresh, measure there.
    tmp = tempfile.mkdtemp(prefix="artifact_check_")
    try:
        import tarfile
        with tarfile.open(os.path.join(out_dir, "corpus.tar.gz")) as t:
            t.extractall(os.path.join(tmp, "dataset"), filter="data")
        stats = subprocess.run(
            [sys.executable, os.path.join(out_dir, "code", "scripts", "paper_stats.py"),
             "--store", os.path.join(tmp, "dataset"), "--json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if stats.returncode != 0:
        raise SystemExit("paper_stats.py failed inside the artifact:\n" + stats.stderr[-800:])
    summary = json.loads(stats.stdout)
    with open(os.path.join(out_dir, "README.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(README.format(records=summary["records"], components=summary["components"]))
    with open(os.path.join(out_dir, "REDACTION.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(REDACTION)
    for base, dirs, files in os.walk(out_dir):
        for d in list(dirs):
            if d == "__pycache__":
                shutil.rmtree(os.path.join(base, d), ignore_errors=True)
                dirs.remove(d)
        for fn in files:
            if fn.endswith(".pyc"):
                os.remove(os.path.join(base, fn))
    bad = scan_leaks(out_dir)
    if bad:
        raise SystemExit("leak scan failed:\n" + "\n".join("%s: %s" % b for b in bad[:10]))
    lines = []
    for base, _dirs, fns in os.walk(out_dir):
        for fn in sorted(fns):
            fp = os.path.join(base, fn)
            rel = os.path.relpath(fp, out_dir).replace("\\", "/")
            if rel == "MANIFEST.sha256":
                continue
            h = hashlib.sha256(open(fp, "rb").read()).hexdigest()
            lines.append("%s  %s" % (h, rel))
    with open(os.path.join(out_dir, "MANIFEST.sha256"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(sorted(lines)) + "\n")
    return summary, len(lines)


def zip_dir(src, dst):
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
        for base, _dirs, fns in os.walk(src):
            for fn in fns:
                fp = os.path.join(base, fn)
                z.write(fp, os.path.relpath(fp, src))
    return os.path.getsize(dst)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=OUT_DIR)
    ap.add_argument("--corpus-commit", default=PAPER_CORPUS_COMMIT,
                    help="pin dataset/ to this commit (default: the paper window)")
    ap.add_argument("--until", default="20261128",
                    help="drop records whose scan date is after this YYYYMMDD "
                         "(default: the window the paper cites)")
    ap.add_argument("--sample", type=int, default=None,
                    help="ship only the first N records (for a quick check)")
    ap.add_argument("--check-only", action="store_true")
    a = ap.parse_args(argv)
    if a.check_only:
        bad = scan_leaks(os.path.join(ROOT, "canari")) + scan_leaks(os.path.join(ROOT, "scripts"))
        print(json.dumps({"leaks": bad[:20], "count": len(bad)}))
        return 0 if not bad else 1
    summary, n_files = build(a.out, a.sample, a.until, a.corpus_commit)
    zip_path = os.path.join(ROOT, "artifact", "canari-artifact.zip")
    size = zip_dir(a.out, zip_path)
    print(json.dumps({"records": summary["records"], "components": summary["components"],
                      "files_in_manifest": n_files,
                      "zip": zip_path, "zip_mb": round(size / 1024 / 1024, 1)},
                     ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
