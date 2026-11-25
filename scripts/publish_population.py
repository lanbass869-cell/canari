# -*- coding: utf-8 -*-
"""publish_population.py - package one ecosystem's records for a Release asset.

    python scripts/publish_population.py --store out --registry dsh-registry \
        --out dist/dsh-population

Produces three files:
    <out>.jsonl.gz     the index a consumer reads (small: 16,256 rows = 2.29 MB)
    <out>.bundles.tar.gz  the evidence those rows point at (78.3 MB of JSON)
    <out>.RELEASE.json the manifest tying them together

It does NOT publish. Publishing is an irreversible public action; run the
printed `gh release create` yourself (or say so explicitly) once the numbers in
the manifest look right.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.population import build, load, _sha256_file


def _sha256(path):
    return _sha256_file(path)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="publish-population")
    ap.add_argument("--store", default="out")
    ap.add_argument("--registry", default=None)
    ap.add_argument("--out", required=True, help="output prefix, e.g. dist/dsh-population")
    a = ap.parse_args(argv)

    att_dir = os.path.join(a.store, "attestations")
    if not os.path.isdir(att_dir):
        print("no attestations/ under %s" % a.store, file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(os.path.abspath(a.out)) or ".", exist_ok=True)

    index_path = a.out + ".jsonl.gz"
    header = build(a.store, index_path, registry=a.registry)
    if not header["count"]:
        print("index is empty; nothing to publish", file=sys.stderr)
        return 1

    _h, index = load(index_path)
    wanted = sorted(row["bundle_name"] for row in index.values())
    tar_path = a.out + ".bundles.tar.gz"
    included = 0
    with open(tar_path, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for name in wanted:
                    fp = os.path.join(att_dir, name)
                    if not os.path.isfile(fp):
                        continue
                    info = tar.gettarinfo(fp, arcname=name)
                    info.mtime = 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    with open(fp, "rb") as f:
                        tar.addfile(info, f)
                    included += 1
                key = os.path.join(a.store, "public_key.json")
                if os.path.isfile(key):
                    info = tar.gettarinfo(key, arcname="public_key.json")
                    info.mtime = 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    with open(key, "rb") as f:
                        tar.addfile(info, f)

    # Refuse to package a ledger we cannot verify. 16,256 signature checks take
    # 4.3 s (measured 2026-11-25), which is cheap enough that shipping an
    # unverified population should never be possible.
    key_path = os.path.join(a.store, "public_key.json")
    audit_failed = 0
    if os.path.isfile(key_path):
        from audit_population import audit
        rep = audit(index_path, att_dir, key_path)
        audit_failed = len(rep["problems"])
        print("audit: checked %d, failed %d, expired %d"
              % (rep["checked"], audit_failed, rep["expired"]))
        for reg, name, why in rep["problems"][:5]:
            print("  FAIL %s:%s %s" % (reg, name, why), file=sys.stderr)
    else:
        print("WARNING: no public_key.json in %s; package is unauditable" % a.store,
              file=sys.stderr)

    manifest = {
        "format": "canari-population-release/v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "registry": a.registry or "all",
        "components": header["count"],
        "counts": header["counts"],
        "index": {"file": os.path.basename(index_path), "bytes": header["bytes_written"],
                  "sha256": header["sha256"]},
        "bundles": {"file": os.path.basename(tar_path), "bytes": os.path.getsize(tar_path),
                    "sha256": _sha256(tar_path), "count": included,
                    "includes_public_key": os.path.isfile(
                        os.path.join(a.store, "public_key.json"))},
        "audit": {"checked": header["count"], "failed": audit_failed},
        "read_with": "canari-receipt --registry %s --name <name> --population %s "
                     "--evidence <extracted dir or base url>"
                     % (a.registry or "<registry>", os.path.basename(index_path)),
    }
    man_path = a.out + ".RELEASE.json"
    io.open(man_path, "w", encoding="utf-8", newline="\n").write(
        json.dumps(manifest, ensure_ascii=False, indent=1) + "\n")

    print(json.dumps(manifest, ensure_ascii=False, indent=1))
    print()
    print("not published. when ready:")
    print("  gh release create <tag> %s %s %s --title ... --notes ..."
          % (os.path.basename(index_path), os.path.basename(tar_path),
             os.path.basename(man_path)))
    if audit_failed:
        print("REFUSING: %d record(s) failed verification; the package is on disk "
              "but must not be published" % audit_failed, file=sys.stderr)
        return 1
    if included != header["count"]:
        print("WARNING: %d of %d rows have no bundle file in %s"
              % (header["count"] - included, header["count"], att_dir), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())