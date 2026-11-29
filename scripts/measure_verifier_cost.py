# -*- coding: utf-8 -*-
"""measure_verifier_cost.py - the numbers behind verifier-comparison-20261129.md.

    python scripts/measure_verifier_cost.py --store dataset --n 200

Measures only what can be measured on this machine without network:
  * Canari: bytes per signed record, and wall time to verify one DSSE envelope
  * TUF (python-tuf, if installed): metadata bytes and offline chain-verification
    time for a synthetic single-signer repository at 1 / 1000 / N targets

Sigstore is deliberately absent: verifying its test bundle offline failed on
the timestamp certificate chain against the shipped trust root, so there is no
honest number to report. See section 4 of the document.
"""
import argparse
import glob
import json
import os
import statistics
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)


def canari(store, n):
    from canari.signing import verify_signed
    pub = json.load(open(os.path.join(store, "public_key.json"), encoding="utf-8"))
    files = sorted(glob.glob(os.path.join(store, "attestations", "*.bundle.json")))
    if not files:
        return {"error": "no bundles in %s/attestations" % store}
    sizes = [os.path.getsize(f) for f in files]
    sample = files[:max(1, min(n, len(files)))]
    runs = []
    for _ in range(5):
        t0 = time.perf_counter()
        for f in sample:
            b = json.load(open(f, encoding="utf-8"))
            verify_signed(b.get("envelope") or {}, pub)
        runs.append((time.perf_counter() - t0) / len(sample) * 1000)
    return {"bundles": len(files), "sampled": len(sample),
            "bytes_median": int(statistics.median(sizes)),
            "bytes_mean": int(statistics.mean(sizes)),
            "ms_per_record_median": round(statistics.median(runs), 3),
            "ms_min": round(min(runs), 3), "ms_max": round(max(runs), 3)}


def tuf_sizes(counts):
    from datetime import datetime, timedelta, timezone
    from securesystemslib.signer import CryptoSigner
    from tuf.api.metadata import (MetaFile, Metadata, Root, Snapshot,
                                  TargetFile, Targets, Timestamp)

    signer = CryptoSigner.generate_ed25519()

    def iso(days):
        return (datetime.now(timezone.utc) + timedelta(days=days)).replace(microsecond=0)

    def build(n):
        key = signer.public_key
        root = Root(expires=iso(365))
        for role in ("root", "targets", "snapshot", "timestamp"):
            root.add_key(key, role)
        targets = Targets(expires=iso(90), version=1)
        for i in range(n):
            p = "component-%05d-1.0.0" % i
            targets.targets[p] = TargetFile(1234, {"sha256": "%064x" % i}, p)
        md_t = Metadata(targets); md_t.sign(signer)
        snap = Snapshot(expires=iso(7), version=1)
        snap.meta["targets.json"] = MetaFile.from_data(1, md_t.to_bytes(), ["sha256"])
        md_s = Metadata(snap); md_s.sign(signer)
        ts = Timestamp(expires=iso(1), version=1)
        ts.snapshot_meta = MetaFile.from_data(1, md_s.to_bytes(), ["sha256"])
        md_ts = Metadata(ts); md_ts.sign(signer)
        md_root = Metadata(root); md_root.sign(signer)
        return [m.to_bytes() for m in (md_root, md_t, md_s, md_ts)]

    def verify(blobs):
        import hashlib
        root = Metadata[Root].from_bytes(blobs[0])
        targets = Metadata[Targets].from_bytes(blobs[1])
        snap = Metadata[Snapshot].from_bytes(blobs[2])
        ts = Metadata[Timestamp].from_bytes(blobs[3])
        root.verify_delegate("targets", targets)
        root.verify_delegate("snapshot", snap)
        root.verify_delegate("timestamp", ts)
        assert snap.signed.meta["targets.json"].hashes["sha256"] == \
            hashlib.sha256(blobs[1]).hexdigest()
        assert ts.signed.snapshot_meta.hashes["sha256"] == \
            hashlib.sha256(blobs[2]).hexdigest()
        now = datetime.now(timezone.utc)
        for md in (targets, snap, ts):
            assert md.signed.expires.replace(tzinfo=timezone.utc) > now

    out = []
    for n in counts:
        blobs = build(n)
        t0 = time.perf_counter()
        verify(blobs)
        dt = (time.perf_counter() - t0) * 1000
        out.append({"targets": n, "metadata_bytes": sum(map(len, blobs)),
                    "verify_ms": round(dt, 1)})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default="dataset")
    ap.add_argument("--n", type=int, default=200, help="records to sample for timing")
    a = ap.parse_args(argv)
    result = {"canari": canari(a.store, a.n)}
    try:
        n_total = result["canari"].get("bundles") or 1000
        result["tuf"] = tuf_sizes([1, min(1000, n_total), n_total])
    except Exception as e:                                   # noqa: BLE001
        result["tuf"] = {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
