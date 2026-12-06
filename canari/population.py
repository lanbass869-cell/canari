# -*- coding: utf-8 -*-
"""population.py - a whole ecosystem in one file, answerable without our ledger.

The problem this solves: attestation beats sampling, but a full dsh sweep is
78.3 MB of signed bundles (16,256 records, measured 2026-11-25). Shipping that
inside the wheel makes every `pip install` pay for coverage it may never ask
about, and asking a consumer to clone the repo to get an answer is not a
product.

So the population ships as one compressed index: one line per component in the
#1404 receipt shape, plus the digest of the bundle that backs it. A consumer
that wants an answer reads 1-2 MB. A consumer that wants proof fetches that one
bundle by digest - the index tells it which bytes to expect.

Honesty rules:
- every row is derived from a SIGNED bundle (consumer.iter_bundles skips
  unsigned files), so the index cannot contain a claim we never signed
- the row carries `bundle_sha256`, so the pointer is verifiable, not decorative
- the index is NOT the evidence: a receipt served from here has
  `attestation_envelope` absent and `attestation_envelope_digest` present. We
  say that explicitly rather than letting a reader assume the proof is inline.
"""
import gzip
import hashlib
import io
import json
import os
import time

FORMAT = "canari-population/v1"

# Where the project publishes its index and evidence. Overridable so a fork or a
# mirror can serve the same shapes without patching code.
PUBLISHED_INDEX = os.environ.get(
    "CANARI_PUBLISHED_INDEX",
    "https://lanbass869-cell.github.io/canari/population/all.jsonl.gz")
PUBLISHED_EVIDENCE = os.environ.get(
    "CANARI_PUBLISHED_EVIDENCE",
    "https://raw.githubusercontent.com/lanbass869-cell/canari/main/dataset/attestations")


def published_refs():
    """The default (index, evidence) pair, so `--published` needs no arguments."""
    return PUBLISHED_INDEX, PUBLISHED_EVIDENCE


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _rows_from_store(store, registry=None):
    """Newest signed record per (registry, name), derived through the same path
    the gate uses. Returns a list of rows, sorted for deterministic hashing."""
    from canari.consumer import iter_bundles
    from canari.receipt import receipt_from_payload, _payload_digest

    newest = {}
    for fp, payload in iter_bundles(store):
        s = payload.get("subject") or {}
        reg, name = s.get("registry"), s.get("name")
        if not reg or not name:
            continue
        if registry and reg != registry:
            continue
        key = (reg, name)
        gen = payload.get("generated_at", "")
        if key in newest and gen < newest[key][0]:
            continue
        newest[key] = (gen, fp, payload)

    rows = []
    for (reg, name), (gen, fp, payload) in sorted(newest.items()):
        rows.append({
            "registry": reg,
            "name": name,
            "version": (payload.get("subject") or {}).get("version", ""),
            "generated_at": gen,
            "expires_at": payload.get("expires_at", ""),
            "verdict": payload.get("verdict", ""),
            # None when the record binds to no content digest. #1404 requires
            # scanned_artifact_digest, so such a record is not representable as
            # a receipt - the row still exists (our ledger has it), it just
            # cannot pretend to be one.
            # The row must bind to its bundle even when the record has no
            # #1404 receipt, so the payload digest is always carried.
            "evidence_digest": _payload_digest(payload),
            "receipt": receipt_from_payload(payload),
            "bundle_name": os.path.basename(fp),
            "bundle_sha256": _sha256_file(fp),
        })
    return rows


def build(store, out_path, registry=None, compress=True):
    """Write the population index. Returns the header dict."""
    rows = _rows_from_store(store, registry=registry)
    counts = {}
    for r in rows:
        counts[r["registry"]] = counts.get(r["registry"], 0) + 1
    # generated_at is the newest record's timestamp, NOT the build time. Using
    # the clock made two builds of an unchanged store differ, which quietly
    # broke the promise that a published sha256 identifies the content
    # (caught 2026-11-25: the determinism test only compared two builds in the
    # same second, so it passed while the artifact was not reproducible).
    newest = max((r["generated_at"] for r in rows), default="")
    header = {"format": FORMAT, "generated_at": newest, "count": len(rows),
              "counts": counts, "source": os.path.basename(os.path.abspath(store))}

    blob = io.StringIO()
    blob.write(json.dumps(header, ensure_ascii=False, sort_keys=True) + "\n")
    for r in rows:
        blob.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
    data = blob.getvalue().encode("utf-8")

    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    if compress:
        # mtime=0 makes the artifact byte-identical for identical input, so the
        # published digest means something.
        with open(out_path, "wb") as f:
            with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz:
                gz.write(data)
    else:
        with open(out_path, "wb") as f:
            f.write(data)
    header["bytes_written"] = os.path.getsize(out_path)
    header["sha256"] = _sha256_file(out_path)
    return header


def _open_text(path_or_url):
    """Open a local index or fetch one over http(s).

    A published index is only useful if a consumer can point at a URL: cloning
    the repo to read 231 KB is not an integration. Accepting both here keeps
    one code path for the CLI, the tests and any host that embeds us.
    """
    if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
        import urllib.request
        req = urllib.request.Request(path_or_url, headers={"User-Agent": "canari-population/1"})
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
        if path_or_url.endswith(".gz"):
            return io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(raw)), encoding="utf-8")
        return io.StringIO(raw.decode("utf-8"))
    opener = gzip.open if path_or_url.endswith(".gz") else open
    return opener(path_or_url, "rt", encoding="utf-8")


def load(path):
    """Read a population index (path or http(s) URL).

    Returns (header, {(registry, name): row}).
    """
    with _open_text(path) as f:
        first = f.readline()
        if not first.strip():
            raise ValueError("empty population index")
        header = json.loads(first)
        if header.get("format") != FORMAT:
            raise ValueError("not a %s file (got %r)" % (FORMAT, header.get("format")))
        out = {}
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            out[(row["registry"], row["name"])] = row
    return header, out


def lookup(index, registry, name, version=None):
    """Receipt-shaped answer for one component, or None.

    The returned dict says where the proof lives (`attestation_envelope_digest`
    and `evidence_bundle`), because this file only carries the pointer.
    """
    row = index.get((registry, name))
    if row is None:
        return None
    if version and row.get("version") != version:
        return None
    if not row.get("receipt"):
        return {"receipt": None,
                "evidence_digest": row.get("evidence_digest", ""),
                "evidence_bundle": row.get("bundle_name", ""),
                "canari_verdict": row.get("verdict", ""),
                "scanned_artifact_ref": "%s:%s@%s" % (registry, name, row.get("version", "")),
                "reason": "no content digest for this record; #1404 receipts require "
                          "scanned_artifact_digest, so this one is not representable",
                "population_ref": {"format": FORMAT,
                                   "component": "%s:%s" % (registry, name)}}
    out = dict(row["receipt"])
    out["population_ref"] = {"format": FORMAT, "component": "%s:%s" % (registry, name)}
    out["attestation_envelope_digest"] = "sha256:" + row["bundle_sha256"]
    out["evidence_bundle"] = row["bundle_name"]
    return out


def _open_evidence(base, name):
    """Open one evidence bundle from a directory or an http(s) base URL.

    Deliberately dumb: a base URL plus a filename, no index walking, no
    redirects to anywhere but the object we were told to hash. The caller has
    already been told the exact bytes to expect.
    """
    if base.startswith("http://") or base.startswith("https://"):
        import urllib.request
        url = base.rstrip("/") + "/" + name
        req = urllib.request.Request(url, headers={"User-Agent": "canari-population/1"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()
    path = os.path.join(base, name)
    with open(path, "rb") as f:
        return f.read()


def fetch_evidence(base, row):
    """Download the bundle a row points at, and refuse it unless both hashes agree.

    Two checks, because they catch different lies:
      1. the file's sha256 must equal `bundle_sha256` - this is the pointer
         being honest about which bytes it meant
      2. the payload inside must re-derive `evidence_digest` - this is the
         bundle actually containing the record the index claimed

    A hash of a file we never inspected proves only that the file did not
    change in transit. The second check is what ties this bundle to that row.
    """
    import hashlib
    from canari.receipt import receipt_from_payload
    from canari.signing import read_signed_payload

    raw = _open_evidence(base, row["bundle_name"])
    got = hashlib.sha256(raw).hexdigest()
    if got != row["bundle_sha256"]:
        raise ValueError("evidence digest mismatch for %s: index says %s, file is %s"
                         % (row["bundle_name"], row["bundle_sha256"], got))
    try:
        bundle = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError("evidence bundle is not JSON: %s" % e)
    payload, err = read_signed_payload(bundle)
    if payload is None:
        raise ValueError("evidence bundle has no signed payload: %s" % err)
    # Rows whose record binds to no content digest carry receipt=None: 890 of
    # 4,630 in the 2026-12-06 index (all of mcp-registry, most of dsh). The
    # receipt cross-check cannot run for them by design, and dereferencing
    # row["receipt"] made fetch_evidence raise TypeError for every one -- which
    # is why `receipt_lookup(evidence=true)` worked on a PyPI record and broke on
    # most others. The bundle hash above still binds this exact file to that row.
    want = (row.get("receipt") or {}).get("evidence_digest")
    if not want:
        return bundle
    again = receipt_from_payload(payload, bundle=bundle)
    if again is None:
        raise ValueError("payload produced no receipt, so the row's receipt digest "
                         "cannot be re-derived")
    again = again["evidence_digest"]
    if again != want:
        raise ValueError("evidence does not match the row: payload digest %s vs %s"
                         % (again, want))
    return bundle


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())