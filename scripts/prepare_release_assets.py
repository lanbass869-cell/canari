# -*- coding: utf-8 -*-
"""prepare_release_assets.py - copy a signed dist/ into release-assets/, verified.

Why this exists. On 2026-12-06 the release key was rotated, `dist/` was signed
with the new key, and `release-assets/release_public_key.json` still held the old
one. The attach workflow would have refused at upload time -- after the tag and
the PyPI upload. This does that check before anything is published.

    python scripts/prepare_release_assets.py --tag v0.1.9

Reads dist/SHA256SUMS, dist/SHA256SUMS.sig, dist/release_public_key.json,
writes the four files into release-assets/ and then verifies, from the copied
files alone, that the signature matches the key and that every listed artifact
carries the tag's version. Exit 1 on any mismatch.
"""
import argparse
import base64
import json
import os
import shutil
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def prepare(dist, out_dir, tag):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    sums = os.path.join(dist, "SHA256SUMS")
    sig = os.path.join(dist, "SHA256SUMS.sig")
    pub = os.path.join(dist, "release_public_key.json")
    for p in (sums, sig, pub):
        if not os.path.exists(p):
            raise SystemExit("missing %s -- run the build and sign step first" % p)

    os.makedirs(out_dir, exist_ok=True)
    for src, name in ((sums, "SHA256SUMS"), (sig, "SHA256SUMS.sig"),
                      (pub, "release_public_key.json")):
        shutil.copyfile(src, os.path.join(out_dir, name))
    with open(os.path.join(out_dir, "RELEASE"), "w", encoding="utf-8", newline="\n") as f:
        f.write(tag)

    # verify from the copies, exactly as the attach workflow will
    key = json.load(open(os.path.join(out_dir, "release_public_key.json"), encoding="utf-8"))
    signature = base64.b64decode(json.load(
        open(os.path.join(out_dir, "SHA256SUMS.sig"), encoding="utf-8"))["sig_b64"])
    body = open(os.path.join(out_dir, "SHA256SUMS"), "rb").read()
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key["public_hex"])).verify(signature, body)
    except Exception as e:
        raise SystemExit("signature does not match release_public_key.json (%s): dist/ was "
                         "signed with a different key than the one being published"
                         % type(e).__name__)

    version = tag.lstrip("v")
    names = [l.split()[-1] for l in body.decode("utf-8").splitlines()
             if l.strip() and not l.startswith("#")]
    wrong = [n for n in names if version not in n]
    if wrong:
        raise SystemExit("SHA256SUMS lists artifacts that are not %s: %s" % (version, wrong))
    return names, key["public_hex"]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="prepare-release-assets")
    ap.add_argument("--tag", required=True, help="e.g. v0.1.9")
    ap.add_argument("--dist", default=os.path.join(REPO, "dist"))
    ap.add_argument("--out", default=os.path.join(REPO, "release-assets"))
    a = ap.parse_args(argv)
    names, pub = prepare(a.dist, a.out, a.tag)
    print("prepared %s for %s" % (a.out, a.tag))
    print("  key %s..." % pub[:16])
    for n in names:
        print("  %s" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
