# -*- coding: utf-8 -*-
"""release-assets/ must be self-consistent.

The attach workflow re-verifies the signature over the committed SHA256SUMS with
the committed release_public_key.json, and refuses to upload if they disagree.
That is the right behaviour, but it fails at release time; this fails at commit
time instead.
"""
import base64
import io
import json
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = os.path.join(HERE, "release-assets")


def test_committed_signature_verifies_with_the_committed_public_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    pub = json.load(io.open(os.path.join(D, "release_public_key.json"), encoding="utf-8"))
    sig = base64.b64decode(json.load(
        io.open(os.path.join(D, "SHA256SUMS.sig"), encoding="utf-8"))["sig_b64"])
    sums = open(os.path.join(D, "SHA256SUMS"), "rb").read()
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub["public_hex"])).verify(sig, sums)


def test_every_listed_artifact_is_named_in_RELEASE_too():
    sums = io.open(os.path.join(D, "SHA256SUMS"), encoding="utf-8").read().splitlines()
    release = io.open(os.path.join(D, "RELEASE"), encoding="utf-8").read().strip()
    assert release.startswith("v"), release
    version = release.lstrip("v")
    for line in sums:
        if not line.strip() or line.startswith("#"):
            continue
        name = line.split()[-1]
        assert version in name, "%s is listed for release %s" % (name, release)
