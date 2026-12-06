# -*- coding: utf-8 -*-
"""The step that went wrong on 2026-12-06: dist/ signed with one key, the
committed release-assets/ still holding another. prepare_release_assets copies
and then verifies from the copies, so a mismatch stops before anything is tagged.
"""
import base64
import hashlib
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "scripts"))
sys.path.insert(0, HERE)

import prepare_release_assets as pra


def _dist(tmp_path, wheel_name="canari_mcp-0.1.9-py3-none-any.whl", sign_with=None):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    d = tmp_path / "dist"
    d.mkdir()
    payload = b"wheel bytes"
    (d / wheel_name).write_bytes(payload)
    body = ("%s  %s\n" % (hashlib.sha256(payload).hexdigest(), wheel_name)).encode()
    (d / "SHA256SUMS").write_bytes(body)

    key = Ed25519PrivateKey.generate()
    sig = (sign_with or key).sign(body)
    (d / "SHA256SUMS.sig").write_text(json.dumps({"sig_b64": base64.b64encode(sig).decode()}),
                                      encoding="utf-8")
    pub = key.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                        format=serialization.PublicFormat.Raw)
    (d / "release_public_key.json").write_text(json.dumps({"public_hex": pub.hex()}),
                                               encoding="utf-8")
    return str(d)


def test_prepares_and_verifies(tmp_path):
    dist = _dist(tmp_path)
    out = str(tmp_path / "release-assets")
    names, pub = pra.prepare(dist, out, "v0.1.9")
    assert names == ["canari_mcp-0.1.9-py3-none-any.whl"]
    assert open(os.path.join(out, "RELEASE"), encoding="utf-8").read() == "v0.1.9"
    assert len(pub) == 64


def test_a_signature_from_another_key_is_refused(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    dist = _dist(tmp_path, sign_with=Ed25519PrivateKey.generate())
    with pytest.raises(SystemExit) as e:
        pra.prepare(dist, str(tmp_path / "out2"), "v0.1.9")
    assert "signature" in str(e.value).lower() or "InvalidSignature" in str(e.value)


def test_an_artifact_from_another_version_is_refused(tmp_path):
    dist = _dist(tmp_path, wheel_name="canari_mcp-0.1.8-py3-none-any.whl")
    with pytest.raises(SystemExit) as e:
        pra.prepare(dist, str(tmp_path / "out3"), "v0.1.9")
    assert "not 0.1.9" in str(e.value)
