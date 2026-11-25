# -*- coding: utf-8 -*-
"""Regression tests: a labelled content address is not a credential.

The dsh fix started recording an upstream git commit as
``dsh-so:commit=<sha>`` inside a check's evidence_ref. Our own credential gate
read the 40-hex run as a leaked secret and refused to sign, so the whole scan
died with CREDENTIAL_IN_PAYLOAD. That is the same false-positive class as
BUG-97, arriving through free text instead of a structured field.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SHA = "b8c029b85503e5de7783be76f801a98225ca6682"


def test_a_labelled_commit_is_not_a_credential():
    from canari.signing import credential_shapes
    att = {"checks": [{"id": "L0.2_DECLARED_COMMIT", "verdict": "pass",
                       "tool": "dsh-so-ref/0.1",
                       "evidence_ref": "dsh-so:commit=" + SHA}]}
    assert credential_shapes(att) == []


def test_an_unlabelled_hex_blob_is_still_a_credential():
    from canari.signing import credential_shapes
    assert credential_shapes({"note": SHA})


def test_the_label_must_be_a_content_address_label():
    from canari.signing import credential_shapes
    assert credential_shapes({"note": "token=" + SHA})


def test_vendor_prefixes_still_trip():
    from canari.signing import credential_shapes
    assert credential_shapes({"note": "ghp_" + "A" * 36})
