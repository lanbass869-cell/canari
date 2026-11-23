# -*- coding: utf-8 -*-
"""Schema guards.

Two independent checks, because they catch different mistakes:

1. The two in-repo copies must be byte-identical. `canari/attestation-v0.1.json`
   is what the installed package validates against; `schemas/attestation-v0.1.json`
   is the repo-level copy consumers read. Editing one and forgetting the other
   ships a package that rejects its own attestations. This check used to compare
   only against an external handover repo, so it silently verified nothing once
   that repo was not on the machine.

2. Optionally, byte-compare against an external source of truth. Set
   CANARI_SCHEMA_SOURCE to its path; unset means skip, never pass.
"""
import filecmp
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUNDLED_IN_PACKAGE = os.path.join(HERE, "canari", "attestation-v0.1.json")
BUNDLED_AT_ROOT = os.path.join(HERE, "schemas", "attestation-v0.1.json")


def test_both_bundled_copies_exist():
    assert os.path.isfile(BUNDLED_IN_PACKAGE), "package copy missing"
    assert os.path.isfile(BUNDLED_AT_ROOT), "repo copy missing"


def test_bundled_copies_are_byte_identical():
    assert filecmp.cmp(BUNDLED_IN_PACKAGE, BUNDLED_AT_ROOT, shallow=False), (
        "schema drift between canari/attestation-v0.1.json and "
        "schemas/attestation-v0.1.json - the installed package and the published "
        "repo copy must agree byte for byte")


def test_optional_external_source_matches():
    src = os.environ.get("CANARI_SCHEMA_SOURCE")
    if not src or not os.path.isfile(src):
        import pytest
        pytest.skip("CANARI_SCHEMA_SOURCE not set to a readable file")
    assert filecmp.cmp(BUNDLED_AT_ROOT, src, shallow=False), (
        "schema drift vs CANARI_SCHEMA_SOURCE=%s" % src)
