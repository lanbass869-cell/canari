# -*- coding: utf-8 -*-
"""The two fields the paper says a record carries: scope and immutability.

They were added on 2026-11-29, after a reader pointed out that the paper
described them while the corpus did not contain them. Historical records are
signed and stay as they are; these tests pin the derivation for new ones.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canari.baseline import _IMMUTABILITY_BY_REGISTRY, _immutability_for, _scope_for

REAL = "a" * 64
SENTINEL = "0" * 64


class TestScope:
    def test_real_digest_means_bytes(self):
        assert _scope_for("npm", REAL) == "bytes"
        assert _scope_for("pypi", REAL) == "bytes"

    def test_mcp_without_bytes_is_an_endpoint(self):
        assert _scope_for("mcp-registry", SENTINEL) == "endpoint"

    def test_other_registries_without_bytes_are_entries(self):
        assert _scope_for("dsh-registry", SENTINEL) == "entry"
        assert _scope_for("npm", SENTINEL) == "entry"

    def test_missing_digest_is_not_bytes(self):
        assert _scope_for("pypi", "") == "entry"
        assert _scope_for("pypi", None) == "entry"


class TestImmutability:
    def test_every_shipped_registry_has_a_verdict(self):
        for reg in ("npm", "pypi", "mcp-registry", "dsh-registry"):
            assert _immutability_for(reg) in ("immutable", "version-removable",
                                              "name-recreatable", "unknown")

    def test_unknown_registry_defaults_to_unknown(self):
        assert _immutability_for("something-new") == "unknown"

    def test_pypi_is_immutable_at_the_filename_layer(self):
        assert _IMMUTABILITY_BY_REGISTRY["pypi"] == "immutable"

    def test_npm_is_version_removable(self):
        assert _IMMUTABILITY_BY_REGISTRY["npm"] == "version-removable"
