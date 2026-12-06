# -*- coding: utf-8 -*-
"""Our receipts must satisfy the schema the upstream PR itself defines.

Fixture: docs/reference/server-json/draft/server.schema.json from
modelcontextprotocol/registry at PR #1404 head 9c9b76e102e4 (fetched 2026-12-06,
29,837 bytes). The merged main branch does not carry the security-scan extension
yet -- the PR is open -- so a conformance claim against a hand-written schema
would prove nothing.

What this pins: every receipt we emit for a record that binds an artifact
validates against `definitions/SecurityScanReceipt`, and at least one such
receipt exists in the shipped snapshot (otherwise the test would pass by
vacuous truth if the emitter broke).
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import jsonschema

from canari.receipt import receipt_from_payload
from canari.signing import read_signed_payload

SCHEMA = os.path.join(HERE, "tests", "fixtures", "registry_schema",
                      "server.schema.pr1404.json")
SNAP = os.path.join(HERE, "canari", "_snapshot", "attestations")
SAMPLE = 300


def _validator():
    doc = json.load(open(SCHEMA, encoding="utf-8"))
    return jsonschema.Draft202012Validator(doc["definitions"]["SecurityScanReceipt"])


def test_receipts_conform_to_the_upstream_proposal_schema():
    if not os.path.isdir(SNAP):
        return  # installed wheel without the source tree
    v = _validator()
    files = sorted(glob.glob(os.path.join(SNAP, "*.bundle.json")))[:SAMPLE]
    conform, violations, no_receipt = 0, [], 0
    for f in files:
        bundle = json.load(open(f, encoding="utf-8"))
        payload, _err = read_signed_payload(bundle)
        if payload is None:
            continue
        receipt = receipt_from_payload(payload, bundle=bundle)
        if receipt is None:
            no_receipt += 1
            continue
        errors = sorted(v.iter_errors(receipt), key=lambda e: list(e.path))
        if errors:
            violations.append((payload.get("subject", {}).get("name"),
                               [e.message for e in errors][:2]))
        else:
            conform += 1
    assert not violations, "receipts rejected by the upstream schema: %s" % violations[:3]
    assert conform > 0, ("no receipt in the first %d bundles conformed -- the sample or "
                         "the emitter changed" % SAMPLE)


def test_the_fixture_is_the_pr_head_not_the_merged_schema():
    doc = json.load(open(SCHEMA, encoding="utf-8"))
    assert "SecurityScanReceipt" in doc["definitions"], (
        "this fixture must be the PR #1404 draft; the merged main schema has no such definition")
