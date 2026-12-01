# -*- coding: utf-8 -*-
"""Our `_meta` block must be legal in the registry's own server.json schema.

Claim under test: a publisher can paste our receipt block into server.json and
the file still validates. That is a checkable statement, not a vibe - the
schema is published at
https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json
(copied into tests/fixtures/server.schema.json on 2026-11-25, 22,090 bytes).

The interesting property is that ServerDetail._meta is a plain object with no
`additionalProperties: false`, so a reverse-DNS key that the schema has never
heard of is allowed. If the registry ever tightens that, this test fails and we
learn it before a publisher does.
"""
import json
import os
import sys

def _future(days=30):
    """A timestamp ahead of now, so a fixture does not rot on a fixed date."""
    import datetime as _dt
    return (_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import jsonschema

from canari.receipt import receipt_from_payload, registry_meta

SCHEMA = os.path.join(HERE, "tests", "fixtures", "server.schema.json")


def _server(with_meta):
    doc = {"name": "io.example/demo", "description": "demo server",
           "version": "1.0.0"}
    if with_meta:
        receipt = receipt_from_payload({
            "subject": {"name": "demo", "version": "1.0.0", "registry": "npm",
                        "artifact_sha256": "a" * 64},
            "verdict": "pass", "scenario_sha256": "b" * 64,
            "generated_at": "2026-11-25T00:00:00Z",
            "expires_at": "_future(30)",
            "evidence_refs": ["npm-packument:demo"],
            "checks": [{"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t"}],
        })
        doc["_meta"] = registry_meta([receipt])
    return doc


def test_the_fixture_is_the_published_schema():
    doc = json.load(open(SCHEMA, encoding="utf-8"))
    assert doc["$id"].endswith("server.schema.json")
    assert "ServerDetail" in doc["definitions"]


def test_a_bare_server_json_validates():
    schema = json.load(open(SCHEMA, encoding="utf-8"))
    jsonschema.validate(_server(False), schema)


def test_our_meta_block_keeps_server_json_valid():
    schema = json.load(open(SCHEMA, encoding="utf-8"))
    doc = _server(True)
    jsonschema.validate(doc, schema)
    key = "io.modelcontextprotocol.registry/security-scan"
    assert key in doc["_meta"]
    assert isinstance(doc["_meta"][key], list)
    assert doc["_meta"][key][0]["scanner"] == "canari"


def test_the_schema_still_allows_unknown_reverse_dns_keys():
    """The property our whole integration rests on."""
    schema = json.load(open(SCHEMA, encoding="utf-8"))
    meta = schema["definitions"]["ServerDetail"]["properties"]["_meta"]
    assert meta.get("additionalProperties") is not False, (
        "the registry tightened _meta; a publisher can no longer add the "
        "security-scan block without a schema change upstream")