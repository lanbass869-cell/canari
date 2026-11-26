# -*- coding: utf-8 -*-
"""canari-receipt must answer two questions with the same code path.

1. "Here is a bundle file, give me the receipt." (the original interface)
2. "npm:express - do you have a receipt?" (added 2026-11-25)

Form 2 exists because devlab-group/mcp-scanner #4 rejected an integration that
would have required the host to know Canari's ledger layout. A consumer already
has the coordinate from its own lockfile; asking it to also know our directory
names is a tax that guarantees nobody integrates.

The honesty rules these tests pin down:
- an unsigned file in the store is not a record (consumer.iter_bundles skips it)
- "newest" means newest generated_at, not newest mtime
- a miss is exit 2 with a sentence a human can act on, never an empty receipt
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.receipt_cli import main
from canari.signing import load_or_generate_keypair, sign_attestation

SHA = "a" * 64


def payload(name="demo", version="1.0.0", registry="npm", generated_at="2026-11-20T00:00:00Z"):
    return {
        "subject": {"name": name, "version": version, "registry": registry,
                    "artifact_sha256": SHA},
        "verdict": "pass",
        "scenario_sha256": "b" * 64,
        "generated_at": generated_at,
        "expires_at": "2026-12-20T00:00:00Z",
        "evidence_refs": ["npm-packument:%s" % name],
        "checks": [{"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t"},
                   {"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "t"}],
    }


def make_store(tmp_path, items):
    """Signed bundles in <store>/attestations. items: [(filename, payload)]."""
    store = tmp_path / "store"
    att = store / "attestations"
    att.mkdir(parents=True)
    signer, _pub, _new = load_or_generate_keypair(str(tmp_path / "key.pem"))
    for fn, p in items:
        bundle = sign_attestation(p, signer)
        (att / fn).write_text(json.dumps(bundle), encoding="utf-8")
    return store


def test_bundle_path_still_works(tmp_path, capsys):
    store = make_store(tmp_path, [("demo.bundle.json", payload())])
    path = store / "attestations" / "demo.bundle.json"
    assert main([str(path), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["scanner"] == "canari"
    assert out["scanned_artifact_ref"] == "npm:demo@1.0.0"
    assert out["verdict"] == "clean"
    assert out["attestation_envelope"]["envelope"]


def test_lookup_by_coordinate_needs_no_ledger_knowledge(tmp_path, capsys):
    store = make_store(tmp_path, [("demo.bundle.json", payload())])
    assert main(["--registry", "npm", "--name", "demo", "--store", str(store), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["scanned_artifact_ref"] == "npm:demo@1.0.0"
    assert out["verdict"] == "clean"


def test_newest_means_newest_generated_at_not_mtime(tmp_path, capsys):
    # Written oldest-last on disk: mtime order is the reverse of truth.
    store = make_store(tmp_path, [
        ("b.bundle.json", payload(version="2.0.0", generated_at="2026-11-24T00:00:00Z")),
        ("a.bundle.json", payload(version="1.0.0", generated_at="2026-11-01T00:00:00Z")),
    ])
    for fn in ("a.bundle.json", "b.bundle.json"):
        os.utime(store / "attestations" / fn, (1.0, 1.0))
    assert main(["--registry", "npm", "--name", "demo", "--store", str(store), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["scanned_artifact_ref"] == "npm:demo@2.0.0"


def test_version_pins_the_record(tmp_path, capsys):
    store = make_store(tmp_path, [
        ("a.bundle.json", payload(version="1.0.0", generated_at="2026-11-01T00:00:00Z")),
        ("b.bundle.json", payload(version="2.0.0", generated_at="2026-11-24T00:00:00Z")),
    ])
    assert main(["--registry", "npm", "--name", "demo", "--version", "1.0.0",
                 "--store", str(store), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["scanned_artifact_ref"] == "npm:demo@1.0.0"


def test_an_unsigned_file_in_the_store_is_not_a_record(tmp_path, capsys):
    store = make_store(tmp_path, [])
    (store / "attestations" / "forged.bundle.json").write_text(
        json.dumps({"payload": payload()}), encoding="utf-8")
    assert main(["--registry", "npm", "--name", "demo", "--store", str(store)]) == 2
    err = capsys.readouterr().err
    assert "no attestation" in err


def test_a_miss_says_what_to_do(tmp_path, capsys):
    store = make_store(tmp_path, [])
    assert main(["--registry", "npm", "--name", "absent", "--store", str(store)]) == 2
    err = capsys.readouterr().err
    assert "npm:absent" in err and str(store) in err


def test_meta_blocks_wraps_under_the_reverse_dns_key(tmp_path, capsys):
    store = make_store(tmp_path, [("demo.bundle.json", payload())])
    assert main(["--registry", "npm", "--name", "demo", "--store", str(store),
                 "--meta", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    key = "io.modelcontextprotocol.registry/security-scan"
    assert key in out
    # #1404 defines the value as a plain array of receipts.
    assert isinstance(out[key], list)
    assert out[key][0]["scanned_artifact_ref"] == "npm:demo@1.0.0"


def test_both_entry_forms_at_once_is_an_error(tmp_path, capsys):
    store = make_store(tmp_path, [("demo.bundle.json", payload())])
    path = str(store / "attestations" / "demo.bundle.json")
    assert main([path, "--registry", "npm", "--name", "demo"]) == 2
    assert "not both" in capsys.readouterr().err


def test_neither_entry_form_is_an_error(capsys):
    assert main([]) == 2
    assert "need a bundle path" in capsys.readouterr().err


def test_registry_without_name_is_an_error(capsys):
    assert main(["--registry", "npm"]) == 2


def test_a_bad_bundle_file_is_named_in_the_error(tmp_path, capsys):
    p = tmp_path / "junk.json"
    p.write_text("{not json", encoding="utf-8")
    assert main([str(p)]) == 2
    assert "cannot read bundle" in capsys.readouterr().err