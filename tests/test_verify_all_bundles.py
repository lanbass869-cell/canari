# -*- coding: utf-8 -*-
"""verify_all_bundles must actually be able to say no.

The first version of that sweep tested `if not verify_signed(...)`, but
verify_signed returns (ok, payload, err) -- a three-tuple is always truthy, so
the signature branch never ran and the sweep "passed" 44,642 bundles without
checking a single signature. The second version passed the whole bundle file to
the verifier instead of the DSSE envelope inside it, and every bundle failed with
"'dict' object has no attribute 'encode'".

Both mistakes produced a confident, wrong number. These tests make the harness
prove itself on inputs whose answer is known: one good bundle must pass, one
tampered byte must fail, one missing field must fail.
"""
import base64
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari.signing import generate_keypair, sign_attestation  # noqa: E402

SCRIPT = os.path.join(HERE, "scripts", "verify_all_bundles.py")


def _att(name="demo", drop=None):
    att = {
        "_type": "https://agentcheck.dev/attestation/v0.1",
        "subject": {"name": name, "version": "1.0.0", "registry": "npm",
                    "artifact_sha256": "a" * 64},
        "host": {"class": "mcp", "host_version": "t"},
        "scenario_sha256": "b" * 64,
        "checks": [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "t/0.1"}],
        "verdict": "pass",
        "checker": {"kind": "automation", "id": "t"},
        "evidence_completeness": {"dropped_logs": 0, "missing_observers": [],
                                  "truncated_fields": []},
        "generated_at": "2026-11-08T00:00:00Z",
        "expires_at": "2026-11-15T00:00:00Z",
    }
    if drop:
        att.pop(drop)
    return att


def _store(tmp_path, n=3, tamper=False, drop=None):
    signer, pub = generate_keypair()
    att_dir = tmp_path / "attestations"
    att_dir.mkdir(parents=True)
    for i in range(n):
        # a missing field must be signed, not tampered: otherwise the signature
        # check fires first and the field check is never exercised
        signed = sign_attestation(_att("pkg%d" % i, drop=drop if i == 0 else None), signer)
        if tamper and i == 0:
            raw = base64.b64decode(signed["envelope"]["payload"])
            signed["envelope"]["payload"] = base64.b64encode(
                raw.replace(b"pkg0", b"evil")).decode("ascii")
        doc = {"envelope": signed["envelope"], "payload": signed["payload"]}
        (att_dir / ("npm_pkg%d_20261108T000000_aaa%d.bundle.json" % (i, i))).write_text(
            json.dumps(doc), encoding="utf-8")
    (tmp_path / "public_key.json").write_text(json.dumps(pub.to_dict()), encoding="utf-8")
    return str(tmp_path)


def _run(store, *extra):
    p = subprocess.run([sys.executable, SCRIPT, "--store", store] + list(extra),
                       capture_output=True, text=True)
    try:
        out = json.loads(p.stdout)
    except Exception:
        out = {"raw": p.stdout + p.stderr}
    return p.returncode, out


def test_valid_bundles_pass(tmp_path):
    rc, out = _run(_store(tmp_path))
    assert rc == 0, out
    assert out["bundles"] == 3 and out["failed"] == 0, out


def test_a_tampered_payload_is_caught(tmp_path):
    rc, out = _run(_store(tmp_path, tamper=True))
    assert rc == 1, out
    assert out["failed"] == 1, out
    assert out["examples"][0]["why"].startswith("signature"), out


def test_a_missing_required_field_is_caught(tmp_path):
    rc, out = _run(_store(tmp_path, drop="verdict"))
    assert rc == 1, out
    assert "missing_field:verdict" in out["examples"][0]["why"], out


def test_missing_public_key_is_an_error(tmp_path):
    rc, out = _run(_store(tmp_path), "--show", "1")
    (tmp_path / "public_key.json").unlink()
    rc2, out2 = _run(str(tmp_path))
    assert rc2 == 2, out2
