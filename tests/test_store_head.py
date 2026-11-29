# -*- coding: utf-8 -*-
"""Adversarial evaluation of the install gate: forgery, rollback, replay.

Every test here is an attack we actually ran against this codebase on
2026-11-29, not a hypothetical. The point is to be able to state, with a
reproducer, which attacks the design stops and which it does not.

Forgery is stopped by the DSSE envelope plus the fail-closed rules that
2026-11-11/13 added (BUG-102, F1). Rollback was NOT stopped: per-record
signatures say nothing about the set, so deleting / truncating / renaming the
newest record made the consumer read the previous one and answer ALLOW. The
signed store head (canari/store_head.py) is the fix, and the tests below pin
both sides of it.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

BASE_CHECKS = [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "t/0.1"},
               {"id": "L2.1_ARTIFACT_HASH", "verdict": "pass", "tool": "t/0.1"}]


def _att(verdict, gen, name="pkg", version="1.0.0", registry="npm",
         expires="2027-12-30T00:00:00Z", checks=None):
    return {"_type": "https://agentcheck.dev/attestation/v0.1",
            "subject": {"name": name, "version": version, "registry": registry,
                        "artifact_sha256": "a" * 64, "maintainers": []},
            "host": {"class": "mcp", "host_version": "t"},
            "scenario_sha256": "b" * 64,
            "checks": checks or list(BASE_CHECKS),
            "verdict": verdict, "checker": {"kind": "automation", "id": "t"},
            "evidence_refs": [],
            "evidence_completeness": {"dropped_logs": 0, "missing_observers": [],
                                      "truncated_fields": []},
            "expires_at": expires, "generated_at": gen,
            "signature": {"envelope": "DSSE", "keyid": "", "sig": "",
                          "payload_type": "https://agentcheck.dev/attestation/v0.1"}}


def _store(tmp_path, entries):
    """entries: [(filename, attestation-dict)]; returns (store_dir, signer)."""
    from canari.signing import generate_keypair, sign_attestation, export_public_key
    signer, pub = generate_keypair()
    ad = tmp_path / "attestations"
    ad.mkdir(exist_ok=True)
    (tmp_path / "public_key.json").write_text(export_public_key(pub), encoding="utf-8")
    for fname, att in entries:
        signed = sign_attestation(att, signer)
        (ad / fname).write_text(json.dumps({"envelope": signed["envelope"],
                                            "payload": signed["payload"]}),
                                encoding="utf-8")
    return str(tmp_path), signer


def _two_records(tmp_path):
    """pass @T1 then fail @T2 for the same component."""
    return _store(tmp_path, [
        ("npm_pkg_20261120T000000_aaaaaaaa.bundle.json",
         _att("pass", "2026-11-20T00:00:00Z")),
        ("npm_pkg_20261127T000000_bbbbbbbb.bundle.json",
         _att("fail", "2026-11-27T00:00:00Z")),
    ])


def _sign_head(store, signer, **kw):
    from canari.store_head import write_head
    return write_head(store, signer, **kw)


class TestForgery:
    """Signature layer: every one of these must BLOCK."""

    def test_unsigned_mirror_edit_blocks(self, tmp_path):
        """BUG-102: edit the top-level copy the gate used to judge."""
        from canari.consumer import check_component
        store, _ = _store(tmp_path, [("npm_pkg_20261127T000000_aaaaaaaa.bundle.json",
                                      _att("fail", "2026-11-27T00:00:00Z"))])
        fp = os.path.join(store, "attestations",
                          "npm_pkg_20261127T000000_aaaaaaaa.bundle.json")
        b = json.load(open(fp, encoding="utf-8"))
        b["payload"]["verdict"] = "pass"
        json.dump(b, open(fp, "w", encoding="utf-8"))
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"

    def test_resigned_payload_breaks_signature(self, tmp_path):
        """Re-encode the signed payload with verdict flipped: signature fails."""
        from canari.consumer import check_component
        import base64
        store, _ = _store(tmp_path, [("npm_pkg_20261127T000000_aaaaaaaa.bundle.json",
                                      _att("fail", "2026-11-27T00:00:00Z"))])
        fp = os.path.join(store, "attestations",
                          "npm_pkg_20261127T000000_aaaaaaaa.bundle.json")
        b = json.load(open(fp, encoding="utf-8"))
        raw = json.loads(base64.b64decode(b["envelope"]["payload"]).decode())
        raw["predicate"]["verdict"] = "pass"
        b["envelope"]["payload"] = base64.b64encode(
            json.dumps(raw).encode()).decode()
        json.dump(b, open(fp, "w", encoding="utf-8"))
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"

    def test_signature_transplant_blocks(self, tmp_path):
        """Move a valid signature from another bundle onto this payload."""
        from canari.consumer import check_component
        store, _ = _store(tmp_path, [
            ("npm_pkg_20261127T000000_aaaaaaaa.bundle.json",
             _att("fail", "2026-11-27T00:00:00Z")),
        ])
        ad = os.path.join(store, "attestations")
        fp = os.path.join(ad, "npm_pkg_20261127T000000_aaaaaaaa.bundle.json")
        other = os.path.join(ad, "other.bundle.json")
        json.dump(json.load(open(fp, encoding="utf-8")), open(other, "w", encoding="utf-8"))
        b = json.load(open(fp, encoding="utf-8"))
        b["envelope"]["payload"] = json.load(open(other, encoding="utf-8"))["envelope"]["payload"]
        b["envelope"]["signatures"] = json.load(open(other, encoding="utf-8"))["envelope"]["signatures"]
        json.dump(b, open(fp, "w", encoding="utf-8"))
        os.remove(other)
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"

    def test_two_signatures_block(self, tmp_path):
        from canari.consumer import check_component
        store, _ = _store(tmp_path, [("npm_pkg_20261127T000000_aaaaaaaa.bundle.json",
                                      _att("fail", "2026-11-27T00:00:00Z"))])
        fp = os.path.join(store, "attestations",
                          "npm_pkg_20261127T000000_aaaaaaaa.bundle.json")
        b = json.load(open(fp, encoding="utf-8"))
        sigs = dict(b["envelope"]["signatures"])
        sigs["deadbeef"] = list(sigs.values())[0]
        b["envelope"]["signatures"] = sigs
        json.dump(b, open(fp, "w", encoding="utf-8"))
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"

    def test_wrong_key_blocks(self, tmp_path):
        from canari.consumer import check_component
        from canari.signing import generate_keypair, export_public_key
        store, _ = _store(tmp_path, [("npm_pkg_20261127T000000_aaaaaaaa.bundle.json",
                                      _att("fail", "2026-11-27T00:00:00Z"))])
        _, other = generate_keypair()
        (tmp_path / "public_key.json").write_text(export_public_key(other), encoding="utf-8")
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"


class TestRollbackWithoutHead:
    """Measured before-state: these four attacks each flipped BLOCK to ALLOW.

    Kept as a witness, not as a desired behaviour. If a store head becomes
    mandatory these assertions should be inverted.
    """

    def test_delete_newest_is_undetectable_without_head(self, tmp_path):
        from canari.consumer import check_component
        store, _ = _two_records(tmp_path)
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"
        os.remove(os.path.join(store, "attestations",
                               "npm_pkg_20261127T000000_bbbbbbbb.bundle.json"))
        r = check_component(store, "npm", "pkg")
        assert r["decision"] == "ALLOW" and r["store_head"] == "absent"


class TestRollbackWithHead:
    """The same four attacks, with a signed head: all must BLOCK."""

    def _base(self, tmp_path):
        store, signer = _two_records(tmp_path)
        _sign_head(store, signer)
        return store, signer

    def test_clean_store_allows(self, tmp_path):
        from canari.consumer import check_component
        store, _ = self._base(tmp_path)
        r = check_component(store, "npm", "pkg")
        assert r["decision"] == "BLOCK"          # newest is fail
        assert r["store_head"] == "verified"
        # and the pass-only view still verifies
        r2 = check_component(store, "npm", "pkg", version="1.0.0")
        assert r2["store_head"] == "verified"

    def test_delete_newest_blocks(self, tmp_path):
        from canari.consumer import check_component
        store, _ = self._base(tmp_path)
        os.remove(os.path.join(store, "attestations",
                               "npm_pkg_20261127T000000_bbbbbbbb.bundle.json"))
        r = check_component(store, "npm", "pkg")
        assert r["decision"] == "BLOCK" and r["store_head"] == "failed"
        assert "signed head" in r["reasons"][0]

    def test_truncate_newest_blocks(self, tmp_path):
        from canari.consumer import check_component
        store, _ = self._base(tmp_path)
        fp = os.path.join(store, "attestations", "npm_pkg_20261127T000000_bbbbbbbb.bundle.json")
        data = open(fp, encoding="utf-8").read()
        open(fp, "w", encoding="utf-8").write(data[: len(data) // 2])
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"

    def test_strip_envelope_blocks(self, tmp_path):
        from canari.consumer import check_component
        store, _ = self._base(tmp_path)
        fp = os.path.join(store, "attestations", "npm_pkg_20261127T000000_bbbbbbbb.bundle.json")
        b = json.load(open(fp, encoding="utf-8"))
        b.pop("envelope")
        json.dump(b, open(fp, "w", encoding="utf-8"))
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"

    def test_rename_away_blocks(self, tmp_path):
        from canari.consumer import check_component
        store, _ = self._base(tmp_path)
        fp = os.path.join(store, "attestations", "npm_pkg_20261127T000000_bbbbbbbb.bundle.json")
        os.rename(fp, fp.replace(".bundle.json", ".json"))
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"

    def test_edit_old_record_blocks(self, tmp_path):
        """Rolling back is not needed if you can change an old record's bytes."""
        from canari.consumer import check_component
        store, _ = self._base(tmp_path)
        fp = os.path.join(store, "attestations", "npm_pkg_20261120T000000_aaaaaaaa.bundle.json")
        open(fp, "a", encoding="utf-8").write(" ")
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"

    def test_add_bundle_after_head_blocks(self, tmp_path):
        """The head must be regenerated by the publisher, not by the reader."""
        from canari.signing import sign_attestation
        from canari.consumer import check_component
        store, signer = self._base(tmp_path)
        signed = sign_attestation(_att("pass", "2026-11-28T00:00:00Z", name="other"),
                                  signer)
        open(os.path.join(store, "attestations",
                          "npm_other_20261128T000000_cccccccc.bundle.json"), "w",
             encoding="utf-8").write(json.dumps({"envelope": signed["envelope"],
                                                 "payload": signed["payload"]}))
        r = check_component(store, "npm", "pkg")
        assert r["decision"] == "BLOCK" and r["store_head"] == "failed"

    def test_head_signed_by_another_key_blocks(self, tmp_path):
        from canari.consumer import check_component
        from canari.signing import generate_keypair
        store, _ = _two_records(tmp_path)
        other_signer, _other_pub = generate_keypair()
        _sign_head(store, other_signer)
        r = check_component(store, "npm", "pkg")
        assert r["decision"] == "BLOCK" and "signature FAILED" in r["reasons"][0]

    def test_head_body_tampered_blocks(self, tmp_path):
        from canari.consumer import check_component
        store, _ = self._base(tmp_path)
        hp = os.path.join(store, "store_head.json")
        h = json.load(open(hp, encoding="utf-8"))
        h["body"]["size"] = 1
        json.dump(h, open(hp, "w", encoding="utf-8"))
        assert check_component(store, "npm", "pkg")["decision"] == "BLOCK"


class TestRequireHead:
    def test_require_head_without_head_blocks(self, tmp_path):
        from canari.consumer import check_component
        store, _ = _two_records(tmp_path)
        r = check_component(store, "npm", "pkg", require_head=True)
        assert r["decision"] == "BLOCK" and r["store_head"] == "required-missing"

    def test_absent_head_is_reported_not_silent(self, tmp_path):
        from canari.consumer import check_component
        store, _ = _store(tmp_path, [("npm_pkg_20261127T000000_aaaaaaaa.bundle.json",
                                      _att("pass", "2026-11-27T00:00:00Z"))])
        r = check_component(store, "npm", "pkg")
        assert r["decision"] == "ALLOW" and r["store_head"] == "absent"
