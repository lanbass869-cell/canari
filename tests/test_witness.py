# -*- coding: utf-8 -*-
"""Witness cosignatures: collected over HTTP, verified against pinned keys.

The point of these tests is the part that is easy to fake: a 72-byte line in
checkpoint.txt proves nothing. What makes it evidence is that it verifies
against a witness key we pinned BEFORE the push, over the exact note text.
"""
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from canari import checkpoint as c2sp
from canari.signing import generate_keypair

ORIGIN = "example.test/log"


def _note(signer, size=7, root=b"\x11" * 32):
    return c2sp.sign_checkpoint(signer, ORIGIN, size, root)


def _cosign(signer, name, text, ts=None):
    return c2sp.cosign(signer, name, text, ts or int(time.time()))


class TestCosignature:
    def test_verifies_over_the_exact_text(self):
        log_signer, _ = generate_keypair()
        note = _note(log_signer)
        text, lines = c2sp.parse_note(note)
        w_signer, w_pub = generate_keypair()
        line = _cosign(w_signer, "witness.test", text)
        verifier = c2sp.VerifierKey("witness.test", c2sp.COSIGNATURE_V1_TYPE,
                                    bytes.fromhex(w_pub.to_dict()["keyval"]["public"]))
        assert c2sp.verify_cosignature(text, line, verifier) is not None

    def test_rejected_when_text_changes(self):
        log_signer, _ = generate_keypair()
        text, _ = c2sp.parse_note(_note(log_signer))
        w_signer, w_pub = generate_keypair()
        line = _cosign(w_signer, "witness.test", text)
        verifier = c2sp.VerifierKey("witness.test", c2sp.COSIGNATURE_V1_TYPE,
                                    bytes.fromhex(w_pub.to_dict()["keyval"]["public"]))
        moved = c2sp.checkpoint_text(ORIGIN, 8, b"\x22" * 32)
        assert c2sp.verify_cosignature(moved, line, verifier) is None

    def test_rejected_for_wrong_key(self):
        log_signer, _ = generate_keypair()
        text, _ = c2sp.parse_note(_note(log_signer))
        w_signer, _ = generate_keypair()
        line = _cosign(w_signer, "witness.test", text)
        _, other_pub = generate_keypair()
        wrong = c2sp.VerifierKey("witness.test", c2sp.COSIGNATURE_V1_TYPE,
                                 bytes.fromhex(other_pub.to_dict()["keyval"]["public"]))
        assert c2sp.verify_cosignature(text, line, wrong) is None


class TestMerge:
    def _fixture(self, tmp_path):
        from scripts.publish_log import merge_existing_cosignatures
        log_signer, _ = generate_keypair()
        note = _note(log_signer)
        text, _ = c2sp.parse_note(note)
        w_signer, w_pub = generate_keypair()
        cos_line = _cosign(w_signer, "witness.test", text)
        with open(tmp_path / "checkpoint.txt", "w", encoding="utf-8", newline="") as f:
            f.write(note + cos_line.render())
        cfg = [{"name": "witness.test", "url": "https://example.test/add-checkpoint",
                "vkey": c2sp.vkey("witness.test", c2sp.COSIGNATURE_V1_TYPE,
                                  bytes.fromhex(w_pub.to_dict()["keyval"]["public"]))}]
        (tmp_path / "witnesses.json").write_text(json.dumps(cfg), encoding="utf-8")
        return merge_existing_cosignatures, note, text

    def test_keeps_valid_cosignature_on_republish(self, tmp_path):
        merge, note, _text = self._fixture(tmp_path)
        merged = merge(note, str(tmp_path / "checkpoint.txt"),
                       str(tmp_path / "witnesses.json"))
        _t, lines = c2sp.parse_note(merged)
        assert len(lines) == 2

    def test_drops_cosignature_when_checkpoint_moves(self, tmp_path):
        merge, _note_old, _text = self._fixture(tmp_path)
        log_signer, _ = generate_keypair()
        moved = _note(log_signer, size=8, root=b"\x33" * 32)
        merged = merge(moved, str(tmp_path / "checkpoint.txt"),
                       str(tmp_path / "witnesses.json"))
        _t, lines = c2sp.parse_note(merged)
        assert len(lines) == 1          # only our own signature survives

    def test_drops_cosignature_from_unknown_witness(self, tmp_path):
        merge, note, _text = self._fixture(tmp_path)
        (tmp_path / "witnesses.json").write_text("[]", encoding="utf-8")
        merged = merge(note, str(tmp_path / "checkpoint.txt"),
                       str(tmp_path / "witnesses.json"))
        _t, lines = c2sp.parse_note(merged)
        assert len(lines) == 1
