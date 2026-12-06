# -*- coding: utf-8 -*-
"""Interop with a real scanner, in the scanner's own words.

The fixture is an unmodified SARIF report produced by SkillSpector 2.13.8
(PyPI, NVIDIA) on a deliberately unsafe sample skill, captured 2026-12-06:

    skillspector scan <dir> --no-llm --format sarif > report.sarif

The point of keeping the real file rather than a hand-written one: a synthetic
report only proves our parser agrees with our own idea of SARIF. This one carries
7 rules and 8 results in the shape that tool actually emits, including a YARA
rule id and two findings on the same line.
"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from canari import sarif_ingest as si

FIXTURE = os.path.join(HERE, "tests", "fixtures", "sarif",
                       "skillspector-2.13.8-sample-skill.sarif")
SHA = "a" * 64


def _report():
    with io.open(FIXTURE, encoding="utf-8") as f:
        return json.load(f)


def test_real_skillspector_report_is_accepted_and_fails():
    att = si.build_attestation(_report(), "sample-skill", "other", SHA,
                               version="0.1.0", host_class="agent-skill")
    assert att["verdict"] == "fail"
    assert att["host"] == {"class": "agent-skill", "host_version": "2.13.8"}
    assert att["checker"]["id"].startswith("skillspector")
    ids = [c["id"] for c in att["checks"]]
    assert ids.count("L3.1_FINDING") >= 5
    # the scanner's own rule ids survive: they are what a reader needs to look up
    rules = " ".join(str(c.get("evidence_ref")) for c in att["checks"])
    assert "rule=P1" in rules and "rule=YR4" in rules


def test_host_class_defaults_to_generic_not_mcp():
    # An ingested report does not say what was scanned. Defaulting to "mcp" was a
    # claim we could not support: the same flag ingests skill, repo and container
    # scans, and the schema has a word for "unclassified".
    att = si.build_attestation(_report(), "sample-skill", "other", SHA)
    assert att["host"]["class"] == "generic"


def test_unknown_host_class_is_rejected():
    try:
        si.build_attestation(_report(), "x", "other", SHA, host_class="nonsense")
    except ValueError as e:
        assert "host" in str(e).lower()
    else:
        raise AssertionError("an unclassifiable host class must not be written")


def test_cli_flag_reaches_the_bundle(tmp_path):
    out = tmp_path / "out"
    rc = si.main(["--sarif", FIXTURE, "--name", "sample-skill", "--registry", "other",
                  "--artifact-sha256", SHA, "--key", str(tmp_path / "k.pem"),
                  "--out", str(out), "--host-class", "agent-skill"])
    assert rc == 0
    bundles = list(out.glob("*.bundle.json"))
    assert len(bundles) == 1
    payload = json.loads(bundles[0].read_text(encoding="utf-8"))["payload"]
    assert payload["host"]["class"] == "agent-skill"
    assert payload["verdict"] == "fail"
