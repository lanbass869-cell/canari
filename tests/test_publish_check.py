# -*- coding: utf-8 -*-
"""Offline tests for canari-publish-check.

Everything here runs with no network: the fetcher is injected. The live endpoint is
exercised by hand (see the PR body), because a unit test that talks to a public API
fails for reasons that have nothing to do with this code.
"""
import json
import urllib.error

import pytest

from canari import publish_check as pc


def payload(*versions, latest=None):
    out = []
    for i, v in enumerate(versions):
        out.append({
            "server": {"name": "io.github.demo/srv", "version": v},
            "_meta": {"io.modelcontextprotocol.registry/official": {
                "status": "active",
                "publishedAt": "2026-11-19T16:09:%02d.000000Z" % (i + 1),
                "isLatest": (v == latest) if latest else False,
            }},
        })
    return {"servers": out}


# ------------------------------------------------------------------ pure

def test_normalize_version_strips_single_v_prefix():
    assert pc.normalize_version("v0.80.0") == "0.80.0"
    assert pc.normalize_version("V0.80.0") == "0.80.0"
    assert pc.normalize_version(" 0.80.0 ") == "0.80.0"


def test_normalize_version_leaves_non_tags_alone():
    assert pc.normalize_version("version") == "version"
    assert pc.normalize_version("v") == "v"
    assert pc.normalize_version("") == ""


def test_parse_versions_reads_version_status_and_latest():
    rows = pc.parse_versions(payload("0.79.6", "0.80.0", latest="0.80.0"))
    assert [r["version"] for r in rows] == ["0.79.6", "0.80.0"]
    assert rows[1]["status"] == "active"
    assert rows[1]["is_latest"] is True
    assert rows[0]["is_latest"] is False
    assert rows[0]["published_at"].startswith("2026-11-19T16:09:")


def test_parse_versions_tolerates_missing_meta():
    rows = pc.parse_versions({"servers": [{"server": {"version": "1.0.0"}}]})
    assert rows == [{"version": "1.0.0", "status": None,
                     "published_at": None, "is_latest": False}]


def test_parse_versions_empty_payload():
    assert pc.parse_versions({}) == []
    assert pc.parse_versions(None) == []


def test_find_version_is_exact_not_prefix():
    rows = pc.parse_versions(payload("0.80.0", "0.80.0-rc1"))
    assert pc.find_version(rows, "0.80.0")["version"] == "0.80.0"
    assert pc.find_version(rows, "0.80") is None
    assert pc.find_version(rows, "0.80.0-rc") is None


def test_versions_url_encodes_the_slash():
    url = pc.versions_url("io.github.demo/srv")
    assert url.endswith("/v0.1/servers/io.github.demo%2Fsrv/versions")


# --------------------------------------------------------------- check()

def test_check_finds_version_on_first_attempt():
    calls = []

    def fetcher(name):
        calls.append(name)
        return payload("0.79.6", "0.80.0", latest="0.80.0")

    hit, rows, err = pc.check("io.github.demo/srv", "v0.80.0", retries=3,
                              fetcher=fetcher, sleep=lambda s: None)
    assert hit["version"] == "0.80.0"
    assert hit["is_latest"] is True
    assert err is None
    assert len(calls) == 1
    assert len(rows) == 2


def test_check_retries_then_succeeds():
    seq = [payload("0.79.6"), payload("0.79.6"), payload("0.79.6", "0.80.0")]
    sleeps = []

    def fetcher(name):
        return seq.pop(0)

    hit, _, err = pc.check("io.github.demo/srv", "0.80.0", retries=3,
                           fetcher=fetcher, sleep=sleeps.append)
    assert hit is not None and hit["version"] == "0.80.0"
    assert err is None
    assert len(sleeps) == 2  # slept between attempts, not after the hit


def test_check_gives_up_and_returns_last_read():
    def fetcher(name):
        return payload("0.79.6")

    hit, rows, err = pc.check("io.github.demo/srv", "0.80.0", retries=2,
                              fetcher=fetcher, sleep=lambda s: None)
    assert hit is None
    assert [r["version"] for r in rows] == ["0.79.6"]
    assert err is None


def test_check_retries_through_http_error():
    state = {"n": 0}

    def fetcher(name):
        state["n"] += 1
        if state["n"] == 1:
            raise urllib.error.HTTPError(name, 503, "busy", {}, None)
        return payload("0.80.0")

    hit, _, err = pc.check("io.github.demo/srv", "0.80.0", retries=3,
                           fetcher=fetcher, sleep=lambda s: None)
    assert hit["version"] == "0.80.0"
    assert err is None


def test_check_never_raises_on_unexpected_error():
    def fetcher(name):
        raise ValueError("boom")

    hit, rows, err = pc.check("io.github.demo/srv", "0.80.0", retries=1,
                              fetcher=fetcher, sleep=lambda s: None)
    assert hit is None
    assert rows == []
    assert "boom" in err


# ---------------------------------------------------------------- main()

def test_main_exit_zero_and_reports_published_at(capsys):
    rc = pc.main(["io.github.demo/srv", "v0.80.0"],
                 fetcher=lambda n: payload("0.80.0", latest="0.80.0"))
    out = capsys.readouterr().out
    assert rc == 0
    assert out.startswith("OK  io.github.demo/srv 0.80.0")
    assert "publishedAt=2026-11-19T16:09:01.000000Z" in out
    assert "(latest)" in out


def test_main_exit_one_when_absent(capsys):
    rc = pc.main(["io.github.demo/srv", "0.81.0", "--retries", "1"],
                 fetcher=lambda n: payload("0.80.0", latest="0.80.0"))
    err = capsys.readouterr().err
    assert rc == 1
    assert "not found" in err
    assert "latest 0.80.0" in err
    assert "server.json" in err  # the hint names the actual cause


def test_main_exit_two_when_registry_unreadable(capsys):
    def fetcher(name):
        raise ValueError("dns")

    rc = pc.main(["io.github.demo/srv", "0.80.0", "--retries", "1"], fetcher=fetcher)
    err = capsys.readouterr().err
    assert rc == 2
    assert "registry unreadable" in err


def test_main_json_mode_is_parseable(capsys):
    rc = pc.main(["io.github.demo/srv", "0.80.0", "--json"],
                 fetcher=lambda n: payload("0.80.0", latest="0.80.0"))
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert doc["ok"] is True
    assert doc["version"] == "0.80.0"
    assert doc["record"]["version"] == "0.80.0"
    assert doc["versions_seen"] == 1


def test_main_rejects_names_without_a_slash(capsys):
    rc = pc.main(["openradar", "0.80.0"], fetcher=lambda n: payload("0.80.0"))
    assert rc == 2
    assert "io.github" in capsys.readouterr().err


def test_main_rejects_empty_version(capsys):
    rc = pc.main(["io.github.demo/srv", "   "], fetcher=lambda n: payload("0.80.0"))
    assert rc == 2
    assert "version is empty" in capsys.readouterr().err
