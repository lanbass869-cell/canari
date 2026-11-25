import io
import json

from canari import npm_enum


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Opener:
    def __init__(self, payload):
        self.payload = payload

    def open(self, req, timeout=0):
        return _Resp(json.dumps(self.payload).encode("utf-8"))


def test_version_comes_from_the_list_and_commit_is_captured(monkeypatch):
    payload = {"plugins": [{"name": "p", "author": "a", "versions": [
        {"version": "1.0.0", "publishTimestamp": 10, "source": {"commit": "a" * 40}},
        {"version": "2.0.0", "publishTimestamp": 20, "source": {"commit": "b" * 40}},
    ]}]}
    monkeypatch.setattr(npm_enum, "_opener", lambda: _Opener(payload))
    out = npm_enum.dsh_enumerate(limit=5, with_security=False)
    assert len(out) == 1
    assert out[0]["version"] == "2.0.0"
    assert out[0]["source_commit"] == "b" * 40


def test_a_missing_commit_stays_empty(monkeypatch):
    payload = {"plugins": [{"name": "q", "author": "a", "versions": [{"version": "0.1.0"}]}]}
    monkeypatch.setattr(npm_enum, "_opener", lambda: _Opener(payload))
    out = npm_enum.dsh_enumerate(limit=5, with_security=False)
    assert out[0]["version"] == "0.1.0"
    assert out[0]["source_commit"] == ""
