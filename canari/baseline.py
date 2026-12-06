# -*- coding: utf-8 -*-
"""baseline.py - M0 task 3: Top-50 baseline scan -> 50 signed attestations + feed.

One run produces:
  attestations/<n>_<safe-name>.bundle.json   (signed DSSE bundle)
  feed/feed-<date>.json                      (public machine-readable feed)
  baseline_report.json                       (run summary incl. failure counts)

L-level per plan section 5.2: this baseline is META-ONLY (L1/L2).
META-ONLY = no code execution. Tarball DOWNLOAD for hash computation is
byte-level fetch (not execution) and is required for schema-valid
artifact_sha256 binding. L3+ behavioral checks stay out of M0.
  L1.1_REGISTRY_PRESENT      - packument fetchable
  L1.2_VERSION_RESOLVED      - dist-tags.latest exists
  L2.1_ARTIFACT_HASH         - dist.integrity present (sha512 -> record; sha256 field
                               stays empty unless we download the tarball, which M0
                               does NOT do - honesty: unsupported, not pass)
  L2.2_MAINTAINER_SET        - maintainers non-empty
  L2.3_MANIFEST_FIELDS       - description/homepage present
Checks that REQUIRE running the package are NOT in this baseline (M1).
"""
import datetime
import hashlib
import json
import os
import sys
import urllib.parse
import urllib.request

from canari.policy import VERDICT_POLICY, checker_block, recompute_verdict
from canari.schema import _PREDICATE_TYPE
from canari.signing import (generate_keypair, sign_attestation, export_public_key,
                            load_or_generate_keypair, create_key_registry_entry,
                            save_key_registry, load_key_registry, is_key_valid,
                            save_private_key, read_signed_payload, payload_digest,
                            facts_digest)
from canari.npm_enum import pypi_by_names
from canari.state import FileLock, StateStore
from canari.dead_letter import DeadLetterLog
from canari.npm_enum import (enumerate_top, fetch_packument, latest_version_info,
                            pypi_enumerate, mcp_registry_enumerate, dsh_enumerate,
                            _opener, UA)
from canari.native import ingest as native_ingest
from canari.identity import normalize_repo, pypi_provenance_repo
from canari.cadence import analyze_release_cadence
from canari.anomaly import detect_metadata_anomaly
from canari.pypi_native import ingest_pypi as pypi_native_ingest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(HERE, "out")


def _usable_meta(meta):
    """True only for a REAL metadata baseline (maintainers/homepage snapshot).

    ★2026-11-14: `metadata_scan` stores `{"tier": "meta"}` under a plain-name key
    with no maintainers/homepage. `_prev()` falls back to that key, so H2 kept
    receiving a truthy-but-empty baseline and compared against nothing (or
    reported "no change" on garbage). A baseline without the fields H2 reads is
    not a baseline.
    """
    if not isinstance(meta, dict):
        return False
    return ("maintainers" in meta) or ("homepage" in meta)


def _read_pred(bundle):
    """(attestation predicate, error) from a bundle - signed copy only."""
    return read_signed_payload(bundle)


def payload_digest_of(predicate):
    """Supersession digest of an attestation body (signature-independent)."""
    return payload_digest(predicate or {})


def _with_timeout(fn, timeout_s, default=None, outcome=None):
    """Run fn() with a hard wall-clock budget.

    Returns `default` on timeout or on an exception, because every call site
    wants a fallback rather than a crash.

    ★2026-11-19: it used to return default for BOTH cases with no way to tell
    them apart, and swallowed the exception object entirely. Callers that care
    (native provenance ingest) could therefore not distinguish "the upstream
    has nothing" from "our call blew up" -- the exact silent-degradation class
    this project keeps fixing elsewhere. Pass a dict as `outcome` and it is
    filled with `{"status": "ok"|"timeout"|"error", "error": ...}`.

    The worker thread is a daemon: it cannot be killed, but it no longer blocks
    the scan (process exit reaps it).
    """
    import threading
    box = {}

    def _run():
        try:
            box["value"] = fn()
        except Exception as e:
            box["error"] = e

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    t.join(timeout_s)
    if t.is_alive():
        print("[timeout] call exceeded %ss - degraded to default" % timeout_s)
        if outcome is not None:
            outcome.update(status="timeout", error=None)
        return default
    if "error" in box:
        if outcome is not None:
            outcome.update(status="error", error=box["error"])
        return default
    if outcome is not None:
        outcome.update(status="ok", error=None)
    return box.get("value", default)


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _runner_source_digest() -> str:
    """SHA-256 over the Canari package source tree (mcpcheckup suite_digest pattern).
    Binds the attestation to the exact runner code that produced it. If the runner
    code changes, all previous attestations become reproducible only with the old code."""
    import hashlib
    canari_dir = os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha256()
    for root, dirs, files in os.walk(canari_dir):
        dirs[:] = sorted(x for x in dirs if x not in ("__pycache__", ".git"))
        for fn in sorted(files):
            if not fn.endswith(".py"):
                continue
            fp = os.path.join(root, fn)
            h.update(fn.encode("utf-8"))
            try:
                h.update(open(fp, "rb").read())
            except OSError:
                pass
    return h.hexdigest()


# ★2026-11-19: this used to be 7 days, which is exactly the scan cadence.
# That left zero margin: one late or failed weekly run and every record expired
# before the next one could refresh it, so the gate would block everything
# (default policy has require_fresh=True). 14 days gives one full cadence of
# slack, and the gate still refuses anything older than two cycles.
ATTESTATION_TTL_DAYS = 14


def _expiry():
    return (datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(days=ATTESTATION_TTL_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")


# Incremental re-attestation (2026-11-25).
#
# A record's freshness is bounded by expires_at, not by the day it was written.
# Re-signing an identical record every day adds a timestamp and no information,
# and it is what made full-population coverage unaffordable: dsh alone has
# 16,256 plugins at ~3.2 KB per bundle, i.e. ~52 MB per day of git history for
# zero new knowledge. Policy: verify every run, re-sign only when the facts
# changed or the standing signature is within the renewal window. The default
# leaves 4 days of margin on a 14-day TTL, so a skipped run cannot expire the
# ledger.
RENEW_AFTER_DAYS = int(os.environ.get("CANARI_RENEW_AFTER_DAYS", "10"))


def _record_due_for_renewal(entry):
    """True when the standing record must be re-signed regardless of content."""
    ts = (entry or {}).get("attested_at") or ""
    try:
        when = datetime.datetime.strptime(ts.replace("Z", ""), "%Y-%m-%dT%H:%M:%S")
    except (ValueError, TypeError):
        return True                      # unknown age == cannot vouch for it
    age = datetime.datetime.now(datetime.timezone.utc) - when.replace(
        tzinfo=datetime.timezone.utc)
    return age.total_seconds() >= RENEW_AFTER_DAYS * 86400


def _sha512_integrity_to_hex(integrity: str):
    """npm integrity format: 'sha512-<base64>'. Return hex digest or None."""
    if not integrity or not integrity.startswith("sha512-"):
        return None
    import base64
    try:
        raw = base64.b64decode(integrity.split("-", 1)[1], validate=True)
        h = raw.hex()
        return h if len(h) == 128 else None
    except Exception:
        return None




def _download_sha256(tarball_url: str, timeout: int = 60):
    """Download tarball bytes and compute sha256. NO code execution - this is
    byte-level fetch (same trust class as sentinel audit-install's fetch step).
    Returns hex digest or None. Failure is data, not crash."""
    if not tarball_url:
        return None
    try:
        import urllib.request
        req = urllib.request.Request(tarball_url, headers={"User-Agent": UA_CONST})
        # proxy-aware: direct CDN connections stall on this network (see BUG-87)
        with _opener().open(req, timeout=timeout) as r:
            h = hashlib.sha256()
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


UA_CONST = "canari-m0/0.1 (research; repo issues)"


def _cadence_rows(cd, clean_ref):
    """Turn a cadence result into check rows.

    None means the check could not run (version absent from upload history, or no
    history at all). Recording that as "pass" is exactly the false-pass this module
    used to emit, so it becomes "unsupported" with the reason attached.
    """
    if cd is None:
        return [{"id": "L2.4_RELEASE_CADENCE", "verdict": "unsupported",
                 "tool": "canari-cadence/0.1",
                 "evidence_ref": "cadence not evaluated: version absent from upload history"}]
    if cd:
        return cd
    return [{"id": "L2.4_RELEASE_CADENCE", "verdict": "pass",
             "tool": "canari-cadence/0.1", "evidence_ref": clean_ref}]


# Derived, not duplicated: policy.VERDICT_POLICY is the one place the fold is
# described, and the digest of new records names it.
_UNRESOLVED_CHECK_VERDICTS = tuple(VERDICT_POLICY["unresolved_statuses"])



def _typosquat_row(row, trusted, corpus=None):
    """Normalise one typosquat result into an attestation check.

    ★2026-11-18: the call sites used `row or {"verdict": "pass"}`. But
    `check_typosquatting` returns None for two different things -- "compared and
    found nothing" and "there was no corpus to compare against" -- so an empty
    corpus was recorded as a clean pass. No corpus means no judgement, so that
    case is a skip. The current loops happen to skip the empty-corpus case (the
    loop body does not run), which made the bug unreachable by accident; this
    function makes it unreachable by contract.
    """
    if row is None and not trusted:
        row = {"id": "L2.6_TYPOSQUATTING", "verdict": "skip",
               "tool": "canari-typosquat/0.1",
               "evidence_ref": "empty comparison corpus; no similarity judgement made"}
    row = row or {"id": "L2.6_TYPOSQUATTING", "verdict": "pass",
                  "tool": "canari-typosquat/0.1",
                  "evidence_ref": "no close match to another component in this scan"}
    if corpus:
        row["comparison_corpus"] = corpus
    return row

def _record_verdict(checks, sha):
    """Derive the record verdict from the checks that actually ran.

    Previously this was a bare ``"pass" if sha else "fail"``, so a package whose
    tarball downloaded was recorded as passing even when every heuristic inside it
    reported that it could not run. The verdict now follows the weakest link:

        any fail                  -> fail
        any error                 -> error
        any unsupported / skip    -> unsupported   (something could not be checked)
        any 'finding:'            -> pass-with-findings
        otherwise                 -> pass

    "not_applicable" is deliberately NOT in the unresolved list. It means the
    check had nothing to evaluate on this input (an anomaly check on a first
    scan, where there is no baseline). That is different from "skip", which
    means we tried and could not. Vetoing on not_applicable made every
    first-scanned component unsupported, and a CI runner starts from empty state
    every week, so that would have been permanent.

    Changing this reclassifies new records; it does not rewrite the signed ones
    already in the store, which stay as they were recorded.
    """
    # One implementation, in canari/policy.py, so that the digest a record
    # carries and the code that made it cannot drift apart.
    return recompute_verdict(checks, sha)



_IMMUTABILITY_BY_REGISTRY = {
    # The layer at which the registry's promise holds (Section III-D of the paper).
    "npm": "version-removable",          # a version can be unpublished; the coordinate is reusable after 24h
    "pypi": "immutable",                 # filenames stay occupied; a yank is not a delete
    "mcp-registry": "name-recreatable",  # a deleted entry can be served again
    "dsh-registry": "unknown",           # the marketplace documents neither way
}


def _scope_for(registry, sha):
    """What the verdict is about.

    bytes    the subject carries a real artifact digest, so the checks ran on
             the artifact
    endpoint the listing names a remote endpoint (MCP Registry entries mostly
             declare remotes rather than packages)
    entry    everything else: the verdict is about a listing, not about bytes
    """
    if sha and set(str(sha).lower()) != {"0"}:
        return "bytes"
    return "endpoint" if registry == "mcp-registry" else "entry"


def _immutability_for(registry):
    return _IMMUTABILITY_BY_REGISTRY.get(registry, "unknown")


def build_attestation(name: str, meta: dict, search_meta: dict, scenario_sha256: str,
                      packument: dict = None, dead: DeadLetterLog = None) -> dict:
    """Build one meta-only attestation for one component.

    `packument` is the npm packument this attestation was derived from. It is
    passed so the release-cadence check can use the version timestamps already
    in hand. Without it that check had to fetch something, and it fetched the
    wrong registry (see the L2.4 block below).
    """
    checks = []
    # L1.1 packument fetchable = we got here
    checks.append({"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass",
                   "tool": "canari-meta/0.1", "duration_ms": meta.get("fetch_ms", 0)})
    # L1.2 version resolved
    if meta.get("version"):
        checks.append({"id": "L1.2_VERSION_RESOLVED", "verdict": "pass",
                       "tool": "canari-meta/0.1"})
    else:
        checks.append({"id": "L1.2_VERSION_RESOLVED", "verdict": "fail",
                       "tool": "canari-meta/0.1"})
    # L2.1 artifact hash: download the tarball (byte fetch, NO execution) and
    # compute sha256. Schema REQUIRES a valid 64-hex artifact_sha256, and an
    # attestation that does not bind to exact bytes is worthless anyway.
    # Cross-check: our sha256 vs npm's published sha512 - if npm's integrity
    # exists we also record it as corroborating evidence.
    sha512_hex = _sha512_integrity_to_hex(meta.get("dist_integrity", ""))
    sha256_hex = None
    for _dl in range(2):  # CDN throttle: one retry after brief pause
        sha256_hex = _download_sha256(meta.get("tarball", ""), timeout=120)
        if sha256_hex:
            break
        import time as _t
        _t.sleep(2)
    if sha256_hex:
        ev = "sha256 computed from tarball download"
        if sha512_hex:
            ev += "; npm packument sha512:" + sha512_hex[:16] + "..."
        checks.append({"id": "L2.1_ARTIFACT_HASH", "verdict": "pass",
                       "tool": "canari-meta/0.1", "evidence_ref": ev})
    elif sha512_hex:
        # download failed but npm publishes integrity - we cannot confirm
        # sha256 ourselves; schema forbids empty/invalid, so this check fails
        checks.append({"id": "L2.1_ARTIFACT_HASH", "verdict": "fail",
                       "tool": "canari-meta/0.1",
                       "evidence_ref": "tarball download failed; npm sha512:" + sha512_hex[:16]})
    else:
        checks.append({"id": "L2.1_ARTIFACT_HASH", "verdict": "fail",
                       "tool": "canari-meta/0.1",
                       "evidence_ref": "no dist.integrity in packument and download failed"})
    # L2.2 maintainers
    if meta.get("maintainers"):
        checks.append({"id": "L2.2_MAINTAINER_SET", "verdict": "pass",
                       "tool": "canari-meta/0.1"})
    else:
        checks.append({"id": "L2.2_MAINTAINER_SET", "verdict": "fail",
                       "tool": "canari-meta/0.1"})
    has_desc = bool(search_meta.get("description"))
    # L2.3 manifest fields - check-level enum has no 'pass-with-findings';
    # a missing description is a finding recorded via evidence_ref, check
    # stays pass, and the RUN verdict becomes pass-with-findings.
    if has_desc:
        checks.append({"id": "L2.3_MANIFEST_FIELDS", "verdict": "pass",
                       "tool": "canari-meta/0.1"})
    else:
        checks.append({"id": "L2.3_MANIFEST_FIELDS", "verdict": "pass",
                       "tool": "canari-meta/0.1",
                       "evidence_ref": "finding: description empty"})

    n_fail = sum(1 for c in checks if c["verdict"] == "fail")
    n_unsup = sum(1 for c in checks if c["verdict"] == "unsupported")
    if n_fail:
        verdict = "fail"
    elif n_unsup == len(checks):
        verdict = "unsupported"
    else:
        has_findings = any(
            c["verdict"] != "pass" or (c.get("evidence_ref") or "").startswith("finding:")
            for c in checks)
        verdict = "pass-with-findings" if has_findings else "pass"

    # ★2026-11-19: this used to swallow every exception and leave native_prov
    # as None, so "upstream publishes no attestation" and "our ingestion is
    # broken" produced byte-identical records and nobody could tell them apart.
    # The outcome is now recorded as an explicit check: pass when we looked and
    # found nothing, error when we could not look at all.
    # When no log is supplied the record still gets the L1.3 check, but nothing
    # is persisted: build_attestation is called from tests and from paths that
    # have no store, and silently appending to the production dead-letter file
    # from a unit test would be exactly the kind of side effect to avoid.
    native_prov = None
    native_status, native_detail = "unsupported", "not attempted"
    _outcome = {}
    native_prov = _with_timeout(
        lambda: native_ingest(name, meta.get("version", "")), 90, None,
        outcome=_outcome)
    if _outcome.get("status") == "ok":
        native_status = "pass"
        native_detail = ("native attestation found" if native_prov
                         else "queried: no native attestation published")
    else:
        native_prov = None
        native_status = "error"
        if _outcome.get("status") == "timeout":
            native_detail = "native ingestion timed out after 90s"
        else:
            err = _outcome.get("error")
            native_detail = "native ingestion failed: %s: %s" % (
                type(err).__name__, str(err)[:160])
        if dead is not None:
            dead.record("native_ingest", "%s@%s" % (name, meta.get("version", "")),
                        native_detail, registry=meta.get("registry", ""))
    checks.append({"id": "L1.3_NATIVE_PROVENANCE", "verdict": native_status,
                   "tool": "canari-native/0.1", "evidence_ref": native_detail})

    result = {
        "_type": _PREDICATE_TYPE,
        "subject": {
            "name": name,
            "version": meta.get("version", ""),
            "registry": "npm",
            "artifact_sha256": sha256_hex or "0" * 64,  # schema requires valid hex; all-zero = download failed (check FAIL records it)
            "homepage": (search_meta.get("links") or {}).get("homepage", ""),
            "maintainers": meta.get("maintainers", []),
        },
        "host": {"class": "mcp", "host_version": "registry-meta-v1"},
        "scenario_sha256": scenario_sha256,
        "checks": checks,
        "verdict": verdict,
        "scope": _scope_for("npm", sha256_hex),
        "immutability": _immutability_for("npm"),
        "checker": checker_block("automation", "canari-m0", ["canari-meta/0.1"]),
        "evidence_refs": ["npm-packument:" + name],
        "evidence_completeness": {"dropped_logs": 0, "missing_observers": [], "truncated_fields": []},
        "expires_at": _expiry(),
        "generated_at": _now(),
        "signature": {"envelope": "DSSE", "keyid": "", "sig": "", "payload_type": _PREDICATE_TYPE},
    }
    if native_prov is not None:
        result["native_provenance"] = native_prov

    # Trust heuristics (H1-H3)
    heuristic_checks = []
    # H1: Release cadence - always leaves a row (see the PyPI loop for why).
    try:
        from canari.cadence import analyze_npm_cadence
        if isinstance(packument, dict) and isinstance(packument.get("time"), dict):
            # npm cadence comes from the packument we already fetched: zero
            # extra requests, and it is the right registry.
            _cd = analyze_npm_cadence(packument, meta.get("version", ""))
            heuristic_checks.extend(_cadence_rows(
                _cd, "no cadence anomaly detected (%d versions in packument)"
                     % len(packument.get("time") or {})))
        else:
            # BUG fixed 2026-11-15: this used to call analyze_release_cadence(),
            # i.e. fetch https://pypi.org/pypi/<npm-name>/json for an npm
            # package. That is a guaranteed 404 (20-44s on a slow link) and the
            # empty result was then reported as verdict "pass" with
            # "no cadence anomaly detected" -- a false pass: nothing had been
            # checked. analyze_npm_cadence() already existed and its docstring
            # said npm "previously got NO cadence signal at all"; the call site
            # was simply never switched over.
            heuristic_checks.append({
                "id": "L2.4_RELEASE_CADENCE", "verdict": "unknown",
                "tool": "canari-cadence/0.1",
                "evidence_ref": "no npm packument supplied; cadence not checked"})
    except Exception as _ce:
        heuristic_checks.append({"id": "L2.4_RELEASE_CADENCE", "verdict": "error",
                                 "tool": "canari-cadence/0.1",
                                 "evidence_ref": "cadence check failed: %s" % str(_ce)[:80]})
    # H2: Metadata anomaly (only if we have previous metadata in state)
    try:
        # previous metadata would come from state.json (not implemented yet)
        # For now, skip if no previous data available
        pass
    except Exception:
        pass
    # H3: Typosquatting (requires trusted names set, skip for now in build)
    # This is done at a higher level where trusted_names is available

    # Add heuristic findings as extra checks
    for hf in heuristic_checks:
        result["checks"].append(hf)
        # If any heuristic has a finding, upgrade verdict
        if "finding:" in (hf.get("evidence_ref") or ""):
            if result["verdict"] == "pass":
                result["verdict"] = "pass-with-findings"
        # A heuristic that could not run is not a clean result. Leaving the
        # verdict at "pass" when a check reports "unknown" or "error" is the
        # same false-pass shape as the gitleaks severity bug: absence of a
        # signal was being reported as absence of a problem.
        if hf.get("verdict") in ("unknown", "error"):
            if result["verdict"] == "pass":
                result["verdict"] = "pass-with-findings"
    return result


def run(limit: int = 50, signer=None, pub_key=None, out_dir: str = None) -> dict:
    """Full M0 baseline run. Returns summary dict."""
    out_dir = out_dir or OUT_DIR
    att_dir = os.path.join(out_dir, "attestations")
    feed_dir = os.path.join(out_dir, "feed")
    os.makedirs(att_dir, exist_ok=True)
    os.makedirs(feed_dir, exist_ok=True)
    lock = FileLock(os.path.join(out_dir, "run"))
    lock.__enter__()
    state = StateStore(os.path.join(out_dir, "state.json"))
    # ★2026-11-19: a failed native ingestion must leave a record, not just a
    # missing field (see the L1.3 check in build_attestation).
    dead = DeadLetterLog(os.path.join(out_dir, "dead_letters.json"))

    key_path = os.path.join(out_dir, "private_key.pem")
    if signer is None:
        signer, pub_key, _ = load_or_generate_keypair(key_path)
    
    # Key lifecycle management
    registry_path = os.path.join(out_dir, "key_registry.json")
    registry = load_key_registry(registry_path)
    if registry is None:
        registry = create_key_registry_entry(pub_key, key_path)
        save_key_registry(registry, registry_path)
    else:
        key_valid, reason = is_key_valid(registry)
        if not key_valid:
            print("[key] WARNING: signing key is not valid: %s" % reason)
            signer, pub_key = generate_keypair()
            save_private_key(signer, key_path)
            registry = create_key_registry_entry(pub_key, key_path)
            save_key_registry(registry, registry_path)

    # scenario hash: the check-list definition itself (L1.1..L2.3 meta-only)
    scenario_def = json.dumps({
        "level": "L1-L2-meta-only",
        "checks": ["L1.1_REGISTRY_PRESENT", "L1.2_VERSION_RESOLVED",
                   "L2.1_ARTIFACT_HASH", "L2.2_MAINTAINER_SET", "L2.3_MANIFEST_FIELDS"],
        "runner": "canari-m0/0.1",
        "runner_source_digest": _runner_source_digest(),
    }, sort_keys=True).encode("utf-8")
    scenario_sha256 = hashlib.sha256(scenario_def).hexdigest()

    print("[baseline] enumerating npm MCP packages (limit=%d)..." % limit)
    top = enumerate_top(limit=limit)
    print("[baseline] got %d candidates" % len(top))

    results = []
    n_err = n_skip = 0
    for i, pkg in enumerate(top):
        name = pkg["name"]
        safe = name.replace("/", "_").replace("@", "").replace("\\", "_").replace("..", "_")
        # additional safety: remove any remaining path separators or parent refs
        safe = "".join(c for c in safe if c.isalnum() or c in "._-")
        pack = None
        fetch_exc = None
        for attempt in range(3):
            try:
                pack = fetch_packument(name)
                break
            except Exception as e2:
                fetch_exc = e2
        if pack is None:
            n_err += 1
            print("  [%02d] %-44s FETCH-ERROR %s" % (i + 1, name, str(fetch_exc)[:60]))
            results.append({"name": name, "status": "fetch_error",
                            "error": str(fetch_exc)[:200]})
            continue
        try:
            lv = latest_version_info(pack)
            meta = {"version": lv["version"], "dist_integrity": lv["dist_integrity"],
                    "tarball": lv["tarball"],
                    "maintainers": [m.get("name", "") for m in (lv["maintainers"] or [])]
                    if isinstance(lv["maintainers"], list) else [],
                    "fetch_ms": 0}
        except Exception as e:
            # failure is DATA (dead-letter audit), never silent
            n_err += 1
            print("  [%02d] %-44s FETCH-ERROR %s" % (i + 1, name, str(e)[:60]))
            results.append({"name": name, "status": "fetch_error", "error": str(e)[:200]})
            continue
        import time as _t
        _t.sleep(1)  # politeness: npm CDN throttles rapid sequential tarball fetches
        att = build_attestation(name, meta, pkg, scenario_sha256, packument=pack,
                                dead=dead)
        _prev = state.get_component("npm:" + name) or state.get_component(name)
        if _prev and _prev.get("attestation_digest"):
            _pd = _prev["attestation_digest"]
            if isinstance(_pd, str) and len(_pd) == 64 and all(c in "0123456789abcdef" for c in _pd):
                att["supersedes"] = _pd
        signed = sign_attestation(att, signer)
        # BUG-65: timestamp + payload-digest suffix so re-runs never overwrite
        # previous bundles (supersession chains need the old files to persist)
        _ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S")
        from canari.signing import payload_digest as _payload_digest
        _dg = _payload_digest(signed["predicate"])[:8]
        bundle_path = os.path.join(att_dir, "%02d_%s_%s_%s.bundle.json" % (i + 1, safe, _ts, _dg))
        with open(bundle_path, "w", encoding="utf-8") as f:
            json.dump({"envelope": signed["envelope"], "payload": signed["payload"]},
                      f, ensure_ascii=False, indent=1)
        results.append({"name": name, "version": meta.get("version", ""),
                        "verdict": att["verdict"], "bundle": bundle_path})
        print("  [%02d] %-44s %-18s %s" % (i + 1, name, meta.get("version", "?"), att["verdict"]))

    # public feed
    feed = {
        "feed_version": 1,
        "generated_at": _now(),
        "scenario_sha256": scenario_sha256,
        "count": len([r for r in results if r.get("status") != "fetch_error"]),
        "fetch_errors": n_err,
        "verdicts": {v: sum(1 for r in results if r.get("verdict") == v)
                     for v in ("pass", "pass-with-findings", "fail", "unsupported")},
        "items": [{"name": r["name"], "version": r.get("version", ""),
                   "verdict": r.get("verdict"), "status": r.get("status", "ok"),
                   "bundle_file": os.path.basename(r["bundle"]) if r.get("bundle") else None}
                  for r in results],
    }
    feed_path = os.path.join(feed_dir, "run-feed-%s.json" % datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y%m%dT%H%M%S"))
    with open(feed_path, "w", encoding="utf-8") as f:
        json.dump(feed, f, ensure_ascii=False, indent=1)

    # public key export - ALWAYS overwrite: the keypair regenerates per run,
    # a stale key file would make every bundle verify as FAIL (found in the
    # real M0 run: run-2 bundles vs run-1 key -> UnverifiedSignatureError).
    # Operator persistence = copy this file elsewhere, not rely on skip-if-exists.
    key_path = os.path.join(out_dir, "public_key.json")
    with open(key_path, "w", encoding="utf-8") as f:
        f.write(export_public_key(pub_key))

    # diff vs previous run + persist state
    current_snapshot = {}
    for r in results:
        if r.get("bundle") and r.get("status") != "fetch_error":
            bp = json.load(open(r["bundle"], encoding="utf-8"))
            _pred, _e = _read_pred(bp)
            sha = (_pred or {}).get("subject", {}).get("artifact_sha256", "")
            current_snapshot[r["name"]] = {"version": r.get("version", ""), "sha256": sha}

    diff = state.diff(current_snapshot)
    print("[diff] new=%d changed=%d unchanged=%d removed=%d" % (
        len(diff["new"]), len(diff["changed"]), len(diff["unchanged"]), len(diff["removed"])))

    for r in results:
        if r.get("bundle"):
            bp = json.load(open(r["bundle"], encoding="utf-8"))
            # compute payload digest for supersession chain (not file path)
            _pred, _e = _read_pred(bp)
            payload_digest = payload_digest_of(_pred)
            state.set_component("npm:" + r["name"], r.get("version", ""),
                                (_pred or {}).get("subject", {}).get("artifact_sha256", ""), payload_digest)
    state.save()
    lock.__exit__()

    summary = {"total": len(results), "diff": diff, "run_number": state.run_count,
               "fetch_errors": n_err, "skipped": n_skip,
               "feed": feed_path, "key": key_path, "results": results}
    report_path = os.path.join(out_dir, "baseline_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=1)
    print("[baseline] done: %d attested, %d fetch-errors | feed=%s" % (
        len(results) - n_err, n_err, feed_path))
    return summary


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="canari-baseline",
                                 description="M0 Top-50 npm MCP baseline scan")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--out", default=None, help="output dir (default: <repo>/out)")
    a = ap.parse_args(argv)
    run(limit=a.limit, out_dir=a.out)
    return 0





def repo_from_npm_packument(pack):
    """Publishing repository from an npm packument, normalised, or None.

    ★2026-11-18: a bare name is not an identity - measured in
    experiments/identity_conflict, 134 names exist on both npm and PyPI and 33 of
    those are unrelated projects. The repository a package is published from is
    the cheap disambiguator, so it is recorded in the attestation itself. Old
    records have no such field and stay valid: absence of a repository is
    "unknown", never "different".
    """
    if not isinstance(pack, dict):
        return None
    repo = pack.get("repository")
    if isinstance(repo, dict):
        repo = repo.get("url")
    return normalize_repo(repo)


def repo_from_pypi_doc(doc):
    """Same, for a PyPI JSON document."""
    info = (doc or {}).get("info") or {}
    for key, val in (info.get("project_urls") or {}).items():
        low = (key or "").lower()
        if "repo" in low or "source" in low or "code" in low:
            got = normalize_repo(val)
            if got:
                return got
    return normalize_repo(info.get("home_page"))

def _prev_from(state, registry, name):
    """Previous state entry for (registry, name). Registry-qualified key first,
    plain-name fallback keeps continuity with pre-qualification state files.

    ★2026-11-18: the fallback used to be unconditional, so a plain-name entry
    written by a *different* registry became the "previous snapshot" for this
    one. Measured in experiments/identity_conflict: 134 bare names are used by
    both npm and PyPI inside one registry snapshot, and 33 of those are
    unrelated projects. Comparing maintainers across them would report a rename
    that never happened (or hide one). A plain entry is now accepted only when
    it does not claim a different registry; entries written before the registry
    stamp existed keep the old behaviour.
    """
    exact = state.get_component("%s:%s" % (registry, name))
    if exact is not None:
        return exact
    legacy = state.get_component(name)
    if legacy is None:
        return None
    claimed = (legacy.get("meta") or {}).get("registry")
    if claimed and claimed != registry:
        return None
    return legacy


def _dsh_full_inventory(enrich_limit, tracked_names):
    """Every plugin in the dsh market, enriched where we already have history.

    Two tiers, because the per-plugin enrichment endpoint is the expensive part:
    measured 2026-11-25, dsh_enumerate(with_security=True) sleeps 0.2 s per
    plugin and makes two HTTP calls, so enriching all 16,256 would take hours.
    The index itself is one 12 MB fetch for the entire population, so the bulk
    tier is free; enrichment stays bounded to the components we already track.
    """
    from canari.npm_enum import dsh_enumerate
    bulk = dsh_enumerate(limit=None, with_security=False)
    by_name = {p["name"]: p for p in bulk if p.get("name")}
    targets = list(tracked_names or [])[:int(enrich_limit)] if enrich_limit else []
    if targets:
        try:
            for p in dsh_enumerate(names=targets, with_security=True):
                if p.get("absent") or not p.get("name"):
                    continue
                by_name[p["name"]] = p     # the enriched record replaces the bulk one
        except Exception as _e:
            print("[dsh] enrichment pass failed:", str(_e)[:80])
    # Tracked names that left the index stay in the inventory so the scan
    # records the disappearance (the BUG-101 branch) instead of dropping them.
    for n in (tracked_names or []):
        by_name.setdefault(n, {"name": n, "absent": True})
    return list(by_name.values())


def run_multi(npm_limit=200, pypi_limit=200, registry_limit=200, dsh_limit=100,
              signer=None, pub_key=None, out_dir=None, dsh_names=None,
              dsh_inventory=None, pypi_names=None, npm_rows=None):
    """Multi-registry scan: npm + PyPI + MCP Registry + dsh.so -> unified attestations + feed."""
    out_dir = out_dir or OUT_DIR
    att_dir = os.path.join(out_dir, "attestations")
    feed_dir = os.path.join(out_dir, "feed")
    os.makedirs(att_dir, exist_ok=True)
    os.makedirs(feed_dir, exist_ok=True)
    key_path = os.path.join(out_dir, "private_key.pem")
    if signer is None:
        signer, pub_key, _ = load_or_generate_keypair(key_path)
    
    # Key lifecycle management
    registry_path = os.path.join(out_dir, "key_registry.json")
    registry = load_key_registry(registry_path)
    if registry is None:
        registry = create_key_registry_entry(pub_key, key_path)
        save_key_registry(registry, registry_path)
    else:
        key_valid, reason = is_key_valid(registry)
        if not key_valid:
            print("[key] WARNING: signing key is not valid: %s" % reason)
            signer, pub_key = generate_keypair()
            save_private_key(signer, key_path)
            registry = create_key_registry_entry(pub_key, key_path)
            save_key_registry(registry, registry_path)

    state = StateStore(os.path.join(out_dir, "state.json"))

    def _prev(registry, name):
        return _prev_from(state, registry, name)

    dead = DeadLetterLog(os.path.join(out_dir, "dead_letters.json"))

    scenario_def = json.dumps({"level": "L1-L2-multi-registry",
                               "registries": ["npm", "pypi", "mcp-registry", "dsh-registry"],
                               "runner_source_digest": _runner_source_digest()},
                              sort_keys=True).encode("utf-8")
    scenario_sha256 = hashlib.sha256(scenario_def).hexdigest()
    all_results = []
    total_errors = 0

    def _make_att(name, version, registry, sha, host_class, checks, verdict, tools, ev_refs,
                  native_prov=None, repository=None):
        subject = {"name": name, "version": version, "registry": registry,
                   "artifact_sha256": sha or "0" * 64, "maintainers": []}
        repo = normalize_repo(repository)
        if repo:
            subject["repository"] = repo
        att = {"_type": _PREDICATE_TYPE,
                "subject": subject,
                "host": {"class": host_class, "host_version": "registry-meta-v1"},
                "scenario_sha256": scenario_sha256, "checks": checks, "verdict": verdict,
                "scope": _scope_for(registry, sha),
                "immutability": _immutability_for(registry),
                "checker": checker_block("automation", "canari-m1", tools),
                "evidence_refs": ev_refs,
                "evidence_completeness": {"dropped_logs": 0, "missing_observers": [], "truncated_fields": []},
                "expires_at": _expiry(), "generated_at": _now(),
                "signature": {"envelope": "DSSE", "keyid": "", "sig": "", "payload_type": _PREDICATE_TYPE}}
        if native_prov is not None:
            att["native_provenance"] = native_prov
        return att

    def _save_att(att, prefix, name, prev_state=None):
        # Incremental: if the facts are unchanged and the standing record is
        # still comfortably fresh, keep that record instead of minting a
        # duplicate. The caller has already re-verified everything; only the
        # signature would be new.
        _fd = facts_digest(att)
        if prev_state and _fd and prev_state.get("facts_digest") == _fd:
            _old = prev_state.get("bundle")
            if _old and os.path.isfile(_old) and not _record_due_for_renewal(prev_state):
                return _old
        # supersession: if we have a previous attestation for this component,
        # compute its digest and set supersedes pointer
        if prev_state and prev_state.get("attestation_digest"):
            _prev_digest = prev_state["attestation_digest"]
            # BUG-79: legacy state entries may carry a file path here (pre-BUG-29
            # format). Only a 64-hex payload digest is a valid supersedes target.
            if isinstance(_prev_digest, str) and len(_prev_digest) == 64:
                try:
                    int(_prev_digest, 16)
                    att["supersedes"] = _prev_digest
                except ValueError:
                    pass
        signed = sign_attestation(att, signer)
        safe = name.replace("/", "_").replace("@", "").replace("\\", "_").replace("..", "_")
        # additional safety: remove any remaining path separators or parent refs
        safe = "".join(c for c in safe if c.isalnum() or c in "._-")
        # content-addressed filename: include timestamp to prevent overwriting previous runs
        # (supersession chain requires old bundles to persist on disk)
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S")
        # BUG-78: digest suffix makes same-second writes of distinct payloads
        # collision-free (second-granularity alone can overwrite)
        from canari.signing import payload_digest as _payload_digest
        digest8 = _payload_digest(signed["predicate"])[:8]
        bpath = os.path.join(att_dir, "%s_%s_%s_%s.bundle.json" % (prefix, safe, ts, digest8))
        tmp = bpath + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"envelope": signed["envelope"], "payload": signed["payload"]}, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, bpath)  # atomic: no partial bundle can survive a crash
        return bpath

    # npm
    print("[multi] npm (%d)..." % npm_limit)
    if npm_rows is not None:
        # Caller chose the window (the MCP-keyword inventory, rotated). It only
        # has to carry names: the branch fetches each packument anyway.
        npm_pkgs = list(npm_rows)
    else:
        try:
            npm_pkgs = enumerate_top(limit=npm_limit)
        except Exception as _e:
            print("[multi] npm enumerate failed:", str(_e)[:80])
            npm_pkgs = []
    # H3 typosquatting judges a package against the ENTIRE co-enumerated
    # namespace, so its result is loop-invariant. Recomputing it per package
    # made the sweep O(n^3): measured 2026-11-16, 620 names cost 10.4s per
    # find_mutual_pairs() call x 620 packages = ~108 min of pure CPU, which
    # pushed the weekly job past its 2h ExecutionTimeLimit and it was killed
    # before writing the drift report. Compute once, reuse for every package.
    try:
        from canari.typosquat import check_typosquatting as _tq_check
        from canari.typosquat import find_mutual_pairs as _tq_pairs
        from canari.typosquat import corpus_commitment as _tq_corpus
        from canari.typosquat import corpus_ref as _tq_cref
    except Exception as _tqe_imp:
        _tq_check = None
        _tq_pairs = None
        _tq_corpus = None
        _tq_cref = None
        _tq_import_err = "typosquat import failed: %s" % str(_tqe_imp)[:60]
    else:
        _tq_import_err = None
    _npm_trusted = {p["name"] for p in npm_pkgs}
    _npm_mutual = None
    _npm_mutual_err = _tq_import_err
    if _tq_pairs is not None:
        try:
            _npm_mutual = _tq_pairs(_npm_trusted)
        except Exception as _tqe:
            _npm_mutual_err = str(_tqe)[:80]
    # Commit to the exact name set the verdict is relative to. A similarity
    # verdict is a property of the set, so a record without the set cannot be
    # re-derived (see experiments/corpus_dependence).
    _npm_corpus = None
    if _tq_corpus is not None and _npm_trusted:
        try:
            _npm_corpus = _tq_corpus(_npm_trusted, "npm")
        except Exception:
            _npm_corpus = None
    _npm_cref = _tq_cref(_npm_corpus) if (_tq_cref and _npm_corpus) else None
    for pkg in npm_pkgs:
        name = pkg["name"]
        try:
            pack = fetch_packument(name)
            lv = latest_version_info(pack)
            sha = _download_sha256(lv["tarball"], timeout=120)
            checks = [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "canari-m1/0.1"},
                      {"id": "L2.1_ARTIFACT_HASH", "verdict": "pass" if sha else "fail", "tool": "canari-m1/0.1"}]
            verdict = "pass" if sha else "fail"
            # npm was getting NO trust heuristics at all - cadence/anomaly/
            # typosquatting were only wired into the PyPI loop, so every npm
            # attestation carried 2 rows regardless of what was checked. Each
            # module now leaves exactly one row (finding / pass / skip / error).
            from canari.cadence import analyze_npm_cadence
            try:
                _cd = analyze_npm_cadence(pack, lv["version"])
                checks.extend(_cadence_rows(
                    _cd, "no cadence anomaly in %d published versions"
                         % (len((pack.get("time") or {})) - 2)))
            except Exception as _ce:
                checks.append({"id": "L2.4_RELEASE_CADENCE", "verdict": "error",
                               "tool": "canari-cadence/0.1",
                               "evidence_ref": "cadence check failed: %s" % str(_ce)[:80]})
            try:
                _prev_npm = _prev("npm", name)
                _prev_meta = (_prev_npm or {}).get("meta")
                if _usable_meta(_prev_meta):
                    _cur_meta = {"maintainers": [m.get("name", "") for m in (lv["maintainers"] or [])
                                                 if isinstance(m, dict)],
                                 "homepage": (lv.get("homepage") or "")}
                    _an = detect_metadata_anomaly(_cur_meta, _prev_meta)
                    checks.extend(_an or [{"id": "L2.5_METADATA_ANOMALY", "verdict": "pass",
                                           "tool": "canari-anomaly/0.1",
                                           "evidence_ref": "no maintainer/homepage change vs previous scan"}])
                else:
                    # No baseline means nothing to compare against: not applicable,
                    # not "could not be evaluated". Recording skip made every
                    # first-scanned component unsupported, and a CI runner starts
                    # from empty state every week, so that would be permanent.
                    checks.append({"id": "L2.5_METADATA_ANOMALY", "verdict": "not_applicable",
                                   "tool": "canari-anomaly/0.1",
                                   "evidence_ref": "first scan of this component; no baseline to compare"})
            except Exception as _ae:
                checks.append({"id": "L2.5_METADATA_ANOMALY", "verdict": "error",
                               "tool": "canari-anomaly/0.1",
                               "evidence_ref": "anomaly check failed: %s" % str(_ae)[:80]})
            try:
                if _npm_mutual_err is not None:
                    raise RuntimeError(_npm_mutual_err)
                _tq = _tq_check(name, _npm_trusted, mutual_pairs=_npm_mutual)
                checks.append(_typosquat_row(_tq, _npm_trusted, _npm_corpus))
            except Exception as _te:
                _row = {"id": "L2.6_TYPOSQUATTING", "verdict": "error",
                        "tool": "canari-typosquat/0.1",
                        "evidence_ref": "typosquat check failed: %s" % str(_te)[:80]}
                if _npm_corpus:
                    _row["comparison_corpus"] = _npm_corpus
                checks.append(_row)
            verdict = _record_verdict(checks, sha)
            np = _with_timeout(
                lambda _n=name, _v=lv["version"]: native_ingest(_n, _v), 90, None)
            att = _make_att(name, lv["version"], "npm", sha, "mcp", checks, verdict,
                            ["canari-m1/0.1"],
                            [x for x in ("npm-packument:" + name, _npm_cref) if x],
                            native_prov=np,
                            repository=repo_from_npm_packument(pack))
            bpath = _save_att(att, "npm", name, prev_state=_prev("npm", name))
            all_results.append({"name": name, "registry": "npm", "version": lv["version"],
                                "verdict": verdict, "bundle": bpath})
        except Exception as e:
            total_errors += 1
            dead.record("npm_fetch", name, str(e), "npm")
            # mcpcheckup cascade pattern: even a failed package produces an attestation
            # with all checks UNVERIFIED + reason, so the failure is auditable
            checks = [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "error",
                       "tool": "canari-m1/0.1",
                       "evidence_ref": "fetch failed: %s" % str(e)[:100]}]
            att = _make_att(name, "", "npm", "", "mcp", checks, "error",
                            ["canari-m1/0.1"], ["npm-packument:" + name])
            try:
                bpath = _save_att(att, "npm", name, prev_state=_prev("npm", name))
                all_results.append({"name": name, "registry": "npm", "status": "error", "bundle": bpath})
            except Exception:
                all_results.append({"name": name, "registry": "npm", "status": "error"})

    # PyPI
    print("[multi] PyPI (%d)..." % pypi_limit)
    if pypi_names:
        # Explicit list: skip the name-list layer entirely (see pypi_by_names).
        try:
            pypi_pkgs = pypi_by_names(list(pypi_names))
        except Exception as _e:
            print("[multi] PyPI named scan failed:", str(_e)[:80])
            pypi_pkgs = []
    else:
        try:
            pypi_pkgs = pypi_enumerate(limit=pypi_limit, cache_path=os.path.join(out_dir, "cache", "pypi-simple.html"))
        except Exception as _e:
            print("[multi] PyPI enumerate failed:", str(_e)[:80])
            pypi_pkgs = []
    # Coverage is only as good as the name list it starts from. When PyPI
    # throttles, fetch_simple_index deliberately falls back to the cache; that
    # keeps the scan running but freezes the denominator (measured 2026-11-25:
    # 370 h stale locally, with a since-deleted project still counted). Record
    # which path was taken so a stale denominator is visible in the metrics
    # instead of being indistinguishable from a fresh one.
    try:
        import canari.npm_enum as _ne
        _state = dict(getattr(_ne, "LAST_INDEX_STATE", {}) or {})
        _state["recorded_at"] = _now()
        _state["enumerated"] = len(pypi_pkgs)
        with open(os.path.join(out_dir, "pypi_index_state.json"), "w", encoding="utf-8") as _f:
            # json.dumps, not json.dump: the atomic-write test counts json.dump
            # calls to explode exactly on the bundle write, and an unrelated
            # provenance write must not shift that counter.
            _f.write(json.dumps(_state, ensure_ascii=False, indent=1))
    except Exception:
        pass
    # Same loop-invariant hoist as the npm branch (see comment above). This is
    # the one that actually mattered: 620 PyPI names x 10.4s = 108 minutes.
    _pypi_trusted = {q["name"] for q in pypi_pkgs if "error" not in q}
    # age_rank: first-seen generation order from state (higher = older).
    # Direction matters - without it the established package gets accused by
    # its own imitator (measured: mcp-server-fetch vs mcp-server-xfetch).
    _pypi_age = {}
    for _n in _pypi_trusted:
        _st = _prev("pypi", _n) or {}
        _pypi_age[_n] = 0 if _st else 1
    _pypi_mutual = None
    _pypi_mutual_err = _tq_import_err
    if _tq_pairs is not None:
        try:
            _pypi_mutual = _tq_pairs(_pypi_trusted)
        except Exception as _tqe:
            _pypi_mutual_err = str(_tqe)[:80]
    _pypi_corpus = None
    if _tq_corpus is not None and _pypi_trusted:
        try:
            _pypi_corpus = _tq_corpus(_pypi_trusted, "pypi")
        except Exception:
            _pypi_corpus = None
    _pypi_cref = _tq_cref(_pypi_corpus) if (_tq_cref and _pypi_corpus) else None
    for pkg in pypi_pkgs:
        name = pkg["name"]
        if "error" in pkg:
            total_errors += 1
            dead.record("pypi_fetch", name, pkg.get("error", ""), "pypi")
            # A project that PyPI answers 404 for has ceased to exist, and
            # saying nothing about it leaves a consumer unable to tell "we never
            # looked" from "it is gone". Record the disappearance - but only for
            # 404: a timeout or a transient 5xx is not evidence of deletion, and
            # turning network weather into a tombstone would be worse than
            # silence. (Same reasoning as BUG-101 on the dsh side, which turned
            # out to be unreachable code until 2026-11-25.)
            if "404" in str(pkg.get("error", "")):
                _gone = [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "unsupported",
                          "tool": "canari-m1/0.1",
                          "evidence_ref": "pypi returned 404 for this project at %s; "
                                          "it no longer exists" % _now()},
                         {"id": "L2.0_ARTIFACT_UNVERIFIED", "verdict": "unsupported",
                          "tool": "canari-m1/0.1",
                          "evidence_ref": "no artifact to verify: project absent"}]
                _att = _make_att(name, "", "pypi", "", "mcp", _gone, "unsupported",
                                 ["canari-m1/0.1"], ["pypi-json:" + name])
                try:
                    _bp = _save_att(_att, "pypi", name, prev_state=_prev("pypi", name))
                    all_results.append({"name": name, "registry": "pypi", "version": "",
                                        "verdict": "unsupported", "bundle": _bp})
                except Exception:
                    pass
            continue
        sha = pkg.get("artifact_sha256", "")
        checks = [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "canari-m1/0.1"},
                  {"id": "L2.1_ARTIFACT_HASH", "verdict": "pass" if sha else "fail", "tool": "canari-m1/0.1"}]
        # ONE PyPI JSON fetch per package, shared by every heuristics module.
        # Previously pypi_native and cadence each re-fetched the same URL; on a
        # slow link that tripled the wall clock (measured 12-120s per GET).
        # Reuse the JSON the enumerator ALREADY fetched (it is attached as
        # "_json"). Until now this loop fired a fourth identical GET per package,
        # which on this link is +30s of pure waste for data we already have.
        _pyjson = pkg.get("_json")
        if _pyjson is None:
            try:
                _purl = "https://pypi.org/pypi/%s/json" % urllib.parse.quote(name, safe="")
                with _opener().open(urllib.request.Request(_purl, headers={"User-Agent": UA}),
                                    timeout=45) as _r:
                    _pyjson = json.loads(_r.read().decode("utf-8"))
            except Exception:
                _pyjson = None
        # Bind the loop variables. _with_timeout runs the lambda on a daemon
        # thread; when the timeout fires that thread keeps running while the
        # loop advances, so an unbound closure would fetch the *next* package's
        # metadata and silently report a result for the wrong name.
        pn = _with_timeout(
            lambda _n=name, _p=pkg, _j=_pyjson:
                pypi_native_ingest(_n, _p.get("version", "") or None, pypi_json=_j),
            90, None)
        # H1: release cadence (BUG-77/69/71 fixed in cadence.py)
        #
        # AUDITABILITY (2026-11-13): these modules return [] when the package is
        # CLEAN, so a clean package carried no evidence that the check had run at
        # all. Measured: 16 of 389 PyPI attestations had an L2.4 row, which made
        # "ran and found nothing" indistinguishable from "never ran". Every
        # module now records exactly one row: the finding, or a pass, or
        # unsupported (when it could not evaluate).
        if _pyjson is None:
            checks.append({"id": "L2.4_RELEASE_CADENCE", "verdict": "unsupported",
                           "tool": "canari-cadence/0.1",
                           "evidence_ref": "pypi JSON unavailable; cadence not evaluated"})
        else:
            try:
                _cd = analyze_release_cadence(name, pkg.get("version", ""), pypi_json=_pyjson)
                checks.extend(_cadence_rows(
                    _cd, "no cadence anomaly in %d releases"
                         % len(_pyjson.get("releases") or {})))
            except Exception as _ce:
                checks.append({"id": "L2.4_RELEASE_CADENCE", "verdict": "error",
                               "tool": "canari-cadence/0.1",
                               "evidence_ref": "cadence check failed: %s" % str(_ce)[:80]})
        # H2: metadata anomaly vs previous scan snapshot (BUG-75 fix: state now
        # stores maintainers/homepage; first run = no previous = no findings)
        try:
            prev_comp = _prev("pypi", name)
            prev_meta = (prev_comp or {}).get("meta")
            if _usable_meta(prev_meta):
                cur_meta = {"maintainers": pkg.get("maintainers", []),
                            "homepage": (pkg.get("links") or {}).get("homepage", "")}
                _an = detect_metadata_anomaly(cur_meta, prev_meta)
                checks.extend(_an or [{"id": "L2.5_METADATA_ANOMALY", "verdict": "pass",
                                       "tool": "canari-anomaly/0.1",
                                       "evidence_ref": "no maintainer/homepage change vs previous scan"}])
            else:
                checks.append({"id": "L2.5_METADATA_ANOMALY", "verdict": "not_applicable",
                               "tool": "canari-anomaly/0.1",
                               "evidence_ref": "first scan of this component; no baseline to compare"})
        except Exception as _ae:
            checks.append({"id": "L2.5_METADATA_ANOMALY", "verdict": "error",
                           "tool": "canari-anomaly/0.1",
                           "evidence_ref": "anomaly check failed: %s" % str(_ae)[:80]})
        # H3: typosquatting (BUG-76 fix: was dead code; the co-enumerated PyPI
        # namespace of this scan is the trusted set)
        try:
            if _pypi_mutual_err is not None:
                raise RuntimeError(_pypi_mutual_err)
            tq = _tq_check(name, _pypi_trusted,
                           mutual_pairs=_pypi_mutual,
                           age_rank=_pypi_age)
            checks.append(_typosquat_row(tq, _pypi_trusted, _pypi_corpus))
        except Exception as _te:
            _row = {"id": "L2.6_TYPOSQUATTING", "verdict": "error",
                    "tool": "canari-typosquat/0.1",
                    "evidence_ref": "typosquat check failed: %s" % str(_te)[:80]}
            if _pypi_corpus:
                _row["comparison_corpus"] = _pypi_corpus
            checks.append(_row)
        verdict = _record_verdict(checks, sha)
        att = _make_att(name, pkg.get("version", ""), "pypi", sha, "mcp", checks,
                        verdict, ["canari-m1/0.1"],
                        [x for x in ("pypi-json:" + name, _pypi_cref) if x],
                        native_prov=pn,
                        repository=(repo_from_pypi_doc(_pyjson)
                                    or pypi_provenance_repo(name)))
        # A single bad package must never abort the whole registry sweep. This
        # used to raise straight out of run_multi: one package whose NAME tripped
        # the credential heuristics ("...-pypi-test") killed a 700-package run
        # after 300 packages of work (2026-11-13). Failures are recorded as an
        # error attestation when possible, and as a dead letter otherwise.
        try:
            bpath = _save_att(att, "pypi", name, prev_state=_prev("pypi", name))
            all_results.append({"name": name, "registry": "pypi",
                                "version": pkg.get("version", ""),
                                "verdict": att["verdict"], "bundle": bpath})
        except Exception as _save_err:
            total_errors += 1
            dead.record("pypi_attest", name, str(_save_err), "pypi")
            print("  [pypi] %-40s ATTEST-ERROR %s" % (name, str(_save_err)[:70]))
            all_results.append({"name": name, "registry": "pypi",
                                "status": "error", "error": str(_save_err)[:200]})

    # MCP Registry
    print("[multi] MCP Registry (%d)..." % registry_limit)
    try:
        mcp_pkgs = mcp_registry_enumerate(limit=registry_limit)
    except Exception as _e:
        print("[multi] MCP Registry enumerate failed:", str(_e)[:80])
        mcp_pkgs = []
    for pkg in mcp_pkgs:
        name = pkg["name"]
        # BUG-98: registry presence alone proves the name exists, nothing more.
        # The verdict is "unsupported" so the gate requires review instead of
        # implying we checked the artifact.
        _checks = [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass",
                    "tool": "canari-m1/0.1"}]
        # The registry states its own status per entry. Carrying it through is
        # the difference between "this server is listed" and "this server is
        # listed and the registry already marked it deprecated" - measured
        # 2026-11-25 over 1,200 records: 211 (17.6%) were deprecated.
        _status = (pkg.get("status") or "").strip().lower()
        if _status == "deleted":
            _checks.append({"id": "L1.2_REGISTRY_STATUS", "verdict": "fail",
                            "tool": "canari-m1/0.1",
                            "evidence_ref": "registry status: deleted%s"
                                            % (" since " + pkg["status_changed_at"]
                                               if pkg.get("status_changed_at") else "")})
        elif _status == "deprecated":
            # A maintenance signal from upstream, not a security verdict: a
            # finding, so it cannot read as clean without also reading as stale.
            _checks.append({"id": "L1.2_REGISTRY_STATUS", "verdict": "pass",
                            "tool": "canari-m1/0.1",
                            "evidence_ref": "finding: registry status deprecated%s"
                                            % (" since " + pkg["status_changed_at"]
                                               if pkg.get("status_changed_at") else "")})
        elif _status:
            _checks.append({"id": "L1.2_REGISTRY_STATUS", "verdict": "pass",
                            "tool": "canari-m1/0.1",
                            "evidence_ref": "registry status: " + _status})
        _pkgs = pkg.get("packages") or []
        _coord = ("; package coordinates: " + ", ".join(
            "%s:%s@%s" % (q.get("registry", "?"), q.get("identifier", "?"), q.get("version", "?"))
            for q in _pkgs[:3])) if _pkgs else ""
        _checks.append({"id": "L2.0_ARTIFACT_UNVERIFIED", "verdict": "unsupported",
                        "tool": "canari-m1/0.1",
                        "evidence_ref": "registry listing only; artifact bytes not fetched"
                                        + _coord})
        # A deleted entry is the one case where the registry tells us something
        # bad enough to override "unsupported": presence itself is contradicted.
        _verdict = "fail" if any(c["verdict"] == "fail" for c in _checks) else "unsupported"
        att = _make_att(name, pkg.get("version", ""), "mcp-registry", "", "mcp",
                        _checks, _verdict, ["canari-m1/0.1"],
                        ["mcp-registry:" + name])
        bpath = _save_att(att, "mcpreg", name, prev_state=_prev("mcp-registry", name))
        # BUG-100: the run feed must echo the attestation verdict. Hardcoding
        # "pass-with-findings" here made the published run-feed claim a pass for
        # 247 items whose signed bundles said "unsupported".
        all_results.append({"name": name, "registry": "mcp-registry", "version": pkg.get("version", ""),
                            "verdict": att["verdict"], "bundle": bpath})

    # dsh.so (reference, not re-scan)
    print("[multi] dsh.so (%s)..." % ("all" if dsh_limit is None else dsh_limit))
    if dsh_inventory is not None:
        # Caller already built the inventory (full-population mode merges a
        # whole-index pass with a bounded enrichment pass; see
        # _dsh_full_inventory). Re-enumerating here would repeat the 12 MB fetch.
        dsh_pkgs = dsh_inventory
    else:
        try:
            # only pass names when a target set was requested: keeps the historic
            # dsh_enumerate(limit, with_security) call shape for existing callers
            if dsh_names is None:
                dsh_pkgs = dsh_enumerate(limit=dsh_limit)
            else:
                dsh_pkgs = dsh_enumerate(limit=dsh_limit, names=dsh_names)
        except Exception as _e:
            print("[multi] dsh.so enumerate failed:", str(_e)[:80])
            dsh_pkgs = []
    for pkg in dsh_pkgs:
        name = pkg.get("name", "")
        if pkg.get("absent"):
            # BUG-101: a component that is already in our ledger but is no longer
            # listed in the dsh.so market index (an install-verified, low-risk
            # whitelist) can no longer be re-verified. Leaving the previous
            # "pass-with-findings" bundle standing would be verdict inflation, so
            # record the disappearance explicitly and supersede the old verdict.
            checks = [
                {"id": "L1.1_REGISTRY_PRESENT", "verdict": "unsupported",
                 "tool": "dsh-so-ref/0.1",
                 "evidence_ref": "no longer listed in the dsh.so market index as of %s "
                                 "(last attested %s); presence cannot be confirmed"
                                 % (_now(), pkg.get("last_seen") or "unknown")},
                {"id": "L2.0_ARTIFACT_UNVERIFIED", "verdict": "unsupported",
                 "tool": "dsh-so-ref/0.1",
                 "evidence_ref": "reference-verdict only: artifact bytes were not "
                                 "fetched or hashed by Canari"},
            ]
            att = _make_att(name, pkg.get("version", ""), "dsh-registry", "", "dsh-plugin",
                            checks, "unsupported", ["dsh-so-referenced"],
                            ["dsh-so:" + name])
            bpath = _save_att(att, "dsh", name, prev_state=_prev("dsh-registry", name))
            all_results.append({"name": name, "registry": "dsh-registry",
                                "version": pkg.get("version", ""),
                                "verdict": att["verdict"], "bundle": bpath})
            continue
        checks = [{"id": "L1.1_REGISTRY_PRESENT", "verdict": "pass", "tool": "dsh-so-ref/0.1"}]
        verdict = "pass-with-findings"
        # dsh.so publishes per-plugin install tests (L1-L5) and static-scan counts;
        # we consume those conclusions as referenced evidence (never re-scan).
        ic, sc = pkg.get("install_verdict"), pkg.get("security_critical")
        ie = "dsh.so installTest: level=%s verdict=%s state=%s" % (
            pkg.get("install_level", "?"), ic or "missing", pkg.get("install_state", "?"))
        if ic == "passed":
            checks.append({"id": "L2.8_PLUGIN_INSTALL_REF", "verdict": "pass",
                           "tool": "dsh-so-ref/0.1", "evidence_ref": ie})
        elif ic in ("failed", "fail", "failed_to_install"):
            # Only an affirmative failure is a failure. dsh.so also publishes
            # verdict=unknown / state=unknown when its own test did not conclude;
            # treating that as a failure is how 14 components were called failing
            # (2026-12-06) on the strength of a record that says nothing happened.
            checks.append({"id": "L2.8_PLUGIN_INSTALL_REF", "verdict": "fail",
                           "tool": "dsh-so-ref/0.1", "evidence_ref": ie})
            verdict = "fail"
        elif ic:
            checks.append({"id": "L2.8_PLUGIN_INSTALL_REF", "verdict": "unsupported",
                           "tool": "dsh-so-ref/0.1",
                           "evidence_ref": ie + " (install test inconclusive, not a failure)"})
        else:
            checks.append({"id": "L2.8_PLUGIN_INSTALL_REF", "verdict": "unsupported",
                           "tool": "dsh-so-ref/0.1",
                           "evidence_ref": ie + " (no install test record)"})
        if sc is not None:
            se = "dsh.so static scan: files=%s scanner=%s critical=%s" % (
                pkg.get("security_files_scanned", 0), pkg.get("security_scanner", "?"), sc)
            checks.append({"id": "L2.7_PLUGIN_SECURITY_REF",
                           "verdict": "pass" if sc == 0 else "fail",
                           "tool": "dsh-so-ref/0.1", "evidence_ref": se})
            if sc and sc > 0:
                verdict = "fail"
        else:
            checks.append({"id": "L2.7_PLUGIN_SECURITY_REF", "verdict": "unsupported",
                           "tool": "dsh-so-ref/0.1",
                           "evidence_ref": "dsh.so has no security record for this plugin"})
        # BUG-98: if every substantive check is "unsupported" we have NOT verified
        # anything about this plugin's bytes - reporting pass-with-findings would be
        # verdict inflation. Say "unsupported" instead.
        # dsh.so publishes verdicts about the plugin, not the bytes we can hash;
        # state that explicitly instead of leaving a zero hash unexplained.
        checks.append({"id": "L2.0_ARTIFACT_UNVERIFIED", "verdict": "unsupported",
                       "tool": "dsh-so-ref/0.1",
                       "evidence_ref": "reference-verdict only: artifact bytes were not "
                                       "fetched or hashed by Canari"})
        # dsh publishes a git commit per version. That is a content address, just
        # not an artifact hash: the commit addresses the source tree, not the
        # packaged bytes. Record it when present so a later snapshot can tell
        # whether the same version still points at the same tree.
        src_commit = (pkg.get("source_commit") or "").strip().lower()
        if len(src_commit) == 40:
            checks.append({"id": "L0.2_DECLARED_COMMIT", "verdict": "pass",
                           "tool": "dsh-so-ref/0.1",
                           "evidence_ref": "dsh-so:commit=" + src_commit})
        substantive = [c for c in checks if c["id"] != "L1.1_REGISTRY_PRESENT"]
        # L2.0 is a declared limitation of this registry (we never hash the
        # bytes), and L0.2 is a pointer, not an evaluation: a commit hash tells
        # us which tree was declared, not whether anything was checked. Neither
        # may keep a record at pass-with-findings on its own. Measured
        # 2026-12-06: 45 of 521 dsh records were pass-with-findings on the
        # strength of a declared commit while the install test and the security
        # record were both missing.
        evidence_checks = [c for c in substantive
                           if c["id"] not in ("L2.0_ARTIFACT_UNVERIFIED",
                                              "L0.2_DECLARED_COMMIT")]
        if verdict != "fail" and evidence_checks and all(
                c["verdict"] == "unsupported" for c in evidence_checks):
            verdict = "unsupported"
        refs = ["dsh-so:" + name]
        if src_commit:
            refs.append("dsh-so:commit=" + src_commit)
        att = _make_att(name, pkg.get("version", ""), "dsh-registry", "", "dsh-plugin",
                        checks, verdict, ["dsh-so-referenced"], refs)
        bpath = _save_att(att, "dsh", name, prev_state=_prev("dsh-registry", name))
        # BUG-100: same defect as the MCP branch - the run feed must carry the
        # verdict that the signed bundle actually recorded.
        all_results.append({"name": name, "registry": "dsh-registry", "version": pkg.get("version", ""),
                            "verdict": att["verdict"], "bundle": bpath})

    # unified feed
    by_reg, by_verdict = {}, {}
    for r in all_results:
        by_reg[r.get("registry", "?")] = by_reg.get(r.get("registry", "?"), 0) + 1
        v = r.get("verdict", "error")
        by_verdict[v] = by_verdict.get(v, 0) + 1
    dead.save()
    feed = {"feed_version": 2, "generated_at": _now(), "scenario_sha256": scenario_sha256,
            "total": len(all_results), "errors": total_errors,
            "dead_letters": dead.summary(),
            "by_registry": by_reg, "by_verdict": by_verdict,
            "items": [{"name": r["name"], "registry": r.get("registry", ""),
                       "version": r.get("version", ""), "verdict": r.get("verdict", "error"),
                       "bundle_file": os.path.basename(r["bundle"]) if r.get("bundle") else None}
                      for r in all_results]}
    # run-level feed: timestamped, never collides with the canonical
    # component-level feed (canari.feed writes feed-multi-YYYYMMDD.json)
    feed_path = os.path.join(feed_dir, "run-feed-%s.json" % datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y%m%dT%H%M%S"))
    with open(feed_path, "w", encoding="utf-8") as f:
        json.dump(feed, f, ensure_ascii=False, indent=1)
    key_path = os.path.join(out_dir, "public_key.json")
    with open(key_path, "w", encoding="utf-8") as f:
        f.write(export_public_key(pub_key))
    # ---- persist state (supersession chain + metadata baseline for H2) ----
    #
    # ★2026-11-14 (H2 root cause): meta_snapshots was built from pypi_pkgs only,
    # so npm/mcp/dsh components were stored with NO metadata baseline. The next
    # run then found `prev_meta = None` and every L2.5 row landed on "skip -
    # first scan of this component": measured 1635 of 1662 PyPI records, and H2
    # had never produced a single finding. The baseline is now captured for
    # EVERY registry from the enumeration result, at scan time.
    def _meta_of(reg, name):
        src = {
            "npm": npm_pkgs,
            "pypi": pypi_pkgs,
            "mcp-registry": mcp_pkgs,
        }.get(reg) or []
        for _p in src:
            if _p.get("name") == name:
                _links = _p.get("links") or {}
                return {"maintainers": _p.get("maintainers", []) or [],
                        "homepage": _p.get("homepage") or _links.get("homepage", "") or ""}
        return None

    for r in all_results:
        if r.get("bundle"):
            try:
                bp = json.load(open(r["bundle"], encoding="utf-8"))
                _pred, _e = _read_pred(bp)
                payload_digest = payload_digest_of(_pred)
                _reg = r.get("registry", "?")
                state.set_component("%s:%s" % (_reg, r["name"]),
                                    r.get("version", ""),
                                    (_pred or {}).get("subject", {}).get("artifact_sha256", ""),
                                    payload_digest,
                                    meta=_meta_of(_reg, r["name"]),
                                    facts_digest=facts_digest(_pred),
                                    attested_at=(_pred or {}).get("generated_at", ""),
                                    bundle=r["bundle"])
            except Exception:
                pass
    state.save()

    print("[multi] done: %d total, %d errors | by_registry: %s" % (len(all_results), total_errors, by_reg))
    return {"total": len(all_results), "errors": total_errors, "feed": feed_path,
            "by_registry": by_reg, "results": all_results}

def metadata_scan(registry="npm", limit=5000, out_dir=None):
    """Lightweight metadata-only scan: NO tarball download, NO hash computation.
    Records name/version/author/maintainer changes into the ledger.
    This covers the full ecosystem at near-zero cost.
    
    Returns list of metadata records (not full attestations - those are
    only for deep_scan targets). Metadata records go into state.json
    for diff tracking, and into the feed.
    """
    out_dir = out_dir or OUT_DIR
    results = []

    if registry == "npm":
        import urllib.parse
        for q in ["keywords:mcp-server", "keywords:model-context-protocol", "keywords:mcp"]:
            offset = 0
            while len(results) < limit:
                url = "https://registry.npmjs.org/-/v1/search?text=%s&size=250&from=%d" % (
                    urllib.parse.quote(q), offset)
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                try:
                    with _opener().open(req, timeout=30) as r:
                        d = json.loads(r.read().decode("utf-8"))
                except Exception:
                    break
                objects = d.get("objects", [])
                if not objects:
                    break
                for obj in objects:
                    pkg = obj.get("package", {})
                    name = pkg.get("name", "")
                    if not name:
                        continue
                    results.append({
                        "name": name,
                        "version": pkg.get("version", ""),
                        "registry": "npm",
                        "date": pkg.get("date", ""),
                        "maintainers": [m.get("name", "") for m in pkg.get("maintainers", [])],
                        "downloads_monthly": (obj.get("downloads") or {}).get("monthly", 0),
                        "links": pkg.get("links", {}),
                    })
                offset += len(objects)
                if offset >= d.get("total", 0):
                    break
                import time
                time.sleep(0.3)

    elif registry == "pypi":
        # PyPI Simple API list, filtered to MCP-related names. Failure must never
        # kill the weekly scan: bounded read, retry, then static-list fallback.
        import re as _re
        from canari.npm_enum import fetch_simple_index
        html = fetch_simple_index(cache_path=os.path.join(out_dir, "cache", "pypi-simple.html"))
        mcp_names = []
        if html is not None:
            names = _re.findall(r'>(.*?)</a>', html)
            mcp_names = [n for n in names if "mcp" in n.lower()]
        else:
            try:
                from canari.npm_enum import TOP_PYPI_JSON
                req = urllib.request.Request(TOP_PYPI_JSON, headers={"User-Agent": UA})
                with _opener().open(req, timeout=60) as r:
                    data = json.loads(r.read().decode("utf-8"))
                rows = data.get("rows", []) if isinstance(data, dict) else []
                mcp_names = [row.get("project", "") for row in rows
                             if isinstance(row, dict) and "mcp" in (row.get("project") or "").lower()]
            except Exception as e2:
                print("[meta] pypi metadata fallback failed too:", str(e2)[:80])
        for name in mcp_names[:limit]:
            results.append({
                "name": name,
                "version": "",
                "registry": "pypi",
                "date": "",
                "maintainers": [],
                "links": {},
            })

    elif registry == "dsh":
        # DSH: pull market index (10K+), no per-plugin calls needed for metadata
        results = dsh_enumerate(limit=limit, with_security=False)

    return results[:limit]


def deep_scan_with_metadata(npm_deep=200, pypi_deep=100, npm_meta=5000,
                            pypi_meta=5000, dsh_meta=10000, dsh_refresh=None,
                            signer=None, pub_key=None, out_dir=None,
                            dsh_full=False, dsh_enrich=750, pypi_extra=None,
                            mcp_limit=100, npm_full=False):
    """Two-tier scan: deep attestation for top packages, metadata for all.
    
    Tier 1 (deep): download tarball + sha256 + signed attestation
    Tier 2 (metadata): name/version/author/maintainer recorded, no download
    
    This is the M1/M2 production pipeline entry point.
    """
    out_dir = out_dir or OUT_DIR
    lock = FileLock(os.path.join(out_dir, "run"))
    lock.__enter__()
    state = StateStore(os.path.join(out_dir, "state.json"))

    # dsh refresh: re-verify the components already in the ledger. Without this
    # the weekly job only wrote dsh *metadata* and the 500+ dsh attestations
    # were never re-checked, so their verdicts silently aged indefinitely.
    # dsh_refresh caps how many are re-checked per run (None = all tracked).
    dsh_names = sorted(k.split(":", 1)[1]
                       for k in (state._data.get("components") or {})
                       if k.startswith("dsh-registry:"))
    if dsh_refresh is not None:
        dsh_names = dsh_names[:int(dsh_refresh)]
    # dsh_full turns "re-check what we already track" into "attest the whole
    # marketplace". The index is one 12 MB fetch and the checks are
    # reference-only, so this is cheap to verify (measured 2026-11-25: 16,256
    # entries in 3.7 s, 0.26 ms per DSSE signature). What used to make it
    # unaffordable was writing a fresh copy of every record every day; the
    # incremental rule in _save_att removes that.
    if dsh_full:
        print("[dsh] full population mode: whole market index + %d enriched"
              % min(int(dsh_enrich or 0), len(dsh_names)))
        dsh_inventory = _dsh_full_inventory(dsh_enrich, dsh_names)
        print("[dsh] inventory: %d plugin(s)" % len(dsh_inventory))
        dsh_limit, dsh_names = 0, None
    else:
        dsh_inventory = None
        print("[dsh] refreshing %d tracked component(s)" % len(dsh_names))

    # Tier 1: deep scan (existing run_multi logic, reduced limits)
    npm_rows = None
    if npm_full:
        # Rotate through every npm package that labels itself
        # `modelcontextprotocol`, npm_deep at a time. Without the rotation the
        # daily job would re-scan the same head of the ranking forever, which is
        # how the ledger ended up covering 14 of 3,147 keyword-tagged packages.
        from canari.npm_enum import npm_mcp_enumerate
        inventory = npm_mcp_enumerate()
        # The rotation cursor must survive the process, and on CI every run
        # starts from a fresh checkout: out/ is not committed, so a cursor kept
        # there resets to 0 every night and the window never moves. Keep it in
        # the committed dataset/ instead (env override for local experiments).
        # docs/metrics/ rather than dataset/: the dataset is the published,
        # CC-BY artifact and its MANIFEST lists every file in it, while this is
        # operational state that changes every run.
        state_path = os.environ.get("CANARI_ROTATION_STATE") or os.path.join(
            "docs", "metrics", "npm_rotation.json")
        offset = 0
        if os.path.isfile(state_path):
            try:
                offset = int(json.load(open(state_path, encoding="utf-8")).get("offset") or 0)
            except (OSError, ValueError):
                offset = 0
        n = len(inventory)
        if n:
            offset %= n
            window = [inventory[(offset + i) % n] for i in range(min(npm_deep, n))]
            npm_rows = window
            try:
                with open(state_path, "w", encoding="utf-8") as f:
                    f.write(json.dumps({"offset": (offset + len(window)) % n,
                                        "inventory": n, "at": _now()}, indent=1))
            except OSError:
                pass
            print("[npm] full mode: %d keyword-tagged packages, window %d..%d"
                  % (n, offset, offset + len(window) - 1))
    deep_result = run_multi(npm_limit=len(npm_rows) if npm_rows else npm_deep,
                            pypi_limit=pypi_deep,
                            registry_limit=mcp_limit, dsh_limit=0,
                            dsh_names=dsh_names, dsh_inventory=dsh_inventory,
                            pypi_names=pypi_extra, npm_rows=npm_rows,
                            signer=signer, pub_key=pub_key, out_dir=out_dir)

    # 2026-11-23: run_multi() owns its own StateStore and saves state.json when
    # it finishes. state above was loaded BEFORE that save, so it is now a
    # stale pre-run copy. Writing it back at the end of this function used to
    # roll back every deep-scan baseline run_multi had just persisted - measured:
    # metadata-tier entries survived, but 0 of the deep components kept their
    # maintainers/homepage snapshot, so L2.5 could never find a baseline and
    # every record fell to skip/unsupported. Reload instead of overwriting.
    state = StateStore(os.path.join(out_dir, "state.json"))

    # Tier 2: metadata scan (fast, no downloads for npm/pypi)
    print("[meta] npm metadata scan (up to %d)..." % npm_meta)
    npm_meta_results = metadata_scan("npm", limit=npm_meta, out_dir=out_dir)
    print("[meta] npm metadata: %d packages" % len(npm_meta_results))

    print("[meta] PyPI metadata scan (up to %d)..." % pypi_meta)
    pypi_meta_results = metadata_scan("pypi", limit=pypi_meta, out_dir=out_dir)
    print("[meta] PyPI metadata: %d packages" % len(pypi_meta_results))

    print("[meta] dsh.so metadata scan (up to %d)..." % dsh_meta)
    dsh_meta_results = metadata_scan("dsh", limit=dsh_meta, out_dir=out_dir)
    print("[meta] dsh.so metadata: %d packages" % len(dsh_meta_results))

    # Combine all metadata into unified ledger
    all_meta = npm_meta_results + pypi_meta_results + dsh_meta_results

    # Diff metadata vs previous state - ONLY against previous metadata-tier
    # entries (BUG-82: comparing against the whole state reported every deep /
    # registry component as "removed")
    meta_snapshot = {r["name"]: {"version": r.get("version", ""), "sha256": ""}
                     for r in all_meta}
    prev_meta_only = {k: v for k, v in state._data.get("components", {}).items()
                      if (v.get("meta") or {}).get("tier") == "meta"}
    meta_diff = state.diff(meta_snapshot, prev=prev_meta_only)
    print("[meta diff] new=%d changed=%d unchanged=%d removed=%d" % (
        len(meta_diff["new"]), len(meta_diff["changed"]),
        len(meta_diff["unchanged"]), len(meta_diff["removed"])))

    # Save metadata into state (separate from deep-scan state)
    # Don't overwrite sha256 that was set by deep_scan for the same component
    for r in all_meta:
        existing = state.get_component(r["name"])
        if existing and existing.get("sha256"):
            # keep the deep-scan sha256, only update version
            existing["version"] = r.get("version", "")
        else:
            # Stamp the registry and never overwrite another registry's plain
            # entry with this one (see _prev for why the collision matters).
            reg = r.get("registry") or ""
            slot = r["name"]
            holder = state.get_component(slot)
            holder_reg = ((holder or {}).get("meta") or {}).get("registry")
            if holder is not None and holder_reg and holder_reg != reg:
                slot = "%s:%s" % (reg, r["name"])
            state.set_component(slot, r.get("version", ""), "", "",
                                meta={"tier": "meta", "registry": reg})
    state.save()
    lock.__exit__()

    # Build combined feed
    feed_dir = os.path.join(out_dir, "feed")
    os.makedirs(feed_dir, exist_ok=True)
    feed = {
        "feed_version": 3,
        "generated_at": _now(),
        "two_tier": True,
        "deep_scan": {
            "total": deep_result.get("total", 0),
            "errors": deep_result.get("errors", 0),
            "by_registry": deep_result.get("by_registry", {}),
        },
        "metadata_scan": {
            "npm": len(npm_meta_results),
            "pypi": len(pypi_meta_results),
            "dsh": len(dsh_meta_results),
            "total": len(all_meta),
        },
        "diff": meta_diff,
        "items": deep_result.get("results", []),
    }
    feed_path = os.path.join(feed_dir, "feed-%s.json" % datetime.date.today().strftime("%Y%m%d"))
    with open(feed_path, "w", encoding="utf-8") as f:
        json.dump(feed, f, ensure_ascii=False, indent=1)

    print("[two-tier] done: deep=%d, metadata=%d total=%d" % (
        deep_result.get("total", 0), len(all_meta),
        deep_result.get("total", 0) + len(all_meta)))
    return feed


def propagate_revocation(revoked_name, revoked_author, all_components):
    from canari.npm_enum import propagate_revocation as _prop
    return _prop(revoked_name, revoked_author, all_components)


if __name__ == "__main__":
    sys.exit(main())
