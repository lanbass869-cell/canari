# -*- coding: utf-8 -*-
"""sarif_ingest.py - record ANOTHER tool's scan result as a Canari attestation.

Canari does not scan anything itself (positioning decision 2026-11-09: the
detection layer is frozen). What it does is make somebody else's verdict
durable: signed, timestamped, offline-verifiable, and preserved across rescans.

This module takes a SARIF 2.1.0 report produced by an external scanner
(NVIDIA SkillSpector, Snyk agent-scan, Tencent AI-Infra-Guard, ...) and turns
it into a Canari attestation. The attestation says, in effect:

    "tool <name> <version> scanned artifact <sha256> on <date> and concluded <verdict>"

It must never claim Canari performed the scan. Every check records the upstream
tool as `tool`, and `checker.id` names the upstream tool too. If the SARIF does
not carry an artifact digest, the caller must supply one - we do not fabricate.

Usage:
    canari-ingest-sarif --sarif skillspector.sarif \
        --name @modelcontextprotocol/server-filesystem --version 2025.1.0 \
        --registry npm --artifact-sha256 <64 hex> \
        --key out/private_key.pem --out out/attestations
"""
import datetime
import hashlib
import json
import os
import sys

from canari.signing import (
    export_public_key,
    load_or_generate_keypair,
    payload_digest,
    sign_attestation,
)

ATTESTATION_TYPE = "https://agentcheck.dev/attestation/v0.1"
SCAN_CHECK_ID = "L3.1_STATIC_SCAN"
MAX_FINDING_CHECKS = 20          # keep bundles bounded
DEFAULT_TTL_DAYS = 7


def _sha256_of_obj(obj):
    canon = json.dumps(obj, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


def _tool_identity(sarif):
    """(name, version) from run[0].tool.driver, with honest fallbacks."""
    runs = sarif.get("runs") or []
    if not runs:
        return "unknown-scanner", "0"
    drv = ((runs[0].get("tool") or {}).get("driver") or {})
    name = drv.get("name") or drv.get("fullName") or "unknown-scanner"
    ver = drv.get("semanticVersion") or drv.get("version") or "0"
    return str(name), str(ver)


_LEVEL_SEVERITY = {"error": "high", "warning": "medium",
                   "note": "low", "none": "none"}


def _severity(result, rule_levels=None):
    """Severity for one SARIF result, or "unknown" when the report omits it.

    SARIF does not mandate a severity scale. Order of preference:
      1. properties.security-severity (GitHub code scanning convention, a
         CVSS-like 0-10 value stored as a string)
      2. result.level (error / warning / note / none)
      3. the rule's defaultConfiguration.level

    Returns one of: critical, high, medium, low, none, unknown.

    ★ Measured 2026-11-15 with gitleaks 8.30.1: it writes neither
    properties.security-severity nor result.level nor
    defaultConfiguration.level. The earlier code defaulted a missing level to
    "warning", so EVERY finding from such a scanner became "medium" and the
    verdict could never reach "fail" - a leaked credential was recorded as
    pass-with-findings. Absence of a severity is not evidence of low severity,
    so it is now reported as "unknown" and treated as blocking at the verdict
    level (fail-closed).
    """
    properties = result.get("properties") or {}
    raw = properties.get("security-severity")
    if raw is not None:
        try:
            score = float(raw)
        except (TypeError, ValueError):
            score = None
        if score is not None:
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            if score > 0:
                return "low"
            return "none"
    level = result.get("level")
    if level:
        return _LEVEL_SEVERITY.get(str(level).lower(), "unknown")
    rule_id = result.get("ruleId") or (result.get("rule") or {}).get("id")
    if rule_levels and rule_id in rule_levels:
        return _LEVEL_SEVERITY.get(str(rule_levels[rule_id]).lower(), "unknown")
    return "unknown"


def _location(result):
    locs = result.get("locations") or []
    if not locs:
        return ""
    phys = (locs[0].get("physicalLocation") or {})
    art = phys.get("artifactLocation") or {}
    uri = art.get("uri") or ""
    region = phys.get("region") or {}
    line = region.get("startLine")
    return ("%s:%s" % (uri, line)) if line else uri


def sarif_to_checks(sarif):
    """Map a SARIF document to (checks, verdict, tool_name, tool_version, meta).

    Returns meta with: total results, truncated count, highest severity,
    execution_successful, generated_at (if the SARIF recorded one).
    """
    runs = sarif.get("runs") or []
    tool_name, tool_version = _tool_identity(sarif)

    results = []
    generated_at = None
    execution_ok = True
    for run in runs:
        results.extend(run.get("results") or [])
        for inv in (run.get("invocations") or []):
            if inv.get("executionSuccessful") is False:
                execution_ok = False
            end = inv.get("endTimeUtc") or inv.get("startTimeUtc")
            if end and not generated_at:
                generated_at = end

    rule_levels = {}
    for run in runs:
        drv = ((run.get("tool") or {}).get("driver") or {})
        for rule in (drv.get("rules") or []):
            rid = rule.get("id")
            lvl = ((rule.get("defaultConfiguration") or {}).get("level"))
            if rid and lvl:
                rule_levels[rid] = lvl

    rank = {"critical": 0, "high": 1, "unknown": 2,
            "medium": 3, "low": 4, "none": 5}
    ranked = sorted(results, key=lambda r: rank.get(_severity(r, rule_levels), 6))
    highest = _severity(ranked[0], rule_levels) if ranked else "none"

    checks = []
    tool_ref = "%s/%s" % (tool_name, tool_version)

    # The upstream scan itself, recorded as one check.
    if not runs:
        # No runs at all is a broken report, NOT a clean scan. Reading it as
        # "pass" would make the ledger a rubber stamp (same defect class as the
        # 346 registry-presence-only records).
        scan_verdict = "error"
        execution_ok = False
    elif not execution_ok:
        scan_verdict = "error"
    elif highest in ("critical", "high", "unknown"):
        scan_verdict = "fail"
    elif results:
        scan_verdict = "pass-with-findings"
    else:
        scan_verdict = "pass"

    # NOTE: a per-check verdict may only be
    # pass/fail/skip/not_applicable/unsupported/error.
    # "pass-with-findings" exists only at the attestation level. A scan that
    # ran and produced non-blocking findings is recorded as a PASSING check
    # whose evidence says "finding: ..." - the same convention Canari uses for
    # L2.5/L2.6 heuristics.
    check_verdict = {"pass-with-findings": "pass"}.get(scan_verdict, scan_verdict)
    checks.append({
        "id": SCAN_CHECK_ID,
        "verdict": check_verdict,
        "tool": tool_ref,
        "evidence_ref": ("upstream scan: no run block present - report is unusable"
                         if not runs else
                         ("finding: %d result(s), highest severity=%s"
                          % (len(results), highest) if results else
                          "upstream scan: 0 result(s), scanner reported no findings")),
    })

    # Individual findings, capped, each attributable to a rule + location.
    for r in ranked[:MAX_FINDING_CHECKS]:
        rule_id = r.get("ruleId") or (r.get("rule") or {}).get("id") or "unknown-rule"
        sev = _severity(r, rule_levels)
        where = _location(r)
        checks.append({
            "id": "L3.1_FINDING",
            "verdict": "fail" if sev in ("critical", "high", "unknown") else "pass",
            "tool": tool_ref,
            "evidence_ref": "finding: rule=%s severity=%s%s"
                            % (rule_id, sev, (" at " + where) if where else ""),
        })

    meta = {
        "results": len(results),
        "truncated": max(0, len(results) - MAX_FINDING_CHECKS),
        "highest_severity": highest,
        "execution_successful": execution_ok,
        "generated_at": generated_at,
    }
    return checks, scan_verdict, tool_name, tool_version, meta


def detect_format(doc):
    """Return 'sarif' or 'bandit' for a parsed report, or None if unknown."""
    if not isinstance(doc, dict):
        return None
    if isinstance(doc.get("runs"), list):
        return "sarif"
    if isinstance(doc.get("results"), list) and ("errors" in doc or "metrics" in doc):
        return "bandit"
    return None


_BANDIT_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def bandit_to_checks(doc):
    """Map a bandit JSON report to (checks, verdict, tool_name, tool_version, meta).

    Bandit does not emit SARIF (its formats are csv/json/xml/yaml/txt/html), but
    it is a real static analyser that PyPA/OpenStack use, so it is accepted as a
    second input format. Its severity is HIGH/MEDIUM/LOW per finding.
    """
    results = doc.get("results") or []
    errors = doc.get("errors") or []

    ranked = sorted(results, key=lambda r: {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
                    .get(str(r.get("issue_severity", "")).upper(), 3))
    highest = _BANDIT_SEVERITY.get(
        str(ranked[0].get("issue_severity", "")).upper(), "none") if ranked else "none"

    if errors:
        scan_verdict = "error"
    elif highest == "high":
        scan_verdict = "fail"
    elif results:
        scan_verdict = "pass-with-findings"
    else:
        scan_verdict = "pass"

    version = str(doc.get("bandit_version") or doc.get("_meta", {}).get("bandit_version") or "unknown")
    tool_ref = "bandit/%s" % version
    check_verdict = {"pass-with-findings": "pass"}.get(scan_verdict, scan_verdict)

    checks = [{
        "id": SCAN_CHECK_ID,
        "verdict": check_verdict,
        "tool": tool_ref,
        "evidence_ref": ("upstream scan failed: %d error(s)" % len(errors) if errors else
                         ("finding: %d result(s), highest severity=%s"
                          % (len(results), highest) if results else
                          "upstream scan: 0 result(s), scanner reported no findings")),
    }]

    for r in ranked[:MAX_FINDING_CHECKS]:
        sev = _BANDIT_SEVERITY.get(str(r.get("issue_severity", "")).upper(), "low")
        where = "%s:%s" % (r.get("filename", ""), r.get("line_number", ""))
        checks.append({
            "id": "L3.1_FINDING",
            "verdict": "fail" if sev == "high" else "pass",
            "tool": tool_ref,
            "evidence_ref": "finding: rule=%s severity=%s at %s"
                            % (r.get("test_id") or "unknown", sev, where),
        })

    meta = {
        "results": len(results),
        "truncated": max(0, len(results) - MAX_FINDING_CHECKS),
        "highest_severity": highest,
        "execution_successful": not errors,
        "generated_at": doc.get("generated_at"),
    }
    return checks, scan_verdict, "bandit", version, meta


HOST_CLASSES = ("mcp", "agent-skill", "dsh-plugin", "generic", "dataset")


def build_attestation(report, name, registry, artifact_sha256, version="",
                      expires_in_days=DEFAULT_TTL_DAYS, now=None,
                      host_class="generic"):
    """Build (unsigned) attestation dict from an external scan report.

    Accepts SARIF 2.1.0 or bandit JSON; the format is detected from the document.
    """
    fmt = detect_format(report)
    if fmt is None:
        raise ValueError("unrecognised report: expected SARIF (runs[]) or bandit JSON "
                         "(results[] + errors/metrics)")
    if not artifact_sha256:
        raise ValueError("artifact_sha256 is required: a scan result without the "
                         "scanned artifact's digest cannot be bound to anything")
    if len(artifact_sha256) != 64 or any(c not in "0123456789abcdef" for c in artifact_sha256.lower()):
        raise ValueError("artifact_sha256 must be 64 lowercase hex characters")
    if host_class not in HOST_CLASSES:
        raise ValueError("host_class must be one of %s, not %r"
                         % (", ".join(HOST_CLASSES), host_class))

    if fmt == "sarif":
        checks, verdict, tool_name, tool_version, meta = sarif_to_checks(report)
    else:
        checks, verdict, tool_name, tool_version, meta = bandit_to_checks(report)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    generated = meta["generated_at"] or now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now + datetime.timedelta(days=expires_in_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    scenario = _sha256_of_obj(report)

    return {
        "_type": ATTESTATION_TYPE,
        "subject": {
            "name": name,
            "version": version,
            "registry": registry,
            "artifact_sha256": artifact_sha256.lower(),
            "maintainers": [],
        },
        "host": {"class": host_class, "host_version": tool_version},
        "scenario_sha256": scenario,
        "checks": checks,
        "verdict": verdict,
        "checker": {"kind": "automation", "id": "%s (ingested by canari)" % tool_name},
        "evidence_refs": ["sarif:%s:%s" % (tool_name, scenario[:16])],
        "evidence_completeness": {
            "dropped_logs": meta["truncated"],
            "missing_observers": [],
            "truncated_fields": [],
        },
        "expires_at": expires,
        "generated_at": generated,
        "signature": {"envelope": "DSSE", "keyid": "", "sig": "",
                      "payload_type": ATTESTATION_TYPE},
    }


def ingest(sarif_path, name, registry, artifact_sha256, key_path, out_dir,
           version="", expires_in_days=DEFAULT_TTL_DAYS, host_class="generic"):
    """Read SARIF, sign an attestation, write the bundle. Returns the path."""
    with open(sarif_path, "r", encoding="utf-8") as f:
        report = json.load(f)
    att = build_attestation(report, name, registry, artifact_sha256,
                            version=version, expires_in_days=expires_in_days,
                            host_class=host_class)
    # The output directory must exist before the keypair helper writes priv.pem
    # into it: `canari-ingest-sarif --out <new dir>` used to die with
    # FileNotFoundError after reading the report (measured 2026-11-24).
    os.makedirs(out_dir, exist_ok=True)
    signer, pub, is_new = load_or_generate_keypair(key_path)
    signed = sign_attestation(att, signer)
    # Published key next to the bundle. Without it the operator just produced a
    # signed attestation they cannot verify: ingest() creates the keypair on a
    # fresh run but used to return only the bundle (measured 2026-11-24 - the
    # output directory held priv.pem and a bundle, and `canari-verify` failed
    # with "cannot read public key").
    pub_path = os.path.join(out_dir, "public_key.json")
    if not os.path.exists(pub_path):
        with open(pub_path, "w", encoding="utf-8") as f:
            f.write(export_public_key(pub))
    safe = "".join(c if (c.isalnum() or c in "-._") else "_" for c in name)[:60]
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S")
    digest = payload_digest(signed["predicate"])[:8]
    path = os.path.join(out_dir, "%s_%s_%s_%s.bundle.json"
                        % (registry, safe, ts, digest))
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"envelope": signed["envelope"], "payload": signed["payload"]},
                  f, ensure_ascii=False, indent=1)
    return path, att["verdict"]


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        prog="canari-ingest-sarif",
        description="Record an external scanner's SARIF report as a signed, "
                    "timestamped Canari attestation.")
    ap.add_argument("--sarif", required=True, help="SARIF 2.1.0 report path")
    ap.add_argument("--name", required=True, help="component name")
    ap.add_argument("--registry", required=True,
                    help="npm | pypi | mcp-registry | dsh-registry | other")
    ap.add_argument("--artifact-sha256", required=True,
                    help="sha256 of the scanned artifact (required; not inferred)")
    ap.add_argument("--version", default="", help="component version, if known")
    ap.add_argument("--key", required=True, help="private key PEM (created if absent)")
    ap.add_argument("--out", default="out/attestations", help="output directory")
    ap.add_argument("--expires-in-days", type=int, default=DEFAULT_TTL_DAYS)
    ap.add_argument("--host-class", default="generic", choices=list(HOST_CLASSES),
                    help="what the scanner scanned (schema enum); default generic, "
                         "because an ingested report does not say")
    a = ap.parse_args(argv)

    try:
        path, verdict = ingest(a.sarif, a.name, a.registry, a.artifact_sha256,
                               a.key, a.out, version=a.version,
                               expires_in_days=a.expires_in_days,
                               host_class=a.host_class)
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    print("%s -> %s" % (verdict, path))
    return 0


if __name__ == "__main__":
    sys.exit(main())