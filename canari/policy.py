# -*- coding: utf-8 -*-
"""policy.py - the decision procedure, as data a record can name.

A verdict is a function of the checks that ran and the rule that folds them into
one word. The rule used to be implicit: the code changed, the records did not
say which rule made them, and a consumer holding two records from the same
package could not tell whether the package changed or the ruler did. Measured on
our own corpus: 872 component-versions changed verdict, none of the changes is
attributable from the record's checker label.

This module makes the rule a document:

    VERDICT_POLICY      the fold: which statuses veto, in what order
    EMITTER_MODULES     the files that produce check rows

and hashes both. A record carries the two hashes; a verifier recomputes them
from the source it was given and can then say "this record was made by a
different ruler" instead of guessing.

What the digest does NOT cover: the thresholds inside each check (how many
uploads count as a burst, how close a name must be to count as typosquatting).
Those decide what a check reports, not how the reports fold into a verdict; a
record that needs them re-run is asking a different question, and this field
does not pretend to answer it.

Known gap, measured 2026-12-06 -- read this before "fixing" it. `baseline`'s dsh
branch does not call this function: it applies its own rule, because this fold
treats every `unsupported` check as unresolved, and a dsh record always carries
one (`L2.0_ARTIFACT_UNVERIFIED` -- that registry never hands us the bytes). Folding
with this function would turn a plugin whose install test passed and whose static
scan was clean into `unsupported`.

  * 285 dsh records: install passed, scan clean, bytes unhashed -> the branch
    says `pass-with-findings`, this function says `unsupported`.
  * 474 mcp-registry records: only presence/status checks resolved -> both say
    `unsupported`, and that is right.

So a shared fold needs a taxonomy it does not have yet: which check ids are
substantive evidence, which are declared limitations, which are mere presence.
Adding `declared_limitations` alone would fix dsh and break mcp (presence-only
records would fold to `pass-with-findings`). That is a policy-version change with
a corpus-wide `policy_digest` bump, not a patch. Until then, records produced by
the two paths are not interchangeable under `attribution()`.
"""
import hashlib
import json
import os

# The fold, in the order it is applied. "unresolved" stands for any status in
# unresolved_statuses; "finding" stands for a check whose evidence_ref starts
# with findings_prefix.
VERDICT_POLICY = {
    "id": "canari-verdict-fold",
    "version": 2,
    "precedence": ["fail", "error", "unresolved", "finding", "pass"],
    "unresolved_statuses": ["unsupported", "error", "skip"],
    "findings_prefix": "finding:",
    "statuses": ["pass", "fail", "error", "unsupported", "skip",
                 "not_applicable", "finding"],
    "missing_artifact": "fail",
}

# The files that emit check rows. A change here changes what the checks say,
# which no fold-level digest would catch, so the record names the build too.
EMITTER_MODULES = (
    "canari/baseline.py",
    "canari/cadence.py",
    "canari/typosquat.py",
    "canari/anomaly.py",
    "canari/guard.py",
    "canari/native.py",
    "canari/pypi_native.py",
    "canari/scanner_adapter.py",
)

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _sha(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


_POLICY_DIGEST = None


def policy_digest(policy=None):
    """Hash of the fold. Same policy in, same digest out, on any machine."""
    if policy is not None:
        return _sha(canonical_json(policy))
    global _POLICY_DIGEST
    if _POLICY_DIGEST is None:
        _POLICY_DIGEST = _sha(canonical_json(VERDICT_POLICY))
    return _POLICY_DIGEST


def _normalised(path):
    """Line endings are a checkout artefact, not a rule."""
    with open(path, "rb") as f:
        return f.read().replace(b"\r\n", b"\n")


_BUILD_DIGEST = None


def build_digest(root=None, modules=None):
    """Hash of the emitting sources, by name, over normalised bytes.

    Missing files are recorded as absent rather than skipped: a build that
    cannot find its own scanner is not the same build as one that can.

    The default (repo) value is computed once per process: a scan signs tens of
    thousands of records and the sources do not change mid-run.
    """
    if root is None and modules is None:
        global _BUILD_DIGEST
        if _BUILD_DIGEST is None:
            _BUILD_DIGEST = _compute_build_digest(_ROOT, EMITTER_MODULES)
        return _BUILD_DIGEST
    return _compute_build_digest(root or _ROOT, modules or EMITTER_MODULES)


def _compute_build_digest(root, modules):
    parts = []
    for rel in sorted(modules):
        fp = os.path.join(root, rel.replace("/", os.sep))
        if os.path.isfile(fp):
            h = hashlib.sha256(_normalised(fp)).hexdigest()
        else:
            h = "absent"
        parts.append("%s %s" % (rel, h))
    return _sha("\n".join(parts))


def checker_block(kind, ident, tools=None):
    """The checker object a new record carries."""
    block = {"kind": kind, "id": ident}
    if tools:
        block["tools"] = list(tools)
    block["policy_digest"] = policy_digest()
    block["build_digest"] = build_digest()
    return block


def attribution(record):
    """What can a verifier say about a signed record's verdict?

    unattributable  no policy_digest: the record does not name its ruler
    different_fold  the digest does not match the policy we were given
    different_build the fold matches but the emitting sources do not
    reproduced      same fold, same build, and the checks fold to the verdict
    mismatch        same fold and build, but the recorded verdict is not what
                    the checks produce -- a corrupt or hand-edited record
    """
    ck = record.get("checker") or {}
    if not ck.get("policy_digest"):
        return "unattributable"
    if ck["policy_digest"] != policy_digest():
        return "different_fold"
    if ck.get("build_digest") and ck["build_digest"] != build_digest():
        return "different_build"
    sha = str((record.get("subject") or {}).get("artifact_sha256") or "")
    got = recompute_verdict(record.get("checks") or [], sha)
    return "reproduced" if got == record.get("verdict") else "mismatch"


def recompute_verdict(checks, sha, policy=None):
    """Fold check rows into a verdict under a named policy.

    This is the only implementation of the fold: baseline._record_verdict calls
    it with the default policy, and the replay tool calls it with the earlier
    one. If a second copy of this logic ever appears, the digest stops meaning
    what it says.
    """
    policy = policy or VERDICT_POLICY
    if not sha and policy.get("missing_artifact", "fail") == "fail":
        return "fail"
    verdicts = [c.get("verdict") for c in checks]
    for step in policy["precedence"]:
        if step == "unresolved":
            if any(v in policy["unresolved_statuses"] for v in verdicts):
                return "unsupported"
        elif step == "finding":
            if any((c.get("evidence_ref") or "").startswith(policy["findings_prefix"])
                   for c in checks):
                return "pass-with-findings"
        elif step in verdicts:
            return step
    return "pass"
