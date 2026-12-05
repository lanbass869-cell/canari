# -*- coding: utf-8 -*-
"""The gap-watch workflow has to stay in the shape that actually works.

Everything here pins a defect that shipped once:

* 2026-12-04, run 47439547168: the check step ran scan_gap.py, which exits 1 by
  design while a recent hole exists. GitHub's bash runs with -e, so the step
  aborted before writing today_covered, and steps 4..6 read
  "failure / skipped / skipped". The catch-up dispatch never executed - once.
* The two scan_gap invocations disagreed on --max-age-hours once already; a
  threshold that only matches in one place makes the advisory step and the
  failing step contradict each other in the same run.

These assertions are about text, not YAML structure, so they need no yaml
dependency in CI.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(ROOT, ".github", "workflows", "scan-gap-watch.yml")


def _text():
    with open(WF, encoding="utf-8") as fh:
        return fh.read()


def _step(text, name):
    """Return the body of the step whose `name:` is exactly `name`."""
    lines = text.splitlines()
    out, inside = [], False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("- name:"):
            inside = stripped[len("- name:"):].strip() == name
            continue
        if inside:
            if re.match(r"^\s*- (name|uses|run|with|if|id|env|working-directory):", line) \
                    and not line.startswith(" " * 8 + " "):
                # a new step started one level up; stop collecting
                if stripped.startswith("- name:") or stripped.startswith("- uses:") \
                        or stripped.startswith("- run:"):
                    break
            out.append(line)
    return "\n".join(out)


def test_check_step_cannot_abort_before_writing_outputs():
    body = _step(_text(), "Check the corpus for lost days and stale records")
    assert body, "check step disappeared"
    # the guard must wrap the scan_gap call, and the exit code must be captured
    guard = body.index("set +e")
    call = body.index("scan_gap.py")
    capture = body.index("rc=$?")
    assert guard < call < capture, body
    assert "set -e" in body[capture:], "set -e must be restored after capturing rc"
    assert "today_covered=" in body and "GITHUB_OUTPUT" in body


def test_dispatch_step_is_conditional_on_today_covered_false():
    body = _step(_text(), "Dispatch a catch-up scan if today has no records yet")
    assert "steps.check.outputs.today_covered == 'false'" in body, body
    assert "attestation-scan.yml" in body, "dispatch must target the scan workflow"


def test_both_scan_gap_invocations_use_the_same_age_threshold():
    text = _text()
    ages = re.findall(r"--max-age-hours\s+(\d+)", text)
    assert ages, "no --max-age-hours found; the staleness check was dropped"
    assert len(set(ages)) == 1, "--max-age-hours drifted between steps: %r" % (ages,)
    # measured scheduler delivery is 9-19 h late; 14 h made honest runs look stale
    assert int(ages[0]) >= 24, "threshold below a realistic delivery delay: %s" % ages[0]


def test_schedule_is_daily_after_the_scan_window():
    text = _text()
    crons = re.findall(r'cron:\s*"([^"]+)"', text)
    assert crons == ["17 15 * * *"], crons
