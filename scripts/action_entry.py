
# -*- coding: utf-8 -*-
"""action_entry.py - the body of the GitHub Action.

Kept in Python rather than inline bash for one reason: the flag-building logic is
the part that fails silently (an empty input turning into a stray argument that
makes the gate look at nothing), and this is testable on the machine that writes
it, while a composite step's bash is only exercised on a runner.

Contract: reads IN_* environment variables set by action.yml, prints the gate
output, mirrors it into the job summary, and exits with the gate's own code.
"""
import contextlib
import io
import os
import sys

from canari import gate_cli

RULE = "-" * 60


def build_argv(env):
    """(argv, target) from the action inputs. Raises ValueError on bad input."""
    policy = (env.get("IN_POLICY") or "").strip() or "default"
    fail_on = (env.get("IN_FAIL_ON") or "").strip() or "block"
    argv = ["--policy", policy, "--fail-on", fail_on]

    for key, flag in (("IN_STORE", "--store"), ("IN_VERSION", "--version")):
        value = (env.get(key) or "").strip()
        if value:
            argv += [flag, value]

    manifest = (env.get("IN_MANIFEST") or "").strip()
    registry = (env.get("IN_REGISTRY") or "").strip()
    name = (env.get("IN_NAME") or "").strip()

    if manifest and registry:
        raise ValueError("set either manifest or registry+name, not both")
    if manifest:
        if not os.path.isfile(manifest):
            raise ValueError("manifest not found: %s" % manifest)
        argv += ["--manifest", manifest]
        return argv, manifest
    if registry and name:
        argv += ["--registry", registry, "--name", name]
        return argv, "%s:%s" % (registry, name)
    raise ValueError("nothing to gate: set manifest, or registry+name")


def write_summary(path, target, policy, fail_on, output, code):
    with open(path, "a", encoding="utf-8") as f:
        f.write("### Canari gate\n\n")
        f.write("Target: %s | policy: %s | fail-on: %s\n\n" % (target, policy, fail_on))
        for line in output.splitlines():
            f.write("    %s\n" % line)
        if code != 0:
            f.write(
                "\n**The gate stopped this job.** A BLOCK is a refusal on evidence, not\n"
                "an error: the ledger holds a signed verdict for this component and that\n"
                "verdict is not ALLOW. UNKNOWN means the ledger does not cover it - set\n"
                "fail-on to block,unknown if coverage is a requirement for you.\n")


def main(env=None):
    env = os.environ if env is None else env
    try:
        argv, target = build_argv(env)
    except ValueError as exc:
        print("::error::%s" % exc, file=sys.stderr)
        return 2

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = gate_cli.main(argv)
    output = buf.getvalue()
    sys.stdout.write(output)

    summary = (env.get("GITHUB_STEP_SUMMARY") or "").strip()
    if summary:
        write_summary(summary, target, env.get("IN_POLICY") or "default",
                      env.get("IN_FAIL_ON") or "block", output, code)

    if code != 0:
        print(RULE)
        print("canari-gate exited %d for %s" % (code, target))
    return code


if __name__ == "__main__":
    sys.exit(main())
