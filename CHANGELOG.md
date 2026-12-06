# Changelog

All notable changes to this project are recorded here. Versions correspond to git
tags and to the GitHub releases; a tag is only cut after CI is green on it.

## Unreleased

- `canari-ingest-sarif --host-class`: record what the scanner actually scanned.
  Before this, every ingested report was written as `host.class = "mcp"`, so a
  SkillSpector skill scan and a bandit package scan both claimed to be an MCP
  server. Default is now `generic` (honest: the report does not say), with
  `mcp` / `agent-skill` / `dsh-plugin` / `dataset` available and validated
  against the schema enum.
- Interop is now tested against a real scanner: SkillSpector 2.13.8's own SARIF
  (8 results, 7 rules, YARA included) is a fixture and must still produce a
  failing attestation with the scanner's rule ids intact.
- `canari-audit-store`: invariants over the newest bundle of every component,
  including the one a schema cannot express -- a failing check whose evidence
  says the upstream did not conclude. Runs in the daily scan before the commit
  and over the shipped snapshot in the suite. Known-bad records are listed in
  `dataset/audit-baseline.json` with an expiry date, so the allowance shrinks.

## 0.1.8

- A pre-commit hook (`canari-gate`) reads requirements*.txt, pyproject.toml and
  package.json and fails only when the ledger blocks a declared package. A package
  with no record is skipped - a hook that goes red on every unknown dependency is
  uninstalled on the first commit.
- Every scan now re-verifies all 44,642 bundles in the store, and the
  sweep has a test that proves it fails when a bundle is tampered with.
- A thin day counts as a missing day: 11-11 recorded 5 of ~1,430 records and used to
  pass the coverage check. `scan_gap.py` grows a `--min-day` floor, and the watchdog
  now fails on a day that is short instead of printing it.
- A lost scan day fails the watchdog run instead of being printed and ignored, the
  check step is non-fatal so the catch-up dispatch can actually run, and the scan
  carries a second cron window so one missed slot does not lose the day.
- The daily scan writes a drift record (verdict flips, silent changes, version
  bumps, finding deltas) into `dataset/drift/`; 14 dated records so far.
- `docs/research/msr2027-plan-20261205.md`: the MSR 2027 mining-challenge plan and
  the measurement that stopped it (after 60 hand-audits, the "truly missing"
  package rate came out at 10-13%, far under the 70% threshold).

## 0.1.7

- Implement `mcp-tool-set-digest/1` rather than defining a fourth digest format;
  92/92 conformance vectors and 300 randomised differential cases against the
  reference implementation.
- Emit registry #1404 security-scan receipts.
- Digest what an endpoint actually serves, and refuse to digest a partial page
  sequence instead of hashing an incomplete list.
- Publish `docs/latest.json`, a stable pointer to the current attestation per
  component.
- Fix: dsh silently aged out of the shipped snapshot and could never come back.

## 0.1.6

- Fix: every published record said `unsupported`, so the gate could never return
  ALLOW.
- Fix: publishing deleted the published feed and drift history; the append-only
  log now refuses to sign a truncated or rewritten log (`LogTruncated`,
  `LogRewritten`).
- Run the weekly attestation scan in GitHub Actions instead of on one machine.
- Verify the snapshot inside the built wheel, not only in the input tree, so a
  dead snapshot cannot be shipped.
- Add `canari-publish-check` plus a CI step that asserts a published version
  actually landed on the registry, instead of trusting the upload response.

## 0.1.5

- Fresh snapshot and a wheel that reflects the tree.
- Fix: the first CI run replaced the dataset instead of adding to it.
- Judge snapshot staleness by the share of expired attestations, not only by the
  newest one.

## 0.1.0

- First release: attestation schema v0.1, `canari-verify`, the install gate, and
  the weekly scan pipeline (lock, state diff, rate-limit retry, scheduler).
