# Changelog

All notable changes to this project are recorded here. Versions correspond to git
tags and to the GitHub releases; a tag is only cut after CI is green on it.

## Unreleased

- Nothing yet.

## 0.1.9

- `canari-ingest-sarif --host-class`: record what the scanner actually scanned.
  Before this, every ingested report was written as `host.class = "mcp"`, so a
  SkillSpector skill scan and a bandit package scan both claimed to be an MCP
  server. Default is now `generic` (honest: the report does not say), with
  `mcp` / `agent-skill` / `dsh-plugin` / `dataset` available and validated
  against the schema enum.
- Interop is tested against a real scanner, not a hand-written report:
  SkillSpector 2.13.8's own SARIF (8 results, 7 rules, YARA included) is a
  fixture and must still produce a failing attestation with the scanner's rule
  ids intact.
- `canari-audit-store`: invariants over the newest bundle of every component,
  including one a schema cannot express -- a failing check whose own evidence
  says the upstream did not conclude. Runs in the daily scan before the commit
  and over the shipped snapshot in the suite. Known-bad records live in
  `audit-baseline.json` with an expiry date, so an allowance shrinks instead of
  becoming permanent.
- Fix: the dsh feed recorded `installTest verdict=unknown` as `fail`. Unknown is
  the absence of evidence, not a negative one; those checks are `unsupported`
  now. The 14 components affected in the 2026-12-06 snapshot are re-derived by
  the next daily scan, which is what this wheel ships.
- Fix: the README's coverage paragraph said the store held 1,504 components
  (75 MCP Registry, 249 npm, 659 PyPI, 521 dsh). It held 4,590 (474 / 2,932 /
  663 / 521). The paragraph that exists to state our limits was itself wrong by
  a factor of three, and a test now pins all five numbers to the snapshot.
- Fix: 45 dsh records were `pass-with-findings` on the strength of a declared
  commit alone -- the install test and the security record were both missing, so
  nothing about the plugin had been evaluated. A commit hash says which tree was
  named, not whether anything was checked. They are `unsupported` now; the 285
  records with a clean install test and a clean static scan keep
  `pass-with-findings` and carry the artifact-unverified caveat in L2.0.
- `canari-toolset-digest` and `python -m canari` had no tests at all; they have
  nine and one, and the first one is at 100% line coverage.
- Fix: the README listed three MCP tools. The server has exposed four since
  `receipt_lookup` landed, and that is the only one that works without a local
  store. A test now pins the list to `mcp_server.TOOLS`, in both directions.
- Fix: `verify_bundle` could not verify what `receipt_lookup` returns. It took
  only a path and required a `key_path`, so an agent holding the bundle object had
  to write a temp file and find the key the server had just used itself. It now
  accepts the object inline and falls back to the store's `public_key.json`.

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
