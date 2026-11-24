# Changelog

All notable changes to this project are recorded here. Versions correspond to git
tags and to the GitHub releases; a tag is only cut after CI is green on it.

## Unreleased

- Archived release: Zenodo DOI [10.5281/zenodo.24494977](https://doi.org/10.5281/zenodo.24494977)
  for tag `v0.1.7` (source tree, 24,983,717 bytes).
- The WARDEN project merged our integration (`integrations/canari/`, upstream pull
  request #15) so its firewall can consume a signed record directly.
- `paper.md` and `paper.bib` in the repository root.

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
