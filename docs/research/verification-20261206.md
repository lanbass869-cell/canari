# Verification log - 2026-12-06

What was checked against the thing itself, rather than against our idea of it.
Every line names the method, so a reader can repeat it.

## Published surface

| claim | method | result |
|---|---|---|
| every published record is retrievable and authentic | walk `population/all.jsonl.gz`, fetch each bundle, check `bundle_sha256` against the index, verify the DSSE/Ed25519 signature with the key `latest.json` points at | **4,630 / 4,630**, 0 failures, 8 threads, 323 s |
| a stranger with no local store can verify one record | MCP `receipt_lookup(evidence=true)` -> `verify_bundle(bundle=...)` on the returned envelope | ok=true, signature_ok=true, verdict=pass (pypi `mcp-server-fetch`) |
| the landing page's install command works | read the page, run what it says | `pip install canari-mcp` (unpinned since this date; it said `==0.1.4`) |

## The package

| claim | method | result |
|---|---|---|
| the wheel works on install, not only in the source tree | `python -m build`, fresh venv, `pip install <wheel>`, run from there | 16 console scripts `--help` exit 0; 4,590 bundled bundles verify, 0 failures, 0.7 s |
| the MCP server starts and answers | stdio handshake against the installed wheel | `canari 0.1.9`, protocol `2025-06-18`, four tools |
| every shipped command exits 0 when it succeeds | ran each command's success path | all pass; `canari-monitor` did **not**, and was fixed (its `main()` returned a dict, which `sys.exit()` turns into exit 1) |

## The hooks

| claim | method | result |
|---|---|---|
| the README's pre-commit snippet works as written | `repo: https://github.com/lanbass869-cell/canari`, `rev: v0.1.8`, real clone | installed and passed |
| the gate blocks a failing package and skips unknown ones | unit tests + `pre-commit try-repo` | unknown = skip (0), blocked = 1 |

## Interop

| claim | method | result |
|---|---|---|
| we ingest a real scanner's output | SkillSpector 2.13.8 (`--no-llm`) on a deliberately unsafe sample skill | 7 rules / 8 results in, 9 checks out, verdict fail, rule ids preserved; fixture kept in `tests/fixtures/sarif/` |

## Robustness

| claim | method | result |
|---|---|---|
| malformed input is a sentence, not a traceback | 13 hand-written cases against the installed wheel + ~1,600 generated cases (hypothesis) | 5 real defects found and fixed: JSON array as a bundle, empty store reported as a quiet week, corrupted bundle crashing the audit, `package.json` containing `0`, non-object JSON in the manifest parser |
| the append-only log detects rewriting | init -> append -> seal -> audit -> edit one record on disk -> audit | `REWRITTEN: prefix root at signed size 2 no longer matches`, exit 2; restore -> ok |
| identity claims round-trip | `canari-identity clusters/sign/verify` over the shipped snapshot | 2,224 clusters signed, 2,224 verified, 0 failed |

## Data semantics

| claim | method | result |
|---|---|---|
| a record's verdict follows from its own checks | recompute every shipped record with `policy.recompute_verdict` and compare | 4,260 of 4,590 reproduce; **330 dsh records do not** (they say `pass-with-findings`, the published fold says `unsupported`) |
| why they do not | read the two rules | `policy.recompute_verdict` treats any `unsupported` check as unresolved; `baseline`'s dsh branch excludes `L2.0_ARTIFACT_UNVERIFIED` because that registry never hashes bytes. Two rules, one corpus -- exactly what `policy.py` says must not happen |
| is any of it inflation | split the 330 by their checks | 285 have a clean install test and a clean static scan (defensible: something was evaluated, bytes were not hashed); **45 had only a declared commit** -- nothing evaluated. Those 45 are `unsupported` as of this date |

The 285 are a known difference between the fold and the dsh branch, not a
silent one: `policy.attribution()` reports them as `different_build` (or
`mismatch` once the build digest stops moving). Closing it means teaching the
fold about declared limitations and bumping the policy version, which changes
`policy_digest` for every existing record -- a decision for a release of its own,
not a patch.

## Two receipt paths, two answers

`canari-receipt` can answer from the local store or from a published index, and
the two say different things about the same record:

| path | what it returns | for a record binding no bytes |
|---|---|---|
| `--registry X --name Y` (local store) | a registry #1404 receipt, which requires `scanned_artifact_digest` | refuses: `this record binds to no content digest`, exit 3 |
| `--population <index>` | the index row's pointer (`attestation_envelope_digest` + `evidence_bundle`) | works, exit 0 |

Neither is wrong: #1404 makes the artifact digest mandatory, and 890 of the 4,630
rows (all of mcp-registry, most of dsh) have no digest to offer, so the store
path can only refuse. The index path answers with a pointer to signed evidence
instead of pretending to be a #1404 receipt. Worth knowing before concluding
"the receipt tool is broken for dsh" -- it is not, it is answering a different
question on a different path. Read the docs carefully; I did not, twice.

## Release mechanics

| claim | method | result |
|---|---|---|
| the signed asset set is self-consistent | verify `release-assets/SHA256SUMS.sig` with `release-assets/release_public_key.json` | passes, **after** adding `release-assets/** -text`; with `core.autocrlf=true` a Windows checkout rewrote the file to CRLF and the signature failed while CI stayed green |
| a release can be built and signed from a clean clone | build wheel, sign, verify with the new key | wheel 15,074,938 B, signature verifies, `SHA256SUMS` and wheel digest agree |

## Not verified here

- `canari-baseline` and `canari-monitor` at full scale: both probe third-party
  npm packages and endpoints. Only small bounded runs were executed
  (`--limit 3`, `--limit 2 --report-only`); a full sweep needs a decision about
  outbound traffic, not just a command.
- `snyk-agent-scan` interop: its default path uploads component content to a Snyk
  endpoint, so it was not run.
- Model behaviour: `canari-mcp-gate` was exercised up to "the child was started";
  whether a host's model actually calls the tools is a separate experiment.
