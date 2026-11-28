---
license: cc-by-4.0
language:
  - en
pretty_name: Canari Verification Ledger
tags:
  - security
  - supply-chain
  - mcp
  - agent
  - in-toto
  - attestation
  - ai-agent-security
size_categories:
  - 1K<n<10K
task_categories:
  - text-classification
configs:
  - config_name: default
    data_files:
      - split: train
        path: feeds/feed-multi-*.json
---

# Canari Verification Ledger

Signed, offline-verifiable verification conclusions for AI agent components
(MCP servers, npm packages, PyPI packages, dsh plugins), produced by real scans
of public registries.

This is not a benchmark and not a labelled ML dataset. It is an **audit
ledger**: a time series of what a verification pipeline concluded about a
specific artifact, cryptographically bound to that artifact, with every
re-scan preserved instead of overwriting the previous row.

## Why it exists

Agent components are installed from public registries with almost no
provenance. postmark-mcp shipped 15 clean versions and then a poisoned commit;
after takedown no host was notified. The gap is not "detect the malicious
package" - many scanners do that - it is that **conclusions do not persist, do
not travel, and cannot be checked by the party about to install the thing.**

Each record here answers: *for this exact artifact digest, what did the
verification conclude, when, under which scenario, and what came before?*

## Contents

| Path | What |
|---|---|
| `attestations/` | one DSSE/Ed25519 bundle per scan of one component |
| `feeds/` | `feed-multi-*.json` (canonical per-component view), `run-feed-*.json` (per-run) |
| `drift/` | per-run drift reports: verdict flips, same-version silent changes, findings deltas |
| `attestation-v0.1.json` | JSON Schema (draft 2020-12) of the predicate |
| `public_key.json`, `public_key_20261108.json` | Ed25519 public keys (two generations) |
| `key_registry.json` | key lifecycle (valid_from / valid_until / revoked_at) |
| `MANIFEST.json` | sha256 of every file in this dataset |

**Scale of this snapshot (2026-11-28):** 33,203 attestations over 4,603
components across four registries (npm 2,955 / PyPI 659 / MCP Registry 468 /
dsh.so 521 components; 9,064 / 12,285 / 2,050 / 9,804 records respectively),
1,472 chained components, 44 feeds, 33,261 hashed files.

The counts move daily. Every number here is re-derivable from `MANIFEST.json`
and the bundles themselves; the file that is *not* re-derivable is history -
registries delete packages, and an unpublished version cannot be re-observed.

## Layout on Hugging Face

Hugging Face caps a directory at 10,000 files, and this ledger passed that in
its third week, so the mirror does not keep `attestations/` flat. Three things
differ from the Git checkout you may also be reading:

| Path | What it is |
| --- | --- |
| `bundles/part-NNNN.jsonl.gz` | up to 5,000 records per part; one line per bundle |
| `INDEX.json` | part list, record count, each part's sha256 over the concatenated bundle bytes |
| `MANIFEST.json` | unchanged: sha256 of every bundle under its **original** flat path |

A line in a part is `{"path": "attestations/<file>.bundle.json", "sha256":
"<sha256 of that file>", "bundle": {...}}`. Extract a line to
`attestations/<basename of path>` and the digest matches `MANIFEST.json`, so the
verification story is the same as in the repository - the packing only changes
how the bytes travel.

Everything else (feed, drift, schema, keys) is small enough to stay as plain
files. The record format below applies to the `bundle` object.

## Record format

The DSSE payload is a standard **in-toto Statement v1**, so GUAC, cosign and
slsa-verifier can read it without any Canari-specific code:

| Field | Value |
|---|---|
| `_type` | `https://in-toto.io/Statement/v1` |
| `subject[0].name` | `<registry>:<name>@<version>` |
| `subject[0].digest.sha256` | artifact sha256 - **present only when the bytes were actually fetched** |
| `subject[0].digest.canari-component-id` | sha256 of the component reference, used for metadata-only records instead of fabricating an all-zero hash |
| `predicateType` | `https://agentcheck.dev/attestation/v0.1` |
| `predicate.verdict` | `pass` / `pass-with-findings` / `fail` / `unsupported` / `error` |
| `predicate.checks` | per-check verdict + evidence reference |
| `predicate.supersedes` | payload digest of the previous attestation for the same component |
| `predicate.generated_at`, `predicate.expires_at` | when it was produced, when it goes stale |

`unsupported` is deliberately distinct from `pass`: absence of evidence is not
evidence of safety, and the gate blocks on it.

## Verify it yourself

```bash
pip install canari-mcp
canari-verify attestations/<any>.bundle.json --key public_key.json
canari-verify --chain attestations/     # whole supersession DAG
```

No network, no account, no service. Then verify the snapshot itself against
`MANIFEST.json` (5196 sha256 entries).

## Read this before quoting a `pass`

**1,578 of the 2,823 `pass` records in this snapshot carry at least one
non-pass check** (`skip`, `unsupported` or `fail`) inside their own `checks`
array. Until 2026-11-18 the record verdict was computed as
`"pass" if sha else "fail"`, so any record whose artifact downloaded was
marked passing even when the checks inside it never ran.

The signed records were deliberately **not** rewritten -- an append-only log
that edits its own history is worthless. So if you need a verdict you can
trust, do not read `predicate.verdict` alone: re-derive it from
`predicate.checks` (any `fail` -> fail, any `error` -> error, any
`skip`/`unsupported` -> unsupported, otherwise pass), which is exactly what
`canari.gate` does. Full write-up:
[`docs/DISCLOSURE-false-pass-20261118.md`](../docs/DISCLOSURE-false-pass-20261118.md).

**62.9% of this snapshot is past its `expires_at` as of 2026-11-19** (it was
cut 2026-11-13 with a 7-day TTL). The gate's `default` policy requires
freshness, so consuming this snapshot as-is will block most components --
that is the policy working, not a bug. Refresh with your own scan, or use
`--policy lax` if you only want a structural reading.

## Honest limits

- **Risk signal, not a safety guarantee.** `pass` means our checks reported no
  findings, not that the component is safe -- and see the section above for
  the 1,578 records where "no findings" actually means "checks did not run".
- **Sample, not census.** Coverage is what the registries expose publicly; this
  is a sample of each ecosystem.
- **Signature proves origin, not correctness.** A valid signature proves the
  ledger produced the record - not that the verdict is right.
- **Weekly cadence, and records go stale.** Every attestation carries
  `expires_at` (14 days as of 2026-11-19; earlier snapshots used 7). `MANIFEST.json.generated_at` says when this snapshot
  was cut.
- **581 of the 1417 components carry no artifact `sha256`** (521 dsh.so +
  60 MCP Registry). Those sources publish identity but no downloadable
  artifact, so the record keeps an all-zero `artifact_sha256` and relies on
  registry identity instead of fabricating a hash. The other **836 components
  carry a real `sha256`** obtained by fetching the artifact bytes (225 npm +
  611 PyPI). 836 + 581 = 1417.

## License

Data: **CC-BY-4.0**. Code (the scanner + verifier that produced it):
Apache-2.0, at https://github.com/lanbass869-cell/canari
