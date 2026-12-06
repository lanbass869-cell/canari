### What this release is

0.1.8 shipped the pre-commit gate. 0.1.9 is what came out of using it, and of
looking at the data it reads.

**Unknown stopped being reported as bad.** The dsh feed turned
`installTest verdict=unknown` into `fail`, so 14 components were published as
failing on the strength of a record whose own evidence said nothing had
concluded. Unknown is the absence of evidence. Those checks are `unsupported`
now, and the wheel carries the snapshot from the next daily scan, after the
re-derivation.

**A check that inspects nothing no longer looks like a check that passed.** The
first version of the new store audit globbed `<store>/*.bundle.json`, found zero
files (this repository keeps them one directory down), and reported "0
violations". It now recurses and refuses to pass on an empty store.

### New: `canari-audit-store`

Schema validation asks whether a record is well formed. This asks whether it
makes sense:

```
canari-audit-store --store dataset --latest-only
```

- a failing check whose evidence says the upstream did not conclude
  (`verdict=unknown`, `state=unknown`, `inconclusive`)
- a `fail` verdict with no failing check, a `pass` verdict hiding one
- `host.class`, `verdict`, `artifact_sha256` or timestamps outside what the
  schema allows

`--latest-only` audits the newest bundle per component, which is the view a
consumer reads. The dataset is append-only; auditing all 47,506 bundles would
re-report 359 historical records forever, including ones already corrected.

Known-bad records are listed in `audit-baseline.json` with an expiry date. A
baseline that stops matching is reported so the line gets deleted; an expired
one stops covering. Allowances shrink, they do not become furniture. The daily
scan runs the audit before it commits, and a test runs it over the snapshot in
this wheel.

### Fixed: `--host-class` on ingest

`canari-ingest-sarif` wrote `host.class = "mcp"` into every report it ingested.
A SkillSpector skill scan and a bandit package scan both came out claiming to be
an MCP server. The schema had five values and the writer could reach one.

`--host-class` now selects it, validated against the schema enum, defaulting to
`generic` because an ingested report genuinely does not say what was scanned.

### Interop is checked against the scanner, not against us

`tests/fixtures/sarif/skillspector-2.13.8-sample-skill.sarif` is an unmodified
report from SkillSpector 2.13.8 (PyPI, NVIDIA) run with `--no-llm` on a
deliberately unsafe sample skill: 7 rules, 8 results, a YARA hit, two findings on
one line. Ingesting it must still produce 9 checks, verdict `fail`, with the
scanner's own rule ids (P1, RA1, YR4, PE3) intact in the evidence.

### Fixed: the coverage paragraph said 1,504; the store held 4,590

| | said | measured |
|---|---|---|
| components | 1,504 | 4,590 |
| MCP Registry | 75 | 474 |
| npm | 249 | 2,932 |
| PyPI | 659 | 663 |
| dsh | 521 | 521 |

`tests/test_readme_store_counts.py` pins all five numbers to the snapshot, so the
paragraph that exists to state our limits cannot drift again without failing the
build.

### Not in this release

No new digest format, no new claim about adoption. Stars, forks and watchers are
still zero. `docs/metrics/traffic-probe.json` still records the 403 that makes
traffic unreadable without an admin-scoped token.