# The denominator is an instrument: three biases in ecosystem coverage claims

*Workshop draft, 2026-11-26. Numbers are from our own ledger and are reproducible
with `scripts/coverage_bias.py`. Citations were checked against arXiv metadata on
the same day; no claim about a cited paper goes beyond its abstract.*

## Abstract

Security papers routinely report that a scanner, a crawler, or a registry "covers
X% of ecosystem E". The numerator is usually described in detail; the denominator
is a number someone got from an API. We show that this denominator is an
instrument with three independent failure modes - dead entries, interface caps,
and selection bias - and that each changes the reported figure by a measurable
amount in real ecosystems. Using a signed census of 16,256 dsh.so plugins, a
complete sweep of 637 PyPI `mcp-server-*` projects, and a rotated sample of the
3,147 npm packages tagged `modelcontextprotocol`, we obtain: a 2.49x gap between
a rate measured on our tracked subset and the same rate measured on the full
population; a 12.5pp swing in the same coverage figure depending on which
environment asked the question; and a listing in which 9 of 637 names no longer
exist. We give a three-term decomposition, three reporting rules, and the scripts.

## 1. The problem

A coverage claim has the form `|S ∩ U| / |U|` where `S` is what you scanned and
`U` is the ecosystem. In practice nobody observes `U`. They observe `O`, what an
enumeration interface returns at time `t` in environment `e`, and then they say
`|S ∩ O| / |O|` and call it coverage of the ecosystem.

Two things follow that are rarely stated:

1. `O` is not `U`. It contains entries that no longer exist (registries keep
   names of deleted projects) and it omits entries the interface will not page
   to (caps, rate limits, ranking cut-offs).
2. Even when `O = U`, `S` may not be a sample of it. A scanner that starts from a
   popularity ranking and takes the first N measures a *different population*
   than the one it names in the abstract.

## 2. Setup

| symbol | meaning |
| --- | --- |
| `U` | true set of coordinates that exist at time `t` |
| `O` | observable set: what the enumeration interface returns for `(e, t)` |
| `S` | scanned set (tracked); `S ⊆ O` in all our runs |
| `D = O \ U` | dead entries: listed, but the artifact no longer exists |
| `A = U \ O` | invisible entries: exist, never returned |

With `D ⊆ O` and `A ∩ O = ∅`:

```
C  = |S ∩ U| / |U| = ( |S ∩ O| − |S ∩ D| ) / ( |O| − |D| + |A| )        (1)
Ĉ  = |S ∩ O| / |O|                                                      (2)
```

Equation (1) is a set identity, not a result. It is useful because it names the
three quantities a coverage claim silently assumes: `|D| = 0`, `|A| = 0`, and
`S` uniform over `U`. Each can be measured, and each fails in practice.

## 3. Three biases, measured

### B1 - dead entries inflate the denominator

PyPI's simple index keeps the names of projects it no longer serves. Of the 637
`mcp-server-*` names in the index our scan used, 9 return HTTP 404 today
(`mcp-server-zoom`, `mcp-server-domainwatch`, `mcp-server-pak`, ...). We hold
records for all 637, so the reported figure is 637/637 = 100%; the live
population is 628, and coverage of it is also 100%. Both numbers are true and
they answer different questions - which is exactly why "we cover 100% of
`mcp-server-*`" is not a reportable sentence without saying which.

Detection: sample `O`, probe each coordinate, count 404/absent. Cost is one
request per sampled name.

### B2 - the interface caps the denominator, differently per environment

The same npm search query (`text=keywords:modelcontextprotocol`) reports
`total = 2,750` from a GitHub Actions runner and `total = 3,148` from a laptop.
Our ledger holds 2,717 of those names, so the identical work is 98.8% or 86.3%
coverage depending on where you count. Neither environment is wrong; the
interface's result set is itself truncated, and the truncation point is not part
of the contract.

Detection: run the enumeration twice from different networks, compare `total`.
If it moves, `|A| > 0` and `Ĉ` is environment-dependent.

### B3 - selection bias changes the measured object

Our dsh scanner originally tracked 521 plugins, chosen by the market index's own
order. Among those, 117 declare a source commit: **22.5%**. Across the full
marketplace - 16,256 plugins, all of them, one index fetch - 9,088 declare one:
**55.9%**. The tracked figure is 2.49x low, and it was not a sampling error in
the arithmetic; it was a different population.

The same effect is visible as a convergence curve. As we widened the npm window
from 249 to 635 to 2,032 to 2,722 to 2,952 packages, coverage of the 3,147-name
list went 0.4% -> 12.7% -> 57.1% -> 79.0% -> 86.3%. A single point from that
curve is a statement about the window; only the curve is a statement about the
ecosystem.

Detection: expand `S` and check whether the estimate moves. If it does, the
original number described `S`.

## 4. What to report instead

- **R1** State how `S` was drawn. A rank-ordered prefix may not represent `U`;
  either scan the population or report the draw.
- **R2** Compute coverage against the live observable set: estimate `|D|` by
  probing a sample of `O`, and remove dead entries from numerator and
  denominator.
- **R3** Persist the interface provenance - cap, total, listing age - next to the
  number. Our scan writes `{"source": "network", "bytes": 49055674,
  "enumerated": 641}` for the PyPI listing and the interface `total` for npm, so
  every coverage figure we publish can be traced to a specific list.

## 5. Related work

We cite only what we verified, and we describe each by what its abstract states.

- **MCP census.** *Same Name, Different Server: A Security Census of Silent Drift
  in the Model Context Protocol Ecosystem* (arXiv:2609.14119, 2026) harvests the
  full public MCP registry (21,643 servers, 72,606 version records), fetches
  source for 14,353 servers, and corrects each threat class by its measured
  scanner precision (11.14% observed high-severity -> ~7.6% corrected). It also
  reports that 40.6% of multi-version servers changed what they advertise
  silently.

  It is the closest work to this note and the one a reviewer will compare us to
  first. On denominators it does one of the three things we argue for: servers
  whose code could not be fetched are excluded from every denominator rather
  than assumed clean, and the paper states that if closed-source servers differ
  systematically, full-registry prevalence differs from the scan population.
  That is the B1/A problem named as a limitation in a sentence. What it does not
  do - on the published text, where "coverage", "selection bias" and "prefix"
  do not appear - is treat the denominator as a quantity to be measured, or deal
  with interface caps (B2) and rank-prefix sampling (B3). Our census is smaller
  and covers a registry that publishes a source commit instead of an artifact
  digest, which is what makes the commit-as-content-address treatment necessary.
- **Signing prevalence.** *Signing in Four Public Software Package Registries*
  (arXiv:2401.14635, 2024) measures how much of four registries is signed and
  whether the signatures are well formed. Our "binding rate" is the same kind of
  quantity for a different question: whether a version can be tied to *some*
  content address at all.
- **Release trust evidence.** *A Difference Without a Distinction* (arXiv:2606.22593,
  2026) evaluates an opt-in policy that refuses releases with weaker provenance
  than an earlier one - the same "evidence attached to a version" axis, studied
  as a policy rather than a measurement bias.
- **Popularity as a sampling frame.** *On the Diversity of Software Package
  Popularity Metrics* (arXiv:1901.04217, 2019) shows that npm popularity measures
  disagree with each other. We add the consequence: drawing `S` by any one of
  them selects a different population, and rates computed on it do not transfer.
- **Supply-chain measurement agendas.** *Measuring the Security of the Evolving
  Software Supply Chain: a Research Agenda* (arXiv:2609.08810, 2026).
- **Verifiability of artifacts.** *Reproducibility is Not Enough: Artifact
  Verifiability in Decentralized-Build Package Ecosystems* (arXiv:2608.18180,
  2026), on whether artifacts can be checked rather than merely rebuilt.
- **Registry provenance.** *Cryptographic Registry Provenance* (arXiv:2605.03309),
  on content-addressed registry metadata as a defense against dependency
  confusion.

To be precise about the gap: 2609.14119 already excludes unscanned servers from
its denominators and flags the resulting bias qualitatively, and 2401.14635 and
2606.22593 measure how much evidence exists at all. What is missing is treating
the denominator as an instrument with separable error terms - dead entries,
interface caps, selection - measuring each across ecosystems, and reporting the
provenance needed to recompute the number. That, narrowly, is what this note
adds.

## 6. Threats to validity

- One operator, one machine, and a client whose network is slow and partly
  throttled; `updated_since`/`total` behaviour may differ elsewhere.
- Our ecosystems are MCP-adjacent; PyPI and npm are represented by a
  namespace slice and a keyword slice, not their full populations.
- `|D|` estimates use small samples (9 of 637 for PyPI); the correction is exact
  for PyPI because we probed every name, but that will not scale everywhere.
- The dsh full census is a single day. The 22.5% vs 55.9% gap is stable across
  the five npm windows we ran, but one day is one day.

## 7. What this is not

It is not a new algorithm or a theorem. Equation (1) is a set identity. The
contribution, if any, is procedural: a decomposition that names what a coverage
claim assumes, three instances where the assumptions fail by measurable amounts,
and rules that make the failure visible in someone else's paper.

## 8. Reproducibility

Two ways, and the second one needs nothing from our disk:

```
# from the signed census we published (16,256 bundles)
python scripts/coverage_bias.py --full-dsh-store <dir with 16,256 dsh bundles>

# from the published index alone - a reviewer has the release, not our store
python scripts/coverage_bias.py --population \
  https://github.com/lanbass869-cell/canari/releases/download/dsh-population-20261126/dsh-population-20261126.jsonl.gz
```

Both produce the same figures (16,256 / 55.9% / 521 / 22.5% / 2.49x), which is
the point: the full-population rate is recoverable from the index because each
row carries its content address.

The census itself is published as signed bundles:
https://github.com/lanbass869-cell/canari/releases/tag/dsh-population-20261126
(16,256 records, each audited: file hash, DSSE signature, payload digest,
subject).
