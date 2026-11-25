---
title: "Canari: signed, offline-verifiable evidence for AI agent components"
tags:
  - Python
  - security
  - supply chain
  - attestation
  - agent
authors:
  - name: Zijie Wang
    orcid: "0009-0006-0462-0348"
    corresponding: true
    affiliation: "1"
affiliations:
  - name: Independent
    index: 1
date: 24 November 2026
bibliography: paper.bib
---

# Summary

AI agents install third-party components -- MCP servers, skills, plugins -- that
execute with the user's privileges. The decision to install is usually made from
a registry listing and a scanner's verdict, and neither survives the trip: a
listing is not evidence about the artifact, and a scanner's verdict is a message
from a service the installer has to trust.

Canari records what was observed about a component, signs the record, and lets
anyone verify it offline with a public key. A record binds the observation to the
artifact's SHA-256, names the evidence behind each check, and expires. Records
are never overwritten: a re-scan supersedes the previous record, so a verdict that
flips stays visible instead of disappearing. The same pipeline runs across four
registries (npm, PyPI, the official MCP registry, and dsh), which is what makes a
component's history comparable across ecosystems rather than within one.

`canari-mcp` ships a snapshot of 897 current records and exposes three tools over
the Model Context Protocol: look up a component, verify a bundle offline, and
summarise what the store covers. The full history -- 6,958 records -- is published
as a CC-BY-4.0 dataset with a signed manifest.

# Statement of need

An installer of an agent component faces a question that no registry answers:
what has actually been observed about these bytes, who observed it, when, and is
that still true? Registries describe packages; they do not certify them. The
official MCP registry's server schema has no signature, attestation or provenance
field, and a publisher's own listing cannot be distinguished from a copy of it.
The industry's own threat list names the consequences: insufficient audit and
telemetry, and privilege that creeps past what was reviewed [@owaspmcp2025].

Scanners answer a different question. They judge a component (does this skill
contain a prompt injection?) and emit a verdict, but the verdict travels as a
message: the consumer trusts the scanner's service, its database and its
availability. That is a reasonable design for a product and a poor substrate for
research, where a measurement is only as good as one's ability to re-derive it
later.

The software is aimed at two audiences. Researchers studying agent supply chains
need a reproducible substrate: records that can be re-verified years later
without the producer being online, and a history that cannot be silently
rewritten. Operators deciding whether to run a component need a decision they can
check rather than a badge.

# State of the field

Three families of tools touch this space, and none of them does artifact-bound
verification across ecosystems.

*Scanners* judge content. NVIDIA SkillSpector, Cisco's skill-scanner, Snyk's
agent-scan and repo-forensics each implement substantial detection, and several
publish research alongside the code. Their output is a verdict about a scan, not
a signed statement about an artifact, and their records are not designed to be
re-verified by a third party after the fact.

*Observers* publish signed conclusions about live endpoints. MCP Checkup reports
a large body of signed evidence about MCP endpoints -- 443,640 signed results as
of November 2026, self-reported -- with published Ed25519 keys and an offline
verifier. That is the closest existing work, and it verifies a different object:
reachability, transport, authentication metadata and whether a tool set changed.
It does not bind to package bytes, and it does not cover npm, PyPI or dsh.

*Enforcement points* act on verdicts. WARDEN [@warden2026] vets tool definitions before they
reach a model and states plainly that its verdicts are unsigned diagnostic
records, not compliance attestations; agentgate consumes evidence and enforces
policy. Both are natural consumers of a signed record rather than producers of
one.

Rather than invent a fifth digest format, Canari implements the published
`mcp-tool-set-digest/1` specification [@toolsetdigest2026] (92/92 conformance vectors, plus 300
randomly generated tool sets compared against the reference implementation with
no mismatches) and projects its records into the registry's proposed
security-scan receipt shape. The contribution is the record itself: artifact
binding, supersession history, and one pipeline across four registries.

# Software design

The record is a DSSE envelope [@dsse] whose payload is an in-toto Statement v1
[@in_toto2019], signed
with Ed25519. Canonicalisation follows JCS [@rfc8785] with NFC normalisation, so a
re-serialised payload produces the same bytes. Three decisions carry most of the
weight.

*Supersede, do not overwrite.* A new scan writes a new record that points at its
predecessor's digest. A verdict flip is therefore an event in the history, not a
correction of it, and an old record stays verifiable as what was believed then.

*Fail closed at the decision, not at the message.* The install gate blocks when
nothing was verified. A record whose only check is "the name exists in a
registry" is reported as inconclusive; `clean` is emitted only when artifact
bytes were hashed. The same rule is enforced in the adapter that projects a
record for another tool.

*Coverage is stated, not implied.* Each check names the evidence behind it and,
where relevant, the comparison corpus it used. A tool-set digest over an
incomplete page sequence is not produced at all -- the probe follows pagination to
the end, and a partial read is reported as such rather than hashed. The same rule
shows up in the shipped snapshot: of its 897 records, 831 (92.6%) carry an
artifact SHA-256 subject digest -- every record that carries a verdict does --
and the remaining 66 are `unsupported`, meaning only that the name was present in
a registry. Those 66 are reported as inconclusive, never as clean.

The shipped snapshot and the published dataset are deliberately different
artifacts: the snapshot contains only currently valid records (897 of 897
unexpired at release), while the dataset keeps every record ever signed,
including expired ones, so a measurement can distinguish "not observed" from
"observed and since expired".

# Research impact statement

The dataset is the research contribution: 6,958 signed records over four
registries, each independently verifiable with a published key, published under
CC-BY-4.0 with a signed manifest and a stable pointer to the current record per
component. Studies of this ecosystem currently reconstruct their own corpora:
registry-description staleness has been measured over 89 days [@bharti2026stale],
and tool poisoning has been measured across frameworks [@shaikh2026poisoning], and independent censuses of the
registry exist as ad-hoc repositories. A verifiable substrate makes such work
re-runnable rather than merely reproducible in principle.

Realised external use so far is one merged integration: the WARDEN project
accepted a dependency-free adapter that lets its firewall consume a signed
record (upstream pull request #15, merged by the WARDEN maintainer and shipped in
its v0.39.0 release; the tests
that accompanied it were written by that maintainer and applied to this
software's output format, 37 of 37 passing in their CI on Node 20, 22 and 24).
A second, different kind of use: an audit of the official MCP Registry produced
with this pipeline -- 274 entries pointing at a package version that could not be
installed -- was credited by the registry maintainers as the basis for a daily
upstream existence sweep across npm, PyPI, NuGet and crates.io, and for catalogue
remediation of the affected entries. That is early, and the
statement is sized accordingly: the near-term significance is that the records
can be checked by someone who does not trust the recorder, which is the property
empirical work on this ecosystem needs and currently lacks.

# Acknowledgements

The `mcp-tool-set-digest/1` specification and its reference implementations are
by the WARDEN project; this work implements that specification rather than
defining one. Conformance vectors are redistributed unmodified under their
licence.

The archived release described here is deposited at Zenodo under DOI
`10.5281/zenodo.24494977` (source archive of tag `v0.1.7`).

# References
