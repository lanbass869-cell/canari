# Contributing

Thanks for looking. This is a small project with a narrow contract, so the most
useful thing you can do is tell us where the contract does not hold.

## Reporting

- **Bugs and wrong conclusions** - open an issue with the command you ran, the
  record or bundle you ran it on (or a link), and what you expected. A record
  that verifies when it should not is a security bug: see `SECURITY.md` for how to
  report that privately instead.
- **A component that is missing, stale, or misclassified** - an issue naming the
  registry, the component, and what you observed is enough. Do not paste private
  scan output.

## Before you send a pull request

```
pip install -e ".[dev]"
python scripts/quality_gate.py
```

That single command is the same set CI enforces: lint, tests on the supported
interpreters, line coverage and mutation kill rate. `pytest tests` alone is not a
substitute - it skips the coverage and lint gates.

If your change touches a record format, a digest, or a verification path, also
run the conformance vectors under `tests/` that exercise them; a change that
makes a previously verifiable bundle stop verifying is not a compatible change.

## What this project will not accept

These are contract decisions rather than style preferences:

1. **No LLM calls in the scan, signing, or verification path.** Everything that
   produces or checks a record must be deterministic and runnable offline.
2. **No rewriting history.** A new observation supersedes the previous record; it
   never overwrites or deletes it. A pull request that mutates an already
   published record will be declined.
3. **No fail-open.** A decision that cannot be justified by a verified record must
   refuse, and must say `unknown` rather than `clean`.
4. **No new digest format** unless it is a published specification implemented
   byte-for-byte, with conformance vectors.

## Licensing

Contributions are accepted under the Apache License 2.0, the licence of the
repository.
