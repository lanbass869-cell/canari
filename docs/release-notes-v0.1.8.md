### What this release adds

**A gate you can put in front of a commit.** `canari-gate` is a pre-commit hook
that reads `requirements*.txt`, `pyproject.toml` and `package.json`, and fails
only when the ledger has a record that blocks a declared package. A package with
no record is skipped. That asymmetry is deliberate: most dependencies of a normal
repository are not in any corpus, and a hook that goes red on every unknown
package gets uninstalled on day one.

**The sweep now checks what it ships.** Every scan re-verifies all 44,642
bundles in the store, and there is a test that tampers with a bundle to
prove the sweep can fail. A verification step that has never failed has not been
shown to work.

**A day that recorded 5 of ~1,430 is not a covered day.** The scan-gap check used
to ask only whether a date had any records. It now takes a `--min-day` floor, and
the watchdog fails on a short day instead of printing it and exiting 0. A lost
day also fails the run now; previously it printed and returned success, so the
catch-up dispatch behind it never ran.

### What this release does not add

No new digest format, no new claim about adoption. Stars, forks and watchers are
still zero, and `docs/metrics/traffic-probe.json` still records the 403 that
makes traffic unreadable with the automatic token.

### Data

The wheel carries the snapshot as of the build: 4,590 bundles over 4,629
components, with 1,432 components re-attested by the 2026-12-06 scan. Every
bundle is signed; the public key is `out/public_key.json`, and each scan now
verifies every one of them.