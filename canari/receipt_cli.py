# -*- coding: utf-8 -*-
"""receipt_cli.py - canari-receipt: emit a registry security-scan receipt.

    canari-receipt bundle.json --policy default
    canari-receipt --registry npm --name express        # newest record
    canari-receipt --registry npm --name express --version 5.0.0
    canari-receipt --registry npm --name express --meta # server.json _meta
    canari-receipt --registry dsh-registry --name aegis --population dsh.jsonl.gz

The output uses the field names from modelcontextprotocol/registry #1404, so a
consumer that implements that proposal can read us without knowing Canari.

★2026-11-25: the second entry form exists because of the devlab rejection
(devlab-group/mcp-scanner #4). A scanner that wants a receipt should not have to
know where Canari keeps its ledger; it should be able to ask by coordinate -
the same key it already has from a package.json, a server.json or a lockfile.
"""
import argparse
import json
import sys

from canari.receipt import receipt_from_payload, registry_meta


def load_bundle(path):
    """Read one bundle file. Returns (bundle, error)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            bundle = json.load(f)
    except (OSError, ValueError) as e:
        return None, "cannot read bundle: %s" % e
    if not isinstance(bundle, dict) or not isinstance(bundle.get("payload"), dict):
        return None, "bundle has no payload"
    return bundle, None


def find_bundle(store, registry, name, version=None):
    """Newest signed record for (registry, name[, version]) in a store.

    Returns (path, bundle, error). `store` is the directory that contains
    `attestations/` (the same value canari-gate takes), not the attestations
    directory itself - one resolution rule for every CLI.
    """
    from canari.consumer import latest_attestation
    hit = latest_attestation(store, registry, name, version=version)
    if hit is None:
        want = "%s:%s%s" % (registry, name, ("@" + version) if version else "")
        return None, None, ("no attestation for %s in store %s "
                            "(turn on the scanner, or point --store at a ledger)"
                            % (want, store))
    path, _payload = hit
    bundle, err = load_bundle(path)
    if err:
        return None, None, err
    return path, bundle, None


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="canari-receipt",
        description="Project a Canari bundle into the registry #1404 receipt shape.")
    ap.add_argument("bundle", nargs="?",
                    help="path to a canari bundle JSON (omit when using --registry/--name)")
    ap.add_argument("--registry", help="registry to look up (npm, pypi, dsh-registry, ...)")
    ap.add_argument("--name", help="package/component name to look up")
    ap.add_argument("--version", help="pin to one version (default: newest record)")
    ap.add_argument("--store", help="ledger directory holding attestations/ "
                                    "(default: $CANARI_STORE, ./out, bundled snapshot)")
    ap.add_argument("--population", help="a canari-population index (.jsonl.gz) to answer from; "
                                         "covers a whole ecosystem without the ledger")
    ap.add_argument("--evidence", help="directory or http(s) base URL holding the bundles a "
                                       "population row points at; the envelope is fetched and "
                                       "checked against the row before it is inlined")
    ap.add_argument("--published", action="store_true",
                    help="use the project's published index and evidence (overrides nothing; "
                         "explicit --population/--evidence still win)")
    ap.add_argument("--policy", default="default",
                    help="gate policy label to record (default/strict/...)")
    ap.add_argument("--meta", action="store_true",
                    help="emit the server.json _meta block instead of a bare receipt")
    ap.add_argument("--json", action="store_true", help="compact single-line output")
    a = ap.parse_args(argv)

    if a.published:
        from canari.population import published_refs
        if not (a.registry and a.name):
            print("--published still needs --registry and --name", file=sys.stderr)
            return 2
        _idx, _ev = published_refs()
        a.population = a.population or _idx
        a.evidence = a.evidence or _ev

    if a.bundle and (a.registry or a.name or a.version):
        print("give a bundle path OR --registry/--name, not both", file=sys.stderr)
        return 2
    if not a.bundle and not (a.registry and a.name):
        print("need a bundle path, or --registry together with --name", file=sys.stderr)
        return 2
    if a.evidence and not a.population:
        print("--evidence only applies to --population rows", file=sys.stderr)
        return 2
    if a.population and a.bundle:
        print("--population answers by coordinate; drop the bundle path", file=sys.stderr)
        return 2

    if a.population:
        from canari import population
        try:
            _header, index = population.load(a.population)
        except (OSError, ValueError) as e:
            print("cannot read population index: %s" % e, file=sys.stderr)
            return 2
        out = population.lookup(index, a.registry, a.name, a.version)
        if out is None:
            want = "%s:%s%s" % (a.registry, a.name,
                               ("@" + a.version) if a.version else "")
            print("no record for %s in %s" % (want, a.population), file=sys.stderr)
            return 2
        if a.policy != "default":
            out["policy_profile"] = a.policy
        if a.evidence:
            try:
                row = index[(a.registry, a.name)]
                bundle = population.fetch_evidence(a.evidence, row)
            except (OSError, ValueError) as e:
                print("evidence not usable: %s" % e, file=sys.stderr)
                return 2
            out["attestation_envelope"] = bundle
            out["attestation_envelope_encoding"] = "dsse-envelope+in-toto-statement/v1"
            out.pop("attestation_envelope_digest", None)
        out = registry_meta([out]) if a.meta else out
        print(json.dumps(out, ensure_ascii=False,
                         separators=(",", ":")) if a.json
              else json.dumps(out, ensure_ascii=False, indent=1))
        return 0

    if a.bundle:
        bundle, err = load_bundle(a.bundle)
        if err:
            print(err, file=sys.stderr)
            return 2
    else:
        from canari.consumer import default_store
        store = a.store or default_store()
        _path, bundle, err = find_bundle(store, a.registry, a.name, a.version)
        if err:
            print(err, file=sys.stderr)
            return 2

    receipt = receipt_from_payload(bundle["payload"], bundle=bundle, policy=a.policy)
    if receipt is None:
        print("this record binds to no content digest (no artifact sha256, no declared "
              "commit); #1404 receipts require scanned_artifact_digest, so there is "
              "nothing conformant to emit", file=sys.stderr)
        return 3
    out = registry_meta([receipt]) if a.meta else receipt
    if a.json:
        print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
    else:
        print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())