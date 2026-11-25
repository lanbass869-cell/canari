import io
p = "canari/population.py"
s = io.open(p, encoding="utf-8").read()
old = '''FORMAT = "canari-population/v1"'''
new = '''FORMAT = "canari-population/v1"

# Where the project publishes its index and evidence. Overridable so a fork or a
# mirror can serve the same shapes without patching code.
PUBLISHED_INDEX = os.environ.get(
    "CANARI_PUBLISHED_INDEX",
    "https://lanbass869-cell.github.io/canari/population/all.jsonl.gz")
PUBLISHED_EVIDENCE = os.environ.get(
    "CANARI_PUBLISHED_EVIDENCE",
    "https://raw.githubusercontent.com/lanbass869-cell/canari/main/dataset/attestations")


def published_refs():
    """The default (index, evidence) pair, so `--published` needs no arguments."""
    return PUBLISHED_INDEX, PUBLISHED_EVIDENCE'''
assert old in s
s = s.replace(old, new, 1)
io.open(p, "w", encoding="utf-8", newline="\n").write(s)

p = "canari/receipt_cli.py"
s = io.open(p, encoding="utf-8").read()
old = '''    ap.add_argument("--evidence", help="directory or http(s) base URL holding the bundles a "
                                       "population row points at; the envelope is fetched and "
                                       "checked against the row before it is inlined")'''
new = '''    ap.add_argument("--evidence", help="directory or http(s) base URL holding the bundles a "
                                       "population row points at; the envelope is fetched and "
                                       "checked against the row before it is inlined")
    ap.add_argument("--published", action="store_true",
                    help="use the project's published index and evidence (overrides nothing; "
                         "explicit --population/--evidence still win)")'''
assert old in s
s = s.replace(old, new, 1)

old = '''    if a.bundle and (a.registry or a.name or a.version):'''
new = '''    if a.published:
        from canari.population import published_refs
        _idx, _ev = published_refs()
        a.population = a.population or _idx
        a.evidence = a.evidence or _ev

    if a.bundle and (a.registry or a.name or a.version):'''
assert old in s
s = s.replace(old, new, 1)

old = '''    if a.evidence and not a.population:
        print("--evidence only applies to --population rows", file=sys.stderr)
        return 2'''
new = '''    if a.evidence and not a.population:
        print("--evidence only applies to --population rows", file=sys.stderr)
        return 2
    if a.published and not (a.registry and a.name):
        print("--published still needs --registry and --name", file=sys.stderr)
        return 2'''
assert old in s
s = s.replace(old, new, 1)
io.open(p, "w", encoding="utf-8", newline="\n").write(s)
print("--published wired")