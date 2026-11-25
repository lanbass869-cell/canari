import io
p = "canari/mcp_server.py"
s = io.open(p, encoding="utf-8").read()
old = '''    {"name": "store_summary",
     "description": "Coverage summary of the local ledger store plus the latest "
                    "drift headline (verdict flips / silent changes).",
     "inputSchema": {"type": "object", "properties": {}}},
]'''
new = '''    {"name": "store_summary",
     "description": "Coverage summary of the local ledger store plus the latest "
                    "drift headline (verdict flips / silent changes).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "receipt_lookup",
     "description": "Ask the project's PUBLISHED index about a component "
                    "(registry+name[,version]) - no local store needed. Returns the "
                    "#1404 receipt shape; evidence is fetched and both digests "
                    "checked when evidence=true.",
     "inputSchema": {"type": "object",
                     "properties": {"registry": {"type": "string",
                                                 "enum": ["npm", "pypi",
                                                          "mcp-registry", "dsh-registry"]},
                                    "name": {"type": "string"},
                                    "version": {"type": "string"},
                                    "evidence": {"type": "boolean",
                                                 "description": "also fetch and verify the bundle"}},
                     "required": ["registry", "name"]}},
]'''
assert old in s
s = s.replace(old, new, 1)

old = '''def _handle(msg, store, key):'''
new = '''def _tool_receipt_lookup(args, store, key):
    from canari import population
    idx_url, ev_url = population.published_refs()
    try:
        _header, index = population.load(idx_url)
    except Exception as e:
        return {"found": False, "error": "cannot read published index: %s" % e}
    row = index.get((args.get("registry", ""), args.get("name", "")))
    if row is None:
        return {"found": False,
                "reason": "no record for %s:%s in the published index"
                          % (args.get("registry"), args.get("name"))}
    if args.get("version") and row.get("version") != args["version"]:
        return {"found": False,
                "reason": "published record is %s, not %s"
                          % (row.get("version"), args["version"])}
    out = population.lookup(index, args["registry"], args["name"], args.get("version"))
    if args.get("evidence"):
        try:
            out["attestation_envelope"] = population.fetch_evidence(ev_url, row)
            out.pop("attestation_envelope_digest", None)
        except Exception as e:
            return {"found": True, "receipt": out, "evidence_error": str(e)}
    return {"found": True, "receipt": out}


def _handle(msg, store, key):'''
assert old in s
s = s.replace(old, new, 1)
io.open(p, "w", encoding="utf-8", newline="\n").write(s)
print("receipt_lookup tool added")