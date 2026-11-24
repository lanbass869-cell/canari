# -*- coding: utf-8 -*-
"""diff_toolset_digest.py - differential check against a reference implementation.

The 92 published vectors are the contract; this catches divergences the vectors
do not exercise (odd nesting, mixed types, astral and E000 names, big integers).

    python scripts/diff_toolset_digest.py --reference /path/to/tool_set_digest.py --cases 300

Reference (MIT/Apache dual licensed):
https://github.com/alexar76/mcp-tool-set-digest -> implementations/python/
Not vendored: the standard's own vectors are, and they are what conformance
means.
"""
import argparse
import importlib.util
import json
import random
import sys


def load_reference(path):
    spec = importlib.util.spec_from_file_location("tsd_reference", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def rand_value(rng, depth=0):
    r = rng.random()
    if depth > 4 or r < 0.35:
        return rng.choice([None, True, False, 0, 1, -1, 2 ** 53, 2 ** 53 + 1, 1.5,
                           -0.0, 1e21, 1e-7, "", "a", "Z_tool", "resume", "rezume",
                           "r\u00e9sum\u00e9", "\U0001F600", "\ue000",
                           "line\nbreak", 'quote"x'])
    if r < 0.7:
        return [rand_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {rng.choice(["a", "b", "name", "x", "\U0001F600", "\ue000", "z"]):
            rand_value(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def rand_tools(rng):
    out = []
    for i in range(rng.randint(0, 4)):
        t = {}
        if rng.random() < 0.95:
            t["name"] = rng.choice(["t%d" % i, "a", "Z_tool", "\U0001F600",
                                    "\ue000", "r\u00e9sum\u00e9"])
        if rng.random() < 0.8:
            t["description"] = rng.choice(["d", "", 5, None, ["x"], {"k": "v"}])
        if rng.random() < 0.8:
            t["inputSchema"] = rng.choice([{}, {"type": "object"}, [], "x", None])
        if rng.random() < 0.3:
            t["outputSchema"] = rng.choice([{}, {"a": 1}, None, "s"])
        for k in ("title", "annotations", "_meta", "x"):
            if rng.random() < 0.3:
                t[k] = rand_value(rng)
        out.append(t)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--reference", required=True,
                    help="path to the reference tool_set_digest.py")
    ap.add_argument("--cases", type=int, default=300)
    ap.add_argument("--seed", type=int, default=20261124)
    a = ap.parse_args(argv)

    from canari.toolset_digest import both as ours
    ref = load_reference(a.reference)
    rng = random.Random(a.seed)

    mismatches = []
    for i in range(a.cases):
        text = json.dumps(rand_tools(rng), ensure_ascii=False)
        try:
            expected = ref.both(text)
        except Exception:
            continue
        got = ours(text)
        for kind in ("contract", "extras"):
            g, e = got[kind], expected[kind]
            if ("error" in g) != ("error" in e) or g.get("error") != e.get("error") \
                    or g.get("digest") != e.get("digest") \
                    or g.get("canonical") != e.get("canonical"):
                mismatches.append((i, kind, text[:160], g, e))

    print(json.dumps({"cases": a.cases, "mismatches": len(mismatches)}, indent=1))
    for m in mismatches[:5]:
        print("MISMATCH", m[0], m[1])
        print("  input:", m[2])
        print("  ours :", str(m[3])[:200])
        print("  ref  :", str(m[4])[:200])
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
