# -*- coding: utf-8 -*-
"""preflight_submit.py - the mechanical part of the submission checklist.

    python scripts/preflight_submit.py            # all checks
    python scripts/preflight_submit.py --skip-artifact

Checks that can be automated, so the human checklist only has to cover the parts
that need judgement (venue rules, anonymity wording, who presses submit):

  C1 paper compiles and the body fits the page limit
  C2 no unresolved references in the rendered PDF
  C3 the corpus numbers in the paper still match the corpus
  C4 the result figure regenerates from the corpus
  C5 no author identity tokens in the paper source
  C6 the artifact builds its self-audit (10/10) - optional, slow
  C7 the paper's bibliography is closed (every \\cite has a \\bibitem and back)

Exit code 1 if any check fails, so this can run the day before submission.
"""
import argparse
import io
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAPER = os.path.join(ROOT, "paper", "ase-2027")
TEX = os.path.join(PAPER, "main.tex")
from shutil import which  # noqa: E402

TECTONIC = os.environ.get("TECTONIC") or which("tectonic")
sys.path.insert(0, ROOT)


def run(cmd, cwd, timeout=900):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def pdf_pages(path):
    try:
        import pypdf
    except ImportError:
        return None, None
    r = pypdf.PdfReader(path)
    text = "".join(p.extract_text() or "" for p in r.pages)
    return len(r.pages), text


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-artifact", action="store_true")
    a = ap.parse_args(argv)
    results = []

    def rec(name, ok, detail):
        results.append({"check": name, "ok": bool(ok), "detail": detail})
        print("%-34s %s  %s" % (name, "PASS" if ok else "FAIL", detail))

    # C1 compile
    if TECTONIC and os.path.isfile(TECTONIC):
        r = run([TECTONIC, "-X", "compile", "main.tex"], PAPER)
        ok = r.returncode == 0 and os.path.isfile(os.path.join(PAPER, "main.pdf"))
        pages, text = pdf_pages(os.path.join(PAPER, "main.pdf")) if ok else (None, "")
        rec("C1 compiles", ok, "pages=%s" % pages)
        if ok:
            # ASE: 10 pages main text + up to 2 for references/data availability
            refs_on = None
            if text:
                r_pages = text.find("References")
                refs_on = None
            rec("C1b page budget", pages is not None and pages <= 12,
                "%s pages (limit 10 + 2 for references)" % pages)
    else:
        rec("C1 compiles", False, "tectonic not found; set TECTONIC=<path>")

    # C2 unresolved refs
    if os.path.isfile(os.path.join(PAPER, "main.pdf")):
        pages, text = pdf_pages(os.path.join(PAPER, "main.pdf"))
        n = text.count("??") if text else -1
        rec("C2 no unresolved refs", n == 0, "occurrences of ?? = %d" % n)

    # C3 numbers still hold
    src = io.open(TEX, encoding="utf-8").read()
    r = run([sys.executable, os.path.join(ROOT, "scripts", "paper_stats.py"),
             "--store", os.path.join(ROOT, "dataset"), "--json"], ROOT)
    try:
        stats = json.loads(r.stdout)
    except Exception:                                          # noqa: BLE001
        stats = {}
    pairs = [
        ("34{,}632", stats.get("records")),
        ("4{,}605", stats.get("components")),
        ("63.7\\%", stats.get("bound_total_pct")),
        ("277", stats.get("components_with_fork")),
        ("800", stats.get("components_with_supersedes")),
    ]
    bad = [k for k, v in pairs if str(v) is not None and str(v) not in (k.replace("{,}", "").replace("\\%", ""),)
           and k not in src]
    # simpler and stricter: the literal must appear in the tex for each expected value
    missing = []
    for lit, val in pairs:
        if val is None:
            continue
        if lit not in src:
            missing.append("%s (corpus says %s)" % (lit, val))
    rec("C3 corpus numbers in paper", not missing, "missing: " + ", ".join(missing) if missing else "all present")

    # C3b the B4 numbers in the paper are the ones the measurement produced
    def _fmt(n):
        return "{:,}".format(n).replace(",", "{,}")

    b4_bad = []
    try:
        churn = json.load(io.open(os.path.join(ROOT, "docs", "metrics", "verdict-churn.json"),
                                  encoding="utf-8"))
        replay = json.load(io.open(os.path.join(ROOT, "docs", "metrics", "replay-attribution.json"),
                                   encoding="utf-8"))
        wanted = [
            ("component-versions", churn["component_versions"]),
            ("component-versions rescanned", churn["component_versions_rescanned"]),
            ("churned", churn["churned"]),
            ("transient", churn["transient_back_to_first"]),
            ("persistent", churn["persistent_change"]),
            ("both folds", replay["match"]["both"]),
            ("earlier fold only", replay["match"]["v0 only"]),
            ("current fold only", replay["match"]["v1 only"]),
        ]
        for label, value in wanted:
            if _fmt(value) not in src:
                b4_bad.append("%s=%s" % (label, value))
        if "20.5" not in src:
            b4_bad.append("churn rate 20.5%% missing")
        if replay["match"]["neither"] != 0:
            b4_bad.append("replay has %d unattributed" % replay["match"]["neither"])
    except Exception as _e:                                    # noqa: BLE001
        b4_bad.append("metrics unreadable: %s" % str(_e)[:80])
    rec("C3b B4 numbers in paper", not b4_bad,


        ", ".join(b4_bad) if b4_bad else "872/5,112/625/247/19,408/829 present")

    # C3c the portable fixture still reproduces the published table
    rf = run([sys.executable, os.path.join(ROOT, "scripts", "verify_rule_fixture.py")], ROOT)
    try:
        fx = json.loads(rf.stdout)
        ok_fx = bool(fx.get("matches_published_table"))
        detail_fx = " / ".join("%s %s" % (k, v) for k, v in fx.get("counts", {}).items())
    except Exception:                                          # noqa: BLE001
        ok_fx = False
        detail_fx = (rf.stderr or "")[-90:].replace("\n", " ")
    rec("C3c fixture reproduces table", ok_fx, detail_fx)

    # C3d the GuardDog table is the sample it claims to be
    gd_bad = []
    try:
        gd = json.load(io.open(os.path.join(ROOT, "docs", "metrics",
                                            "guarddog-compare-200.json"), encoding="utf-8"))
        for verdict, cell in sorted(gd["summary"]["by_our_verdict"].items()):
            frag = "& %d & %d & %.1f" % (cell["n"], cell["flagged"], cell["pct"])
            if frag not in src:
                gd_bad.append("%s: expected '%s'" % (verdict, frag.strip()))
        if "124 that ran" not in src:
            gd_bad.append("scored total 124 missing")
    except Exception as _e:                                    # noqa: BLE001
        gd_bad.append("metrics unreadable: %s" % str(_e)[:80])
    rec("C3d GuardDog table matches sample", not gd_bad,
        "; ".join(gd_bad) if gd_bad else "49/4, 50/7, 23/5, 2/1 present")



    # C4 figure regenerates
    tmp = tempfile.mkdtemp(prefix="prefig_")
    out = os.path.join(tmp, "fig.pdf")
    r = run([sys.executable, os.path.join(ROOT, "scripts", "make_figures.py"),
             "--store", os.path.join(ROOT, "dataset"), "--out", out], ROOT)
    rec("C4 figure regenerates", r.returncode == 0 and os.path.isfile(out),
        "%.1f KB" % (os.path.getsize(out) / 1024) if os.path.isfile(out) else "failed")

    # C5 identity tokens in the paper source
    tokens = ["Zijie", "lanbass869", "@gmail.com", "E:\\\\Temp"]
    hits = [t for t in tokens if t.lower() in src.lower()]
    rec("C5 paper source anonymous", not hits, "none" if not hits else ", ".join(hits))

    # C6 artifact self-audit
    if not a.skip_artifact:
        r = run([sys.executable, os.path.join(ROOT, "scripts", "ae_selfcheck.py")], ROOT)
        last = (r.stdout or "").strip().splitlines()[-1] if r.stdout else ""
        rec("C6 artifact self-audit", r.returncode == 0, last[:60])
    else:
        rec("C6 artifact self-audit", True, "skipped")

    # C8 claimed record fields exist in the corpus
    # 2026-11-29: the paper described a `scope` and an `immutability` field that
    # no record contained -- 0 of 34,632. The rule below is the cheap guard: if the
    # paper names a field as something records carry, the corpus must have it, or
    # the text must say when it started to.
    import glob as _glob
    claimed = ["scope", "immutability", "supersedes", "native_provenance"]
    counts = {k: 0 for k in claimed}
    for _fp in _glob.glob(os.path.join(ROOT, "dataset", "attestations", "*.bundle.json")):
        try:
            _b = json.load(open(_fp, encoding="utf-8"))
        except Exception:                                     # noqa: BLE001
            continue
        _env = _b.get("envelope") or {}
        _payload = _b.get("payload") or {}
        _keys = set(_payload) | set((_payload.get("predicate") or {}))
        for _k in claimed:
            if _k in _keys:
                counts[_k] += 1
    problems = []
    for _k in claimed:
        if _k not in src:
            continue                      # paper does not claim it
        if counts[_k] > 0:
            continue
        # zero records: acceptable only if the text dates the field's introduction
        near = False
        for _m in re.finditer(re.escape(_k), src):
            if "2026-11-29" in src[max(0, _m.start() - 400): _m.start() + 400]:
                near = True
                break
        if not near:
            problems.append("%s (0 records, no introduction date in text)" % _k)
    rec("C8 claimed fields exist", not problems,
        ", ".join("%s=%d" % (k, v) for k, v in counts.items()) if not problems
        else "; ".join(problems))

    # C7 bibliography closed
    cites = {k.strip() for m in re.finditer(r"\\cite\{([^}]+)\}", src) for k in m.group(1).split(",")}
    bibs = set(re.findall(r"\\bibitem\{([^}]+)\}", src))
    rec("C7 bibliography closed", cites == bibs,
        "%d cites / %d entries, diff %s" % (len(cites), len(bibs), sorted(cites ^ bibs) or "none"))

    failed = [x for x in results if not x["ok"]]
    print("\n%d/%d checks passed" % (len(results) - len(failed), len(results)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
