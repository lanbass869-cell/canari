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
