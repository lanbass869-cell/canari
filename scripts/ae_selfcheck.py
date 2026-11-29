# -*- coding: utf-8 -*-
"""ae_selfcheck.py - run the artifact-evaluation checklist against the archive.

    python scripts/ae_selfcheck.py                 # build (if needed), then check
    python scripts/ae_selfcheck.py --zip artifact/canari-artifact.zip
    python scripts/ae_selfcheck.py --json

Each check answers one question an artifact evaluator will ask, and prints the
evidence rather than a verdict alone. Exit code is 1 if anything fails, so this
can gate a submission the same way CI gates a merge.

Nobody has published ASE 2027's own artifact criteria yet (the track page is
access-restricted as of 2026-11-29), so the checks follow the ACM badging
scheme -- Available, Functional, Reusable -- and the mapping lives in
paper/ase-2027/AE-CHECKLIST.md.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIP = os.path.join(ROOT, "artifact", "canari-artifact.zip")
PY = sys.executable

EXPECTED = {"records": 34632, "components": 4605}


def run(cmd, cwd, timeout=900):
    t0 = time.time()
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout,
                       env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    return r, time.time() - t0


def check_manifest(root):
    path = os.path.join(root, "MANIFEST.sha256")
    if not os.path.isfile(path):
        return False, "MANIFEST.sha256 missing"
    bad, n = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            digest, rel = line.split("  ", 1)
            n += 1
            fp = os.path.join(root, rel)
            if not os.path.isfile(fp):
                bad.append(rel + " (missing)")
                continue
            h = hashlib.sha256(open(fp, "rb").read()).hexdigest()
            if h != digest:
                bad.append(rel + " (digest)")
    if bad:
        return False, "%d/%d files mismatch: %s" % (len(bad), n, ", ".join(bad[:3]))
    return True, "%d files match their digests" % n


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--zip", default=None)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args(argv)

    zip_path = a.zip or ZIP
    if not os.path.isfile(zip_path):
        print("no archive at %s -- run scripts/build_artifact.py first" % zip_path)
        return 1

    tmp = tempfile.mkdtemp(prefix="ae_check_")
    results = []

    def record(name, ok, detail, secs=None):
        results.append({"check": name, "ok": bool(ok), "detail": detail,
                        "seconds": round(secs, 1) if secs is not None else None})
        print("%-38s %s  %s" % (name, "PASS" if ok else "FAIL", detail))

    try:
        t0 = time.time()
        try:
            with zipfile.ZipFile(zip_path) as z:
                names = z.namelist()
                z.extractall(tmp)
            record("A1 archive opens", True,
                   "%d entries, %.1f MB" % (len(names), os.path.getsize(zip_path) / 1e6),
                   time.time() - t0)
        except Exception as e:                                # noqa: BLE001
            record("A1 archive opens", False, str(e)[:120])
            raise SystemExit(1)

        ok, detail = check_manifest(tmp)
        record("A2 manifest verifies", ok, detail)

        r, secs = run([PY, "unpack.py"], tmp)
        n = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-80:]
        record("F1 corpus unpacks", r.returncode == 0 and "34632" in (r.stdout or ""), n, secs)

        code = os.path.join(tmp, "code")
        r, secs = run([PY, "scripts/paper_stats.py", "--store", "../data/dataset", "--json"], code)
        try:
            s = json.loads(r.stdout)
        except Exception:                                     # noqa: BLE001
            s = {}
        ok = (s.get("records") == EXPECTED["records"]
              and s.get("components") == EXPECTED["components"])
        record("F2 paper_stats reproduces", ok,
               "%s records / %s components" % (s.get("records"), s.get("components")), secs)

        r, secs = run([PY, "-m", "canari.gate_cli", "--store", "../data/dataset",
                       "--registry", "pypi", "--name", "mcp-server-fetch"], code)
        out = (r.stdout or "") + (r.stderr or "")
        record("F3 gate + set head", "store_head=verified" in out, out.strip().splitlines()[-1][:90], secs)

        r, secs = run([PY, "-m", "pytest", "-q", "tests/test_store_head.py",
                       "tests/test_witness.py"], code)
        tail = (r.stdout or "").strip().splitlines()[-1] if r.stdout else ""
        record("F4 adversarial tests", r.returncode == 0 and "passed" in tail, tail[:90], secs)

        r, secs = run([PY, "scripts/make_figures.py", "--store", "../data/dataset",
                       "--out", os.path.join(tempfile.gettempdir(), "ae_fig.pdf")], code)
        record("F5 figure regenerates", r.returncode == 0 and "no_plain_pass" in (r.stdout or ""),
               (r.stdout or r.stderr).strip()[:80], secs)

        r, secs = run([PY, "scripts/measure_verifier_cost.py", "--store", "../data/dataset", "--n", "50"], code)
        try:
            cost = json.loads(r.stdout)["canari"]["ms_per_record_median"]
        except Exception:                                     # noqa: BLE001
            cost = None
        record("F6 cost measurement", isinstance(cost, float) and cost > 0,
               "%s ms/record" % cost, secs)

        tokens = ["Zijie", "lanbass869", "@gmail.com"]
        hits = []
        for base, dirs, files in os.walk(tmp):
            for fn in files:
                if not fn.endswith((".py", ".md", ".txt")):
                    continue
                fp = os.path.join(base, fn)
                try:
                    text = open(fp, encoding="utf-8", errors="ignore").read()
                except Exception:                             # noqa: BLE001
                    continue
                for t in tokens:
                    if t.lower() in text.lower():
                        hits.append(os.path.relpath(fp, tmp) + ":" + t)
        record("R1 no identity tokens in text", not hits,
               "none" if not hits else ", ".join(hits[:3]))

        r, secs = run([PY, "-c", "import canari, sys; print(canari.__file__)"], code)
        record("R2 library imports standalone", r.returncode == 0,
               (r.stdout or r.stderr).strip()[:70], secs)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print("kept:", tmp)

    failed = [x for x in results if not x["ok"]]
    if a.json:
        print(json.dumps({"passed": len(results) - len(failed), "failed": len(failed),
                          "checks": results}, ensure_ascii=False, indent=1))
    print("\n%d/%d checks passed" % (len(results) - len(failed), len(results)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
