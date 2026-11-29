# -*- coding: utf-8 -*-
"""make_figures.py - the paper's result figure, regenerated from the corpus.

    python scripts/make_figures.py --store dataset --out paper/ase-2027/fig-bindings.pdf

Panel (a): share of records that carry a real (non-zero) artifact digest.
Panel (b): verdict mix per registry, which turns out to encode the same fact --
the two registries that cannot bind bytes never issue a plain pass.
"""
import argparse
import collections
import glob
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from canari.signing import read_signed_payload  # noqa: E402

LABEL = {"npm": "npm", "pypi": "PyPI", "mcp-registry": "MCP Registry",
         "dsh-registry": "plugin market"}
ORDER = ["npm", "pypi", "mcp-registry", "dsh-registry"]
VERDICTS = ["pass", "pass-with-findings", "unsupported", "fail", "error"]
SHADE = {"pass": "#1f1f1f", "pass-with-findings": "#666666",
         "unsupported": "#b0b0b0", "fail": "#ffffff", "error": "#d0d0d0"}


def collect(store):
    per = collections.defaultdict(lambda: {"n": 0, "bound": 0,
                                           "v": collections.Counter()})
    for fp in glob.glob(os.path.join(store, "attestations", "*.bundle.json")):
        bundle = json.load(open(fp, encoding="utf-8"))
        payload, _err = read_signed_payload(bundle)
        if not payload:
            continue
        subj = payload.get("subject") or {}
        reg = subj.get("registry", "?")
        sha = (subj.get("artifact_sha256") or "").lower()
        per[reg]["n"] += 1
        if sha and set(sha) != {"0"}:
            per[reg]["bound"] += 1
        per[reg]["v"][payload.get("verdict", "error")] += 1
    return per



def timeline(store, out):
    """Total records per scan day, log scale, with the gap drawn as a gap.

    Stacking verdicts on a log axis would be misleading (segment heights do not
    add up visually), and Fig. 1 already carries the verdict mix. What this plot
    adds is the shape of the cadence: eleven scans, one nine-day hole.
    """
    import datetime as _dt
    per = collections.Counter()
    for fp in glob.glob(os.path.join(store, "attestations", "*.bundle.json")):
        bundle = json.load(open(fp, encoding="utf-8"))
        payload, _err = read_signed_payload(bundle)
        if not payload:
            continue
        day = (payload.get("generated_at") or "")[:10]
        if day:
            per[day] += 1
    days = sorted(per)
    totals = [per[d] for d in days]

    fig, ax = plt.subplots(figsize=(3.45, 1.5))
    ax.bar(range(len(days)), totals, width=0.7, color="#1f1f1f",
           edgecolor="black", linewidth=0.4)
    ax.set_xticks(range(len(days)))
    ax.set_xticklabels([d[5:] for d in days], rotation=90, fontsize=5.5)
    ax.tick_params(axis="y", labelsize=6)
    ax.set_yscale("log")
    ax.set_ylabel("records", fontsize=6.5)
    ax.set_title("records per scan day (log scale)", fontsize=6.8, pad=1)
    for i in range(1, len(days)):
        d0 = _dt.date.fromisoformat(days[i - 1])
        d1 = _dt.date.fromisoformat(days[i])
        if (d1 - d0).days > 1:
            missing = (d1 - d0).days - 1
            ax.axvspan(i - 1 + 0.4, i - 0.4, color="#d0d0d0", alpha=0.55, lw=0)
            if missing >= 3:                      # label only the long hole
                ax.text(i - 0.5, max(totals) * 0.12, "%dd" % missing,
                        rotation=90, ha="center", va="center", fontsize=6)
    ax.set_ylim(1, max(totals) * 4)
    fig.tight_layout(pad=0.25)
    fig.savefig(out, bbox_inches="tight", pad_inches=0.01)
    return {"days": len(days), "first": days[0], "last": days[-1],
            "totals": dict(zip(days, totals))}



def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=os.path.join(ROOT, "dataset"))
    ap.add_argument("--out", default=os.path.join(ROOT, "paper", "ase-2027",
                                                  "fig-bindings.pdf"))
    ap.add_argument("--figure", default="bindings", choices=["bindings", "timeline"])
    a = ap.parse_args(argv)
    if a.figure == "timeline":
        info = timeline(a.store, a.out)
        print(json.dumps({"out": a.out, "timeline": info}))
        return 0
    per = collect(a.store)
    regs = [r for r in ORDER if r in per]

    plt.rcParams.update({"font.size": 6.5, "axes.linewidth": 0.5,
                         "xtick.major.width": 0.5, "ytick.major.width": 0.5})
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(3.45, 1.95),
                                   gridspec_kw={"width_ratios": [1, 1.15]})
    ys = range(len(regs))

    # (a) byte binding
    vals = [100.0 * per[r]["bound"] / per[r]["n"] for r in regs]
    ax1.barh(list(ys), vals, height=0.6, color="#1f1f1f")
    for y, (r, v) in enumerate(zip(regs, vals)):
        ax1.text(v + 3, y, "%.1f%%" % v, va="center", fontsize=6.5)
    ax1.set_yticks(list(ys))
    ax1.set_yticklabels([LABEL[r] for r in regs], fontsize=6.5)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 118)
    ax1.set_xticks([0, 50, 100])
    ax1.set_xlabel("records with a real artifact digest (%)", fontsize=6.5)
    ax1.tick_params(labelsize=6)
    ax1.set_title("(a) byte binding", fontsize=7, pad=2)

    # (b) verdict mix
    left = [0.0] * len(regs)
    for v in VERDICTS:
        widths = [100.0 * per[r]["v"].get(v, 0) / per[r]["n"] for r in regs]
        ax2.barh(list(ys), widths, left=left, height=0.6,
                 color=SHADE[v], edgecolor="black", linewidth=0.4,
                 hatch="///" if v == "fail" else None)
        left = [l + w for l, w in zip(left, widths)]
    ax2.set_yticks(list(ys))
    ax2.set_yticklabels(["" for _ in regs])
    ax2.invert_yaxis()
    ax2.set_xlim(0, 100)
    ax2.set_xticks([0, 50, 100])
    ax2.set_xlabel("verdict mix (%)", fontsize=6.5)
    ax2.tick_params(labelsize=6)
    ax2.set_title("(b) verdicts", fontsize=7, pad=2)

    handles = [plt.Rectangle((0, 0), 1, 1, facecolor=SHADE[v], edgecolor="black",
                             linewidth=0.4, hatch="///" if v == "fail" else None)
               for v in VERDICTS]
    fig.legend(handles, ["pass", "p.-with-findings", "unsupported", "fail", "error"],
               loc="lower center", ncol=5, fontsize=6, frameon=False,
               handlelength=1.1, columnspacing=0.9, bbox_to_anchor=(0.5, -0.02))
    fig.tight_layout(pad=0.3, rect=(0, 0.08, 1, 1))
    fig.savefig(a.out, bbox_inches="tight", pad_inches=0.01)
    print(json.dumps({"out": a.out,
                      "binding": {r: round(100.0 * per[r]["bound"] / per[r]["n"], 1)
                                  for r in regs},
                      "no_plain_pass": [r for r in regs if per[r]["v"].get("pass", 0) == 0]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
