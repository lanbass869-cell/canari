# -*- coding: utf-8 -*-
"""fig_convergence.py - Figure 1: coverage of a fixed list as the scanned window grows.

    python paper/observable-denominator/fig_convergence.py

Reads data/convergence.json (measured 2026-11-26, run ids recorded per point) and
writes fig-convergence.pdf at the size it is included at, so the 8 pt type is the
type the reader gets. Re-run after any new rotation run; the JSON is the input of
record, the PDF is generated from it.
"""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data", "convergence.json")
OUT = os.path.join(HERE, "fig-convergence.pdf")

# Included at 0.80\linewidth in a 16 cm text block -> 12.8 cm wide.
WIDTH_CM, HEIGHT_CM = 12.8, 6.4


def main():
    d = json.load(open(DATA, encoding="utf-8"))
    pts = d["points"]
    x = [p["components"] for p in pts]
    y = [p["coverage_pct"] for p in pts]

    plt.rcParams.update({
        "font.family": "serif",
        "font.size": 8,
        "axes.linewidth": 0.6,
        "xtick.major.width": 0.6,
        "ytick.major.width": 0.6,
    })
    fig, ax = plt.subplots(figsize=(WIDTH_CM / 2.54, HEIGHT_CM / 2.54))

    ax.plot(x, y, marker="o", markersize=3.2, linewidth=1.0, color="#1f4e79",
            label="coverage of the 3,148-name list")

    # The last point has two denominators; show both so B2 is visible in the figure.
    last = pts[-1]
    ci_pct = round(100.0 * last["overlap"] / d["denominator_ci"], 1)
    ax.axhline(ci_pct, linestyle="--", linewidth=0.8, color="#a33",
               label="same work vs the CI total (2,750): %.1f%%" % ci_pct)
    ax.annotate("%d/%d = %.1f%%" % (last["overlap"], d["denominator_local"], last["coverage_pct"]),
                xy=(last["components"], last["coverage_pct"]),
                xytext=(-6, 6), textcoords="offset points", ha="right", fontsize=7)

    for p in pts[:-1]:
        # A label under a point that sits on the axis gets clipped; put those above.
        dy = 5 if p["coverage_pct"] < 5 else -9
        ax.annotate("%.1f" % p["coverage_pct"], xy=(p["components"], p["coverage_pct"]),
                    xytext=(3, dy), textcoords="offset points", fontsize=6.5, color="#444")

    ax.set_xlabel("npm packages scanned (cumulative)")
    ax.set_ylabel("coverage of the fixed name list (%)")
    ax.set_xlim(0, max(x) * 1.08)
    ax.set_ylim(0, 105)
    ax.grid(True, linewidth=0.3, alpha=0.4)
    ax.legend(loc="lower right", fontsize=6.5, frameon=False)
    fig.tight_layout(pad=0.2)
    fig.savefig(OUT)
    print("wrote", OUT, os.path.getsize(OUT), "bytes")


if __name__ == "__main__":
    main()