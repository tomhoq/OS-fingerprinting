#!/usr/bin/env python3
"""
Hint distance thresholds chosen on the validation hosts (CIC-IDS2017) only (SPEC 9.4.1, post-freeze change of 2026-11-04).

evaluate.py gives an unnamed / novel connection the family of the nearest named cluster member as a "closest known OS"
hint when that member is within --hint-max (0.9 in the frozen runs, which hints nearly everything: an unseen family is
then hinted 100% of the time, always wrongly; docs/thesis_lessons.md E21). The hints files keep the distance, and
closest_known filters the nearest member by distance, so a smaller threshold can be applied afterwards with the same
result as a re-run.

Rule, per method and feature set: the largest distance at which at most --max-unseen (1%) of the CIC connections of the
leave-one-family-out run still get a hint. Only CIC hosts are used; the thresholds are then applied to every run.

  python scripts/hint_thresholds.py --family-run results/final/AC_family --out results/final/hint_thresholds.json
"""
import argparse
import glob
import json
import os

import pandas as pd

CIC_PREFIX = ("192.168.10.", "205.174.165.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--family-run", default="results/final/AC_family")
    ap.add_argument("--max-unseen", type=float, default=0.01)
    ap.add_argument("--frozen", type=float, default=0.9, help="evaluate.py --hint-max of the runs")
    ap.add_argument("--out", default="results/final/hint_thresholds.json")
    a = ap.parse_args()
    out = {}
    for path in sorted(glob.glob(os.path.join(a.family_run, "hints_*.csv"))):
        d = pd.read_csv(path)
        d = d[d.host.astype(str).str.startswith(CIC_PREFIX)]
        if d.empty:
            continue
        m, fs = d.method.iloc[0], d.features.iloc[0]
        tot = d.connections.sum()
        hinted = d.distance.notna() & d.hint.notna()
        if d.connections[hinted].sum() <= a.max_unseen * tot:       # never hints the unseen family: keep the frozen value
            out[f"{m} {fs}"] = a.frozen
            print(f"{m:<8} {fs:<8} hint max {a.frozen:.4f} (frozen value; unseen family not hinted)")
            continue
        best = 0.0
        for t in sorted(d.distance[hinted].unique()):
            if d.connections[d.distance <= t].sum() <= a.max_unseen * tot:
                best = float(t)
            else:
                break
        out[f"{m} {fs}"] = round(best, 4)
        print(f"{m:<8} {fs:<8} hint max {best:.4f}")
    with open(a.out, "w") as f:
        json.dump({"rule": f"largest distance with <= {a.max_unseen:.0%} of CIC unseen-family connections hinted",
                   "family_run": a.family_run, "thresholds": out}, f, indent=1)


if __name__ == "__main__":
    main()
