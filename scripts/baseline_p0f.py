#!/usr/bin/env python3
"""
p0f baseline (SPEC 9.4): score p0f v3's own signature database (p0f.fp, M. Zalewski)
on the labeled connections, with the metric definitions of evaluate.py. p0f's
database is external (not built from the evaluation hosts), so there are no folds:
every host is scored once, and "seen / unseen" does not apply.

The p0f verdicts come from Telltale's f0p method, which matches against p0f.fp,
run on a classic-pcap copy of the labeled hosts' TCP packets (filter_pcap.py):

  telltale-pf replay --path monday_labeled_tcp.pcap --format text --output per-session > p0f_monday.txt
  python scripts/baseline_p0f.py --test data/test/cic-ids2017/records/cic_monday.jsonl \
        --p0f data/test/cic-ids2017/records/p0f_monday.txt --out results/eval_monday_p0f

p0f labels map to families by their prefix. Version credit uses P0F_VERSIONS, an
explicit table of the CIC versions each p0f label is consistent with (kernel and
build numbers from the vendors' release notes); unlisted labels get family credit only.
"""
import argparse
import csv
import json
import os
import re
from collections import Counter, defaultdict

FAMILY_PREFIX = (("Windows", "windows"), ("Linux", "linux"), ("Mac OS", "macos"), ("iOS", "macos"),
                 ("FreeBSD", "freebsd"), ("OpenBSD", "openbsd"), ("Solaris", "solaris"))
# p0f label -> CIC version labels it is consistent with
P0F_VERSIONS = {
    "Windows 7 or 8": {"windows/7", "windows/8.1"},          # p0f groups 7, 8 and 8.1
    "Windows NT kernel 5.x": {"windows/xp"},                 # XP / 2003: none of the CIC hosts
    "Linux 3.11 and newer": {"linux/ubuntu14", "linux/ubuntu16"},   # 14.04 ships 3.13, 16.04 ships 4.4; 12.04 ships 3.2
    "Linux 3.1-3.10": {"linux/ubuntu12"},
    "Linux 2.6.x": set(),
}


def p0f_family(label):
    for prefix, fam in FAMILY_PREFIX:
        if label.startswith(prefix):
            return fam
    return "other"


def parse_telltale(path):
    """(client ip, port) -> p0f OS label or None, from telltale's text summary."""
    os_of, cur = {}, None
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^(\S+):(\d+) \[", line)
            if m:
                cur = (m.group(1), int(m.group(2)))
                os_of[cur] = None
                continue
            m = re.match(r"^\s+f0p\.os\s+(.*?)\s+\((\w+)\)\s*$", line)
            if m and cur:
                os_of[cur] = m.group(1)
    return os_of


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--test", required=True)
    ap.add_argument("--p0f", required=True, help="telltale text output (per-session)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    os_of = parse_telltale(a.p0f)
    per = defaultdict(Counter)
    host_label = {}
    with open(a.test) as f:
        for line in f:
            r = json.loads(line)
            if not r.get("label"):
                continue
            host_label[r["host"]] = r["label"]
            per[r["host"]][os_of.get((r["host"], r["syn"]["sport"]))] += 1

    rows = []
    for h in sorted(per, key=lambda x: (host_label[x], x)):
        label, fam = host_label[h], host_label[h].split("/")[0]
        n = sum(per[h].values())
        named = sum(c for o, c in per[h].items() if o)
        fam_ok = sum(c for o, c in per[h].items() if o and p0f_family(o) == fam)
        ver_known = not label.endswith("/unknown")
        ver_ok = sum(c for o, c in per[h].items() if o and label in P0F_VERSIONS.get(o, set()))
        rows.append({"host": h, "label": label, "n": n, "named": named, "family_correct": fam_ok,
                     "version_scored": ver_known, "version_correct": ver_ok if ver_known else "",
                     "p0f_labels": "; ".join(f"{o or 'unknown'}:{c}" for o, c in per[h].most_common())})

    def agg(rs, key):
        n, named = sum(r["n"] for r in rs), sum(r["named"] for r in rs)
        ok = sum(r[key] for r in rs)
        hosts = [r[key] / r["named"] for r in rs if r["named"]]
        return {"coverage_conn": named / n if n else None, "accuracy_conn": ok / named if named else None,
                "coverage_host": sum(r["named"] / r["n"] for r in rs) / len(rs) if rs else None,
                "accuracy_host": sum(hosts) / len(hosts) if hosts else None, "hosts": len(rs)}

    res = {"family_all": agg(rows, "family_correct"),
           "family_without_mac": agg([r for r in rows if not r["label"].startswith("macos")], "family_correct"),
           "version_known_hosts": agg([r for r in rows if r["version_scored"]], "version_correct")}
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "hosts.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(a.out, "metrics.json"), "w") as f:
        json.dump({"metrics": res, "p0f_versions_table": {k: sorted(v) for k, v in P0F_VERSIONS.items()},
                   "test": a.test, "p0f_output": a.p0f}, f, indent=1)
    fmt = lambda x: f"{x:.3f}" if isinstance(x, float) else "-"  # noqa: E731
    lines = [f"p0f (p0f.fp database, external, no folds) on {a.test}",
             f"{'subset':<22} {'cov/c':>6} {'acc/c':>6} {'cov/h':>6} {'acc/h':>6} hosts"]
    for k, v in res.items():
        lines.append(f"{k:<22} {fmt(v['coverage_conn']):>6} {fmt(v['accuracy_conn']):>6} {fmt(v['coverage_host']):>6} "
                     f"{fmt(v['accuracy_host']):>6} {v['hosts']}")
    lines += ["", f"{'host':<15} {'label':<16} {'conns':>7}  p0f labels"]
    lines += [f"{r['host']:<15} {r['label']:<16} {r['n']:>7}  {r['p0f_labels']}" for r in rows]
    text = "\n".join(lines)
    with open(os.path.join(a.out, "summary.txt"), "w") as f:
        f.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
