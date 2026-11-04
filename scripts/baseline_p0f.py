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

For the merged labeled file (several datasets, many captures), --rebuild writes every labeled
record as a SYN packet (distort.syn_packet; validated, SPEC 9.4.3: same p0f verdict as the real
packet in 1799 of 1800 cases) and runs Telltale itself, so p0f sees exactly the connections the
other methods are scored on (same tiers, same late-retransmission filter):

  python scripts/baseline_p0f.py --test data/test/merged/labeled.jsonl --rebuild --tiers A C \
        --out results/final/p0f_AC

p0f labels map to families by their prefix (Android counts as Linux, as in the labels). Version credit uses P0F_VERSIONS, an
explicit table of the CIC versions each p0f label is consistent with (kernel and
build numbers from the vendors' release notes); unlisted labels get family credit only.
"""
import argparse
import csv
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

FAMILY_PREFIX = (("Windows", "windows"), ("Linux", "linux"), ("Android", "linux"), ("Mac OS", "macos"), ("iOS", "macos"),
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


def rebuild_and_run(recs, args):
    """Write each record as a SYN from its own (address, port) and run Telltale. Returns one p0f label per record."""
    import dpkt
    import distort as dist
    os.makedirs(args.out, exist_ok=True)
    pcap = os.path.join(args.out, "p0f_rebuilt_syns.pcap")
    addr, count, where = {}, Counter(), []
    with open(pcap, "wb") as f:
        w = dpkt.pcap.Writer(f, snaplen=262144, linktype=dpkt.pcap.DLT_EN10MB)
        for i, r in enumerate(recs):
            if ":" in (r.get("dst") or ""):                    # syn_packet writes IPv4 only: IPv6 SYNs get no verdict
                where.append(None)
                continue
            j = count[r["host"]]
            count[r["host"]] += 1
            g = (r["host"], j // 60000)                        # a new address every 60,000 ports
            if g not in addr:
                n = len(addr) + 1
                addr[g] = f"10.{n // 65536 % 256}.{n // 256 % 256}.{n % 256}"
            sport = 1024 + j % 60000
            w.writepkt(dist.syn_packet(r, addr[g], sport), ts=1_000_000 + i * 0.001)
            where.append((addr[g], sport))
    out = os.path.join(args.out, "p0f_rebuilt.txt")
    with open(out, "w") as fo, open(out + ".log", "w") as fe:
        subprocess.run([args.telltale, "--config", "config/pipeline.yaml", "replay", "--path", os.path.abspath(pcap),
                        "--format", "text", "--output", "per-session"], cwd=args.telltale_dir, stdout=fo, stderr=fe,
                       check=True)
    os_of = parse_telltale(out)
    os.remove(pcap)                                            # large and rebuilt from the records anyway
    return [os_of.get(x) if x else None for x in where], out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--test", required=True)
    ap.add_argument("--p0f", help="telltale text output (per-session) for the test file's own packets")
    ap.add_argument("--rebuild", action="store_true", help="rebuild the SYNs from the records and run Telltale")
    ap.add_argument("--tiers", nargs="+", help="keep only these label tiers, e.g. A C (as evaluate.py)")
    ap.add_argument("--telltale", default=os.path.expanduser("~/Documents/telltale/target/debug/telltale-pf.exe"))
    ap.add_argument("--telltale-dir", default=os.path.expanduser("~/Documents/telltale"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if not a.p0f and not a.rebuild:
        ap.error("give --p0f or --rebuild")

    from extract_connections import RetransFilter
    from evaluate import dataset_group
    retrans = RetransFilter()
    recs = []
    with open(a.test) as f:
        for line in f:
            r = json.loads(line)
            if r.get("label") and r.get("host") and retrans.keep(r) and (not a.tiers or r.get("tier", "A") in a.tiers):
                recs.append(r)
    if a.rebuild:
        verdicts, a.p0f = rebuild_and_run(recs, a)
    else:
        os_of = parse_telltale(a.p0f)
        verdicts = [os_of.get((r["host"], r["syn"]["sport"])) for r in recs]
    per = defaultdict(Counter)
    host_label, host_meta = {}, {}
    for r, v in zip(recs, verdicts):
        host_label[r["host"]] = r["label"]
        host_meta[r["host"]] = (dataset_group(r.get("dataset")), r.get("tier", "A"))
        per[r["host"]][v] += 1

    rows = []
    for h in sorted(per, key=lambda x: (host_label[x], x)):
        label, fam = host_label[h], host_label[h].split("/")[0]
        n = sum(per[h].values())
        named = sum(c for o, c in per[h].items() if o)
        fam_ok = sum(c for o, c in per[h].items() if o and p0f_family(o) == fam)
        ver_known = host_meta[h][0] == "cic-ids2017" and not label.endswith("/unknown")    # P0F_VERSIONS covers CIC
        ver_ok = sum(c for o, c in per[h].items() if o and label in P0F_VERSIONS.get(o, set()))
        rows.append({"host": h, "label": label, "dataset": host_meta[h][0], "tier": host_meta[h][1],
                     "n": n, "named": named, "family_correct": fam_ok,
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
           "family_without_mac": agg([r for r in rows if not r["label"].startswith("macos")], "family_correct")}
    if len({r["dataset"] for r in rows}) > 1:
        res["family_test_not_cic"] = agg([r for r in rows if r["dataset"] != "cic-ids2017"], "family_correct")
        for g in sorted({r["dataset"] for r in rows}):
            res[f"family_{g}"] = agg([r for r in rows if r["dataset"] == g], "family_correct")
        for t in sorted({r["tier"] for r in rows}):
            res[f"family_tier_{t}"] = agg([r for r in rows if r["tier"] == t], "family_correct")
    res["version_cic_table"] = agg([r for r in rows if r["version_scored"]], "version_correct")
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "hosts.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(a.out, "metrics.json"), "w") as f:
        json.dump({"metrics": res, "p0f_versions_table": {k: sorted(v) for k, v in P0F_VERSIONS.items()},
                   "test": a.test, "tiers": a.tiers, "rebuild": a.rebuild, "p0f_output": a.p0f,
                   "dropped_retransmissions": retrans.dropped}, f, indent=1)
    fmt = lambda x: f"{x:.3f}" if isinstance(x, float) else "-"  # noqa: E731
    lines = [f"p0f (p0f.fp database, external, no folds) on {a.test}" + (f", tiers {' '.join(a.tiers)}" if a.tiers else "")
             + (" (SYNs rebuilt from the records)" if a.rebuild else ""),
             f"{'subset':<22} {'cov/c':>6} {'acc/c':>6} {'cov/h':>6} {'acc/h':>6} hosts"]
    for k, v in res.items():
        lines.append(f"{k:<22} {fmt(v['coverage_conn']):>6} {fmt(v['accuracy_conn']):>6} {fmt(v['coverage_host']):>6} "
                     f"{fmt(v['accuracy_host']):>6} {v['hosts']}")
    lines += ["", "version: CIC hosts only (P0F_VERSIONS lists the CIC versions)",
              "", f"{'host':<28} {'label':<22} {'conns':>7}  p0f labels"]
    lines += [f"{r['host']:<28} {r['label']:<22} {r['n']:>7}  {r['p0f_labels'][:150]}" for r in rows]
    text = "\n".join(lines)
    with open(os.path.join(a.out, "summary.txt"), "w") as f:
        f.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
