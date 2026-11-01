#!/usr/bin/env python3
"""
Per device: do its TCP signatures match the OS it is supposed to run? For each host
in labeled records, prints how many connections it started and its most frequent SYN
signatures, next to what p0f's database says about those SYNs (rebuilt as packets
through Telltale's f0p, as in distortion_eval.py). Writes a CSV for the thesis.

  python scripts/device_signatures.py data/test/iot23/records/iot23.jsonl \
        data/test/unsw-daily/records/unsw.jsonl --out results/device_signatures

p0f is a second opinion, not ground truth: labels come from documentation (SPEC 5).
"""
import argparse
import csv
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict

import dpkt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import distort as dist  # noqa: E402
from baseline_p0f import parse_telltale  # noqa: E402


def signature(s):
    return (s.get("window"), ",".join(s.get("options") or []) or "-", s.get("mss"), s.get("wscale"),
            dist.ttl_top(s["ttl"]), bool(s.get("df")), s.get("ipid") == 0)


def run_p0f(recs, args):
    """p0f verdict per (host, signature), from one rebuilt SYN per distinct pair."""
    pcap = os.path.join(args.out, "signatures_syns.pcap")
    addr, sport, rep = {}, {}, {}
    with open(pcap, "wb") as f:
        w = dpkt.pcap.Writer(f, snaplen=262144, linktype=dpkt.pcap.DLT_EN10MB)
        for r in recs:
            if ":" in r["dst"]:
                continue
            key = (r["host"], signature(r["syn"]))
            if key in rep:
                continue
            n = len(rep) + 1
            ip = f"10.{n // 65536 % 256}.{n // 256 % 256}.{n % 256}"
            rep[key], addr[key], sport[key] = r, ip, 40000
            w.writepkt(dist.syn_packet(r, ip, sport=40000), ts=1_000_000 + n * 0.01)
    txt = os.path.join(args.out, "signatures_p0f.txt")
    with open(txt, "w") as fo, open(txt + ".log", "w") as fe:
        subprocess.run([args.telltale, "--config", "config/pipeline.yaml", "replay", "--path", os.path.abspath(pcap),
                        "--format", "text", "--output", "per-session"], cwd=args.telltale_dir, stdout=fo, stderr=fe,
                       check=True)
    v = parse_telltale(txt)
    return {k: v.get((addr[k], sport[k])) for k in rep}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("records", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--top", type=int, default=3)
    ap.add_argument("--telltale", default=os.path.expanduser("~/Documents/telltale/target/debug/telltale-pf.exe"))
    ap.add_argument("--telltale-dir", default=os.path.expanduser("~/Documents/telltale"))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    recs = []
    for p in a.records:
        with open(p) as f:
            recs += [json.loads(line) for line in f if line.strip()]
    p0f = run_p0f(recs, a)
    by = defaultdict(Counter)
    hs = Counter()
    for r in recs:
        by[r["host"]][signature(r["syn"])] += 1
        hs[r["host"]] += (r.get("hs") or {}).get("outcome") == "ACK"
    rows = []
    for h in sorted(by, key=lambda x: -sum(by[x].values())):
        n = sum(by[h].values())
        print(f"\n{h}: {n} connections, handshake {hs[h] / n:.0%}, {len(by[h])} signatures")
        for sig, c in by[h].most_common(a.top):
            w, o, m, s, t, df, z = sig
            v = p0f.get((h, sig))
            print(f"  {c / n:>5.0%}  win {w} mss {m} scale {s} ttl<={t} {'DF' if df else 'noDF'}{' id0' if z else ''}  {o}  p0f: {v}")
        for sig, c in by[h].most_common():
            w, o, m, s, t, df, z = sig
            rows.append({"host": h, "connections": c, "share": round(c / n, 4), "window": w, "options": o, "mss": m,
                         "wscale": s, "ttl_range": t, "df": df, "ipid_zero": z, "p0f": p0f.get((h, sig)) or ""})
    with open(os.path.join(a.out, "device_signatures.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
