#!/usr/bin/env python3
"""
ACK window per version, and exact signatures for the version under a host holdout (post-freeze, 2026-11-18;
thesis lessons E31).

1. Statistics of the client's handshake ACK window (bytes, after scaling) per labeled version: hosts, connections,
   distinct values, percentiles, most common values, ratio to the SYN window.
2. Exact signature for the version: a table key -> majority version, built from all OTHER hosts and scored on the
   held-out host (connection level). Two keys, from export_telltale.raw_key:
     SYN       = the SYN part (A1+A2: options, window, MSS, scale, flags, EOL padding, TTL bucket)
     SYN+hs    = the full A1+A2+B key (adds handshake outcome, ACK window, TTL change, IP ID step)
   Outcomes per connection: right, wrong (another version), no match (key unseen in the other hosts' table).
   Also the in-sample ceiling (table built from all hosts, scored on the same) for comparison.

  python scripts/ack_window_report.py --test data/test/merged/labeled.jsonl --out results/final/ack_window
"""
import argparse
import csv
import os
import sys
from collections import Counter, defaultdict

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from export_telltale import raw_key  # noqa: E402

SYN_FIELDS = 7                       # the first 7 '|' fields of raw_key are the SYN (A1+A2)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--test", required=True)
    ap.add_argument("--tiers", nargs="+", default=["A", "C"])
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    rf = ev.RetransFilter()
    host_label, host_ds = {}, {}
    acks = defaultdict(list)                                 # version -> ACK window bytes
    ratio = defaultdict(list)
    hosts_of = defaultdict(set)
    rows = Counter()                                         # (host, syn key, full key) -> connections
    for r in ev.load_jsonl(a.test):
        if not (r.get("label") and r.get("host") and rf.keep(r) and r.get("tier", "A") in a.tiers
                and ev.has_version(r["label"])):
            continue
        h, lab = r["host"], r["label"]
        host_label[h], host_ds[h] = lab, r.get("dataset")
        hosts_of[lab].add(h)
        k = raw_key(r)
        rows[(h, "|".join(k.split("|")[:SYN_FIELDS]), k)] += 1
        hs = r.get("hs") or {}
        if hs.get("outcome") == "ACK" and hs.get("ack_window_bytes") is not None:
            acks[lab].append(hs["ack_window_bytes"])
            w = r["syn"].get("window") or 0
            if w:
                ratio[lab].append(hs["ack_window_bytes"] / w)

    # ---- 1. statistics
    stats = []
    for lab in sorted(acks, key=lambda l: (l.split("/")[0], l)):
        x = np.array(acks[lab])
        c = Counter(acks[lab])
        stats.append({"version": lab, "hosts": len(hosts_of[lab]), "acked_connections": len(x), "distinct": len(c),
                      "p5": int(np.percentile(x, 5)), "median": int(np.median(x)), "p95": int(np.percentile(x, 95)),
                      "top_value": c.most_common(1)[0][0], "top_share": c.most_common(1)[0][1] / len(x),
                      "top3": "; ".join(f"{v}:{n / len(x):.0%}" for v, n in c.most_common(3)),
                      "median_ack_to_syn": float(np.median(ratio[lab]))})
    with open(os.path.join(a.out, "ack_window_by_version.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(stats[0]))
        w.writeheader()
        w.writerows(stats)

    # ---- 2. exact signatures, host holdout and in-sample ceiling
    def table(exclude, which):
        t = defaultdict(Counter)
        for (h, sk, fk), n in rows.items():
            if h != exclude:
                t[sk if which == "SYN" else fk][host_label[h]] += n
        return {k: c.most_common(1)[0][0] for k, c in t.items()}

    res = defaultdict(Counter)                               # (protocol, key, host) -> outcome counts
    full = {w: table(None, w) for w in ("SYN", "SYN+hs")}
    for h in host_label:
        for which in ("SYN", "SYN+hs"):
            held = table(h, which)
            for (hh, sk, fk), n in rows.items():
                if hh != h:
                    continue
                k = sk if which == "SYN" else fk
                for proto, t in (("holdout", held), ("in-sample", full[which])):
                    p = t.get(k)
                    res[(proto, which, h)]["n"] += n
                    res[(proto, which, h)]["no match" if p is None else "right" if p == host_label[h] else "wrong"] += n
    out = []
    for (proto, which, h), c in res.items():
        out.append({"protocol": proto, "key": which, "host": h, "dataset": host_ds[h], "version": host_label[h],
                    "hosts_of_version": len(hosts_of[host_label[h]]), "connections": c["n"],
                    "right": c["right"] / c["n"], "wrong": c["wrong"] / c["n"], "no_match": c["no match"] / c["n"]})
    out.sort(key=lambda r: (r["protocol"], r["key"], r["version"], r["host"]))
    with open(os.path.join(a.out, "signature_holdout.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)

    # ---- summary
    L = ["ACK window (bytes, scaled) in the client's handshake ACK, per version (tiers " + " ".join(a.tiers) + ")",
         f"{'version':22} {'hosts':>5} {'conns':>6} {'dist':>4} {'p5':>9} {'median':>9} {'p95':>9} {'ACK/SYN':>7}  top values"]
    for s in stats:
        L.append(f"{s['version']:22} {s['hosts']:5} {s['acked_connections']:6} {s['distinct']:4} {s['p5']:9,} "
                 f"{s['median']:9,} {s['p95']:9,} {s['median_ack_to_syn']:7.2f}  {s['top3']}")
    L += ["", "Exact signature for the version (key -> majority version), connection level",
          "holdout: table from the other hosts, scored on the held-out host; in-sample: table from all hosts",
          f"{'scope':34} {'protocol':9} {'key':6} {'right':>6} {'wrong':>6} {'no match':>8}"]

    def pooled(rs):
        n = sum(r["connections"] for r in rs)
        return [sum(r[f] * r["connections"] for r in rs) / n for f in ("right", "wrong", "no_match")]
    scopes = [("all hosts", lambda r: True),
              ("versions with 2+ hosts", lambda r: r["hosts_of_version"] >= 2),
              ("versions with 1 host", lambda r: r["hosts_of_version"] == 1)]
    for name, f in scopes:
        for proto in ("in-sample", "holdout"):
            for which in ("SYN", "SYN+hs"):
                rs = [r for r in out if r["protocol"] == proto and r["key"] == which and f(r)]
                L.append(f"{name:34} {proto:9} {which:6} " + " ".join(f"{v:6.3f}" if i < 2 else f"{v:8.3f}"
                                                                    for i, v in enumerate(pooled(rs))))
    L += ["", "Holdout per host, versions with 2+ hosts (right / wrong / no match)",
          f"{'version':18} {'host':16} {'conns':>6}   {'SYN':^20}   {'SYN+hs':^20}"]
    for r in out:
        if r["protocol"] == "holdout" and r["key"] == "SYN" and r["hosts_of_version"] >= 2:
            s = next(x for x in out if x["protocol"] == "holdout" and x["key"] == "SYN+hs" and x["host"] == r["host"])
            L.append(f"{r['version']:18} {r['host']:16} {r['connections']:6}   "
                     f"{r['right']:.2f} / {r['wrong']:.2f} / {r['no_match']:.2f}     {s['right']:.2f} / {s['wrong']:.2f} / {s['no_match']:.2f}")
    text = "\n".join(L)
    open(os.path.join(a.out, "summary.txt"), "w").write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
