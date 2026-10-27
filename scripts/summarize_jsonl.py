#!/usr/bin/env python3
"""
Summary of connection records (output of extract_connections.py), to check
coverage before training: how many records and unique feature tuples, how
often the handshake is known, and which stacks dominate.

  python scripts/summarize_jsonl.py data/train/mawi/records/mawi_day1.jsonl
  python scripts/summarize_jsonl.py data/test/cic-ids2017/records/cic_monday.jsonl --top 10          # per-label section if labeled

Standard library only. "Unique tuples" uses the same raw fields that
train_encoder.py turns into features, so it matches its dedup count.
The "typical of" column is a hint from common default layouts, not a label.
"""
import argparse
import json
import sys
from collections import Counter, defaultdict

TYPICAL = {
    "MSS,SOK,TS,NOP,WS": "Linux / Android",
    "MSS,NOP,WS,NOP,NOP,SOK": "Windows (Vista+)",
    "MSS,NOP,WS,SOK,TS": "FreeBSD",
    "MSS,NOP,WS,NOP,NOP,TS,SOK": "macOS / iOS",
    "MSS,NOP,NOP,SOK": "old Windows (XP/2003)",
    "MSS": "scanner (masscan/zmap/nmap)",
    "": "scanner (no options)",
}


def ttl_bucket(t):
    if t is None:
        return "?"
    for b in (32, 64, 128):
        if t <= b:
            return str(b)
    return "255"


def ipid_change(a, b):
    if a is None or b is None:
        return None
    d = (b - a) % 65536
    return 0 if d == 0 else 1 if d == 1 else 2 if d <= 1024 else 3


def layout(syn):
    return ",".join(syn.get("options") or [])


def ja4t(syn):
    """JA4T-equivalent string: window_options_mss_wscale (option kinds as names)."""
    return f'{syn.get("window")}_{layout(syn) or "-"}_{syn.get("mss") or 0}_{syn.get("wscale") or 0}'


def a2_key(syn):
    ipid = syn.get("ipid")
    tsv, tse = syn.get("ts_val"), syn.get("ts_ecr")
    return (ttl_bucket(syn.get("ttl")), bool(syn.get("df")), ipid == 0,
            bool(syn.get("ece")) and bool(syn.get("cwr")),
            tsv is not None and tsv == 0, tse is not None and tse != 0,
            bool(syn.get("urg_ptr_no_flag")), bool(syn.get("ack_nonzero")), bool(syn.get("reserved_bits")),
            (syn.get("payload_len") or 0) > 0, min(int(syn.get("eol_pad") or 0), 8),
            bool(syn.get("isn_eq_dst")), ipid == 54321)


def b_key(rec):
    hs, syn = rec.get("hs"), rec["syn"]
    if not hs:
        return None
    ttl_change = None
    if hs.get("ack_ttl") is not None and syn.get("ttl") is not None:
        ttl_change = max(-8, min(8, hs["ack_ttl"] - syn["ttl"]))
    return (hs.get("outcome"), hs.get("ack_window_bytes") if hs.get("outcome") == "ACK" else None,
            ttl_change, ipid_change(syn.get("ipid"), hs.get("ack_ipid")))


def pct(a, b):
    return f"{100 * a / b:5.1f}%" if b else "  n/a"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--top", type=int, default=20)
    a = ap.parse_args()

    n = bad = ipv6 = 0
    hosts = set()
    uniq_all, uniq_a1, uniq_a1a2 = set(), set(), set()
    hs_out = Counter()
    lay_count, lay_hosts, lay_ttl = Counter(), defaultdict(set), defaultdict(Counter)
    lay_uniq = defaultdict(set)
    j_count, j_hosts = Counter(), defaultdict(set)
    lab_count, lab_hosts, lab_uniq = Counter(), defaultdict(set), defaultdict(set)
    lab_lay = defaultdict(Counter)

    for path in a.files:
        with open(path) as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    r = json.loads(line)
                    syn = r["syn"]
                except (json.JSONDecodeError, KeyError, TypeError):
                    bad += 1
                    continue
                n += 1
                h = r.get("host")
                hosts.add(h)
                if syn.get("ipid") is None and syn.get("df") is None:
                    ipv6 += 1
                lay, j = layout(syn), ja4t(syn)
                k1 = (j,)
                k12 = k1 + a2_key(syn)
                kall = k12 + (b_key(r),)
                uniq_a1.add(k1)
                uniq_a1a2.add(k12)
                uniq_all.add(kall)
                hs = r.get("hs")
                hs_out[hs.get("outcome") if hs else "unknown"] += 1
                lay_count[lay] += 1
                lay_hosts[lay].add(h)
                lay_ttl[lay][ttl_bucket(syn.get("ttl"))] += 1
                lay_uniq[lay].add(kall)
                j_count[j] += 1
                j_hosts[j].add(h)
                lab = r.get("label")
                if lab is not None:
                    lab_count[lab] += 1
                    lab_hosts[lab].add(h)
                    lab_uniq[lab].add(kall)
                    lab_lay[lab][lay] += 1

    if not n:
        sys.exit("no valid records found")

    print(f"== Overview ({len(a.files)} file(s))")
    print(f"records            {n:>12,}" + (f"   ({bad:,} unreadable lines skipped)" if bad else ""))
    print(f"unique hosts       {len(hosts):>12,}")
    print(f"IPv6 records       {ipv6:>12,}   {pct(ipv6, n)}")
    print(f"unique tuples A1   {len(uniq_a1):>12,}   (distinct JA4T-equivalent strings)")
    print(f"unique tuples A1+A2{len(uniq_a1a2):>12,}")
    print(f"unique tuples all  {len(uniq_all):>12,}   (= train_encoder.py dedup count)")

    print("\n== Handshake (group B) coverage")
    for k in ("ACK", "RST", "NONE", "unknown"):
        print(f"  {k:<8} {hs_out[k]:>12,}   {pct(hs_out[k], n)}")

    print(f"\n== Top {a.top} option layouts")
    print(f"  {'records':>10} {'share':>6} {'hosts':>8} {'uniq':>7}  {'TTL buckets':<26} {'typical of':<28} layout")
    for lay, c in lay_count.most_common(a.top):
        ttls = ", ".join(f"{b}:{pct(v, c).strip()}" for b, v in lay_ttl[lay].most_common(3))
        print(f"  {c:>10,} {pct(c, n)} {len(lay_hosts[lay]):>8,} {len(lay_uniq[lay]):>7,}  {ttls:<26} "
              f"{TYPICAL.get(lay, ''):<28} {lay or '(none)'}")
    print(f"  ... {len(lay_count):,} distinct layouts in total")

    print(f"\n== Top {a.top} JA4T-equivalent strings (window_options_mss_wscale)")
    for j, c in j_count.most_common(a.top):
        print(f"  {c:>10,} {pct(c, n)} {len(j_hosts[j]):>8,} hosts  {j}")

    if lab_count:
        print("\n== Labels")
        for lab, c in lab_count.most_common():
            top = ", ".join(f"{l or '(none)'} ({v:,})" for l, v in lab_lay[lab].most_common(3))
            print(f"  {lab:<16} {c:>10,} records  {len(lab_hosts[lab]):>4} hosts  "
                  f"{len(lab_uniq[lab]):>6,} unique  top layouts: {top}")
        unlabeled = n - sum(lab_count.values())
        if unlabeled:
            print(f"  {'(unlabeled)':<16} {unlabeled:>10,} records")


if __name__ == "__main__":
    main()
