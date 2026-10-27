#!/usr/bin/env python3
"""
Reference labels for UNLABELED traffic (SPEC 9.4.2): names for clusters that no
labeled host names. Labels are given per source, from evidence documented in the
literature, and carry their provenance:

  All labels share the family "scanner"; the part after the slash names the tool.

  signature  tool fingerprints
    scanner/zmap     IP ID statically set to 54321
                  (Durumeric, Bailey, Halderman: An Internet-Wide View of
                  Internet-Wide Scanning, USENIX Security 2014, sec. 3)
    scanner/masscan  ip_id = dst_addr XOR dst_port XOR tcp_seqnum (lower 16 bits)
                  (same paper, sec. 3)
    scanner/mirai    TCP sequence number equal to the destination IPv4 address
                  (Antonakakis et al.: Understanding the Mirai Botnet,
                  USENIX Security 2017, sec. 3)
    As in Durumeric et al., a source gets a tool label only if ALL its packets
    match. The 16-bit rules (zmap, masscan) also need >= 2 connections: a single
    connection matches by chance with probability 1/65536, i.e. ~48 false sources
    in 3 million connections. Masscan and Mirai compare against the REAL
    destination address, so they cannot fire on address-anonymized traces (MAWI).
  behaviour  an ATTRIBUTE, never a label: the source contacted at least `min_dst`
             distinct addresses on the same destination port (Durumeric et al. 2014
             define a scan as >= 100 unique addresses on the same port and protocol).
             It describes what a source does, not how its stack builds a SYN: a scan
             through a normal OS socket carries that OS's stack, so behaviour must not
             name a cluster (it named real macOS clusters "scanner" when it did).

Circularity: zmap and mirai use fields that are encoder features (ipid_54321,
isn_eq_dst in group A2); masscan and behaviour use only metadata (ISN, raw
addresses and ports), never features. FEATURE_DEPENDENT says which.

  python scripts/reference_labels.py data/train/mawi/records/mawi_day1.jsonl      # print source statistics
"""
import json
import os
import socket
import struct
import sys
from collections import Counter, defaultdict

CITATIONS = {
    "scanner/zmap": "Durumeric et al., USENIX Security 2014, sec. 3 (IP ID = 54321)",
    "scanner/masscan": "Durumeric et al., USENIX Security 2014, sec. 3 (ip_id = dst_addr ^ dst_port ^ seq)",
    "scanner/mirai": "Antonakakis et al., USENIX Security 2017, sec. 3 (seq = destination IP)",
    "scan behaviour (attribute)": "Durumeric et al., USENIX Security 2014, sec. 3 (>= N unique addresses on one port)",
}
SIGNATURE_LABELS = {"scanner/zmap", "scanner/masscan", "scanner/mirai"}
FEATURE_DEPENDENT = {"scanner/zmap": "A2", "scanner/mirai": "A2", "scanner/masscan": None, "scan behaviour (attribute)": None}
RULE_ORDER = ("scanner/mirai", "scanner/zmap", "scanner/masscan")      # most specific first
MIN_CONNS = {"scanner/zmap": 2, "scanner/masscan": 2, "scanner/mirai": 1}  # 16-bit rules need two matches
STATS_VERSION = 4


def _ipv4_int(addr):
    try:
        return struct.unpack("!I", socket.inet_aton(addr))[0]
    except (OSError, TypeError):
        return None


def rule_matches(rec):
    """Signature rules this single connection matches; None = rule not evaluable (missing field)."""
    s = rec["syn"]
    ipid, isn, dport = s.get("ipid"), rec.get("isn"), rec.get("dport")
    dst = _ipv4_int(rec.get("dst"))
    out = {"scanner/zmap": None, "scanner/masscan": None, "scanner/mirai": None}
    if ipid is not None:
        out["scanner/zmap"] = ipid == 54321
    if isn is not None and dst is not None:
        out["scanner/mirai"] = isn == dst
        if ipid is not None and dport is not None:
            out["scanner/masscan"] = ipid == (dst ^ dport ^ isn) & 0xFFFF
    elif s.get("isn_eq_dst") is not None and dst is not None:
        out["scanner/mirai"] = bool(s["isn_eq_dst"])
    return out


def source_stats(path, min_dst=100, cache=True):
    """One streaming pass over a whole records file: per source, rule match counts and the largest
    number of distinct destinations on one port (counted up to min_dst). Cached next to the file."""
    st = os.stat(path)
    cpath = path + ".sources.json"
    key = {"size": st.st_size, "mtime": st.st_mtime, "min_dst": min_dst, "version": STATS_VERSION}
    if cache and os.path.exists(cpath):
        with open(cpath) as f:
            c = json.load(f)
        if c.get("key") == key:
            return c["sources"]
    n = Counter()
    match = defaultdict(Counter)
    evaluable = defaultdict(Counter)
    dsts = defaultdict(set)                                      # (src, dport) -> distinct dst, capped
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            src = r.get("host")
            n[src] += 1
            for rule, m in rule_matches(r).items():
                if m is not None:
                    evaluable[src][rule] += 1
                    match[src][rule] += bool(m)
            d = dsts[(src, r.get("dport"))]
            if len(d) < min_dst:
                d.add(r.get("dst"))
    best = Counter()
    for (src, _), d in dsts.items():
        best[src] = max(best[src], len(d))
    sources = {}
    for src in n:
        lab, prov = None, None
        for rule in RULE_ORDER:                                 # all packets must match (Durumeric et al.)
            if n[src] >= MIN_CONNS[rule] and evaluable[src][rule] == n[src] and match[src][rule] == n[src]:
                lab, prov = rule, "signature"
                break
        scanner = best[src] >= min_dst                          # attribute only (see module docstring)
        sources[src] = {"n": n[src], "label": lab, "provenance": prov, "scanner_behaviour": scanner,
                        "max_dst_one_port": best[src]}
    if cache:
        with open(cpath, "w") as f:
            json.dump({"key": key, "sources": sources}, f)
    return sources


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for path in sys.argv[1:]:
        src = source_stats(path)
        conns, srcs = Counter(), Counter()
        agree = Counter()
        scan_conns = scan_srcs = 0
        for s in src.values():
            conns[s["label"]] += s["n"]
            srcs[s["label"]] += 1
            scan_srcs += s["scanner_behaviour"]
            scan_conns += s["n"] if s["scanner_behaviour"] else 0
            if s["provenance"] == "signature":
                agree[s["label"]] += s["scanner_behaviour"]
        tot = sum(conns.values())
        print(f"{path}: {len(src):,} sources, {tot:,} connections")
        for lab in sorted(conns, key=lambda x: -conns[x]):
            extra = f", {agree[lab] / srcs[lab]:.0%} of these sources also scan-like" if lab in agree else ""
            print(f"  {str(lab):<16} {srcs[lab]:>7,} sources {conns[lab]:>10,} conns ({conns[lab] / tot:.1%}){extra}")
        print(f"  attribute: {scan_srcs:,} sources ({scan_conns / tot:.1%} of connections) behave like scanners")


if __name__ == "__main__":
    main()
