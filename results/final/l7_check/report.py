"""
Summary of the CIC-IDS2017 Monday application-layer check (post-freeze, 2026-11-06, read-only; nothing in the tool uses it).
Input: cic_l7.json.gz from cic_l7.py (TCP sent by the 12 labeled hosts, monday_labeled_tcp.pcap, full payload).

  python results/final/l7_check/cic_l7.py data/test/cic-ids2017/pcap/monday_labeled_tcp.pcap \
         data/test/cic-ids2017/labels.csv cic_l7.json        (then gzip it here)
  python results/final/l7_check/report.py > results/final/l7_check/summary.txt

Version information per layer, client connections with a SYN, Mac excluded (version unknown):
  ceiling      each fingerprint -> its most frequent version, all hosts known (optimistic)
  leave-1-host for host h only the other hosts' connections: a fingerprint seen elsewhere -> the majority version there.
               Seen versions (Ubuntu 14 / 16, Windows 10: >= 2 hosts): right / wrong / no answer.
               Single-host versions: any answer is wrong.
"""
import gzip
import json
import os
import re
from collections import Counter, defaultdict

R = json.load(gzip.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cic_l7.json.gz"), "rt"))
lab = {r["host"]: r["label"] for r in R}
print("per host: connections, TCP SYN, TLS ClientHello, SSH banner, HTTP User-Agent")
for h in sorted(lab):
    rs = [r for r in R if r["host"] == h]
    print(f"  {h:15} {lab[h]:16} {len(rs):6}  syn {sum('tcp' in r for r in rs):6}  tls {sum('ja4' in r for r in rs):6}"
          f"  ssh {sum('ssh_banner' in r for r in rs):5}  ua {sum('ua' in r for r in rs):5}")
print("\nSSH banners (host, label, role, banner): connections")
for k, v in sorted(Counter((r["host"], lab[r["host"]], r["role"], r["ssh_banner"]) for r in R if "ssh_banner" in r).items()):
    print(f"  {v:5}  {k}")

C = [r for r in R if r["role"] == "client" and "tcp" in r and not lab[r["host"]].endswith("/unknown")]
vh = defaultdict(set)
for r in C:
    vh[r["label"]].add(r["host"])
multi = {v for v, s in vh.items() if len(s) >= 2}


def score(name, fp):
    rs = [r for r in C if fp(r) is not None]
    by, hf = defaultdict(Counter), defaultdict(lambda: defaultdict(Counter))
    for r in rs:
        by[fp(r)][r["label"]] += 1
        hf[fp(r)][r["host"]][r["label"]] += 1
    ceil = sum(max(c.values()) for c in by.values()) / len(rs)
    ok = wrong = none = n1 = w1 = 0
    for r in rs:
        o = Counter()
        for h, c in hf[fp(r)].items():
            if h != r["host"]:
                o.update(c)
        if r["label"] in multi:
            if not o:
                none += 1
            elif o.most_common(1)[0][0] == r["label"]:
                ok += 1
            else:
                wrong += 1
        else:
            n1 += 1
            w1 += bool(o)
    n = ok + wrong + none
    print(f"  {name:16} connections {len(rs):6}  fingerprints {len(by):4}  ceiling {ceil:.2f}  | seen versions: right "
          f"{ok / n:.2f} wrong {wrong / n:.2f} no answer {none / n:.2f}  | single-host versions named (wrong) {w1 / n1:.2f}")


print("\nversion information (client connections with a SYN, Mac excluded)")
score("TCP SYN tuple", lambda r: r["tcp"])
score("TLS (JA4-like)", lambda r: r.get("ja4"))
score("TLS (JA3)", lambda r: r.get("ja3"))
score("TCP + TLS", lambda r: r["tcp"] + "#" + r["ja4"] if "ja4" in r else None)

print("\nlargest TLS fingerprints: connections per version")
by = defaultdict(Counter)
for r in C:
    if "ja4" in r:
        by[r["ja4"]][r["label"]] += 1
for f, c in sorted(by.items(), key=lambda x: -sum(x[1].values()))[:12]:
    print(f"  {sum(c.values()):6}  {f}  {dict(c.most_common(5))}")

print("\nHTTP User-Agent platform strings per host (top 3)")
for h in sorted(lab):
    c = Counter()
    for r in R:
        if r["host"] == h and "ua" in r:
            m = re.search(r"\(([^)]*)\)", r["ua"])
            c[m.group(1)[:60] if m else r["ua"][:40]] += 1
    print(f"  {h:15} {lab[h]:16} {c.most_common(3)}")
