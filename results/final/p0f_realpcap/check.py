"""
Independent check of the p0f baseline (post-freeze, 2026-11-13): p0f on the ORIGINAL captures instead of SYNs rebuilt
from the records (baseline_p0f.py --rebuild). Scored on exactly the connections the methods are scored on (merged
labeled records, tiers A C, retransmission filter), matched by (source ip, source port).

  lab : each VM's capture -> classic pcap of its own TCP packets (filter_pcap.py) -> Telltale f0p (p0f.fp)
  CIC : the existing Telltale output on the original Monday pcap (data/test/cic-ids2017/records/p0f_monday.txt)

  python results/final/p0f_realpcap/check.py > results/final/p0f_realpcap/summary.txt
"""
import csv
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict

ROOT = os.getcwd()
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import evaluate as ev  # noqa: E402
from baseline_p0f import p0f_family, parse_telltale  # noqa: E402

OUT = os.path.join(ROOT, "results", "final", "p0f_realpcap")
WORK = os.path.join(OUT, "work")                       # large files, not committed
TELLTALE = os.path.expanduser("~/Documents/telltale/target/debug/telltale-pf.exe")
TELLTALE_DIR = os.path.expanduser("~/Documents/telltale")
os.makedirs(WORK, exist_ok=True)

rf = ev.RetransFilter()
recs = [r for r in ev.load_jsonl("data/test/merged/labeled.jsonl") if r.get("label") and r.get("host") and rf.keep(r)
        and r.get("tier", "A") in ("A", "C") and r.get("dataset") in ("lab", "cic-ids2017")]
want = defaultdict(list)                               # (ip, sport) -> (host, label)
for r in recs:
    ip = r["conn_id"].split("->")[0].rsplit(":", 1)[0]
    want[(ip, r["syn"]["sport"])].append((r["host"], r["label"], r["dataset"]))

verdict = {}
# lab: run p0f on each VM's own capture
for d in sorted(os.listdir("data/test/lab/raw")):
    m = json.load(open(f"data/test/lab/raw/{d}/manifest.json"))
    ips = [a for a in m["addresses"] if ":" not in a]
    cap = next(f"data/test/lab/raw/{d}/{f}" for f in ("capture.pcap", "capture.pcapng") if os.path.exists(f"data/test/lab/raw/{d}/{f}"))
    hosts_csv = os.path.join(WORK, f"{d}.csv")
    with open(hosts_csv, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "label"])
        for a in ips:
            w.writerow([a, f"{m['family']}/{m['version']}"])
    pc = os.path.join(WORK, f"{d}.pcap")
    subprocess.run([sys.executable, "scripts/filter_pcap.py", cap, "--hosts", hosts_csv, "-o", pc], check=True)
    txt = os.path.join(WORK, f"{d}.p0f.txt")
    with open(txt, "w") as fo, open(txt + ".log", "w") as fe:
        subprocess.run([TELLTALE, "--config", "config/pipeline.yaml", "replay", "--path", os.path.abspath(pc),
                        "--format", "text", "--output", "per-session"], cwd=TELLTALE_DIR, stdout=fo, stderr=fe, check=True)
    verdict.update(parse_telltale(txt))
    print(f"{d}: p0f run on {cap}", file=sys.stderr)
# CIC: existing run on the original pcap
verdict.update(parse_telltale("data/test/cic-ids2017/records/p0f_monday.txt"))

per = defaultdict(Counter)
for key, hs in want.items():
    v = verdict.get(key, "no p0f session")
    for h, lab, ds in hs:
        per[(ds, h, lab)][v if v else "unknown"] += 1
tot = Counter()
print("p0f on the original captures (no rebuilding), connections per verdict")
print(f"{'dataset':12} {'host':16} {'label':20} {'conns':>6} {'named':>6} {'family right':>12}  verdicts")
for (ds, h, lab), c in sorted(per.items()):
    n = sum(c.values())
    named = sum(v for o, v in c.items() if o not in ("unknown", "no p0f session"))
    right = sum(v for o, v in c.items() if o not in ("unknown", "no p0f session") and p0f_family(o) == lab.split("/")[0])
    tot["n"] += n; tot["named"] += named; tot["right"] += right
    print(f"{ds:12} {h:16} {lab:20} {n:6} {named / n:6.3f} {right / named if named else float('nan'):12.3f}  "
          + "; ".join(f"{o}:{v}" for o, v in c.most_common(4)))
print(f"\nall: {tot['n']} connections, named {tot['named'] / tot['n']:.4f}, family right among named {tot['right'] / tot['named']:.4f}")
