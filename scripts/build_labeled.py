#!/usr/bin/env python3
"""
Merges the labeled datasets into one evaluation file with OS labels only. Labels are
reapplied per host from labels/*.csv, so changing a documentation decision needs no
new extraction. Hosts without a documented OS go to a separate file: they can't name
a cluster or be scored, but remain useful for open-set checks.

  python scripts/build_labeled.py --out data/test/merged

Each record gains `dataset` and `tier` (A: documented for that machine, including the lab VMs;
C: documented device or OS; C-indirect: documented for a related model; D: no OS, written to
device_only.jsonl). labeled.jsonl keeps A, C and C-indirect; evaluate.py --tiers chooses.
Duplicates (same conn_id in the UNSW files) and late SYN retransmissions (same 4-tuple and ISN,
see RetransFilter) are kept once. Exclusions are explicit below, decided from behaviour, never
from signature.
"""
import argparse
import csv
import datetime as dt
import json
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extract_connections import RetransFilter  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
LABELS = os.path.join(HERE, "..", "labels")
SOURCES = [("cic-ids2017", "data/test/cic-ids2017/records/cic_monday.jsonl"),
           ("unsw-daily", "data/test/unsw-daily/records/unsw.jsonl"),
           ("unsw-iotraffic", "data/test/unsw-iotraffic/records/unsw_iotraffic.jsonl"),
           ("iot-23", "data/test/iot23/records/iot23.jsonl"),
           ("lab", "data/test/lab/records/lab.jsonl")]
TIER_OF_DATASET = {"cic-ids2017": "A", "lab": "A"}       # labels in the records themselves


def host_labels():
    out = {}
    for name in ("unsw_daily_devices.csv", "unsw_iotraffic_labels.csv"):
        path = os.path.join(LABELS, name)
        if os.path.exists(path):
            with open(path, newline="") as f:
                for r in csv.DictReader(f):
                    if r["host"]:
                        out[r["host"]] = (r["label"], r["tier"])
    with open(os.path.join(LABELS, "iot23_devices.csv")) as f:
        for ip, label in csv.reader(f):
            out[f"iot23-{ip}"] = (label, "C" if ip == "192.168.1.132" else "C-indirect")
    return out


def excluded(r):
    """MacBook's nmap-like scan of one LAN host: a tool's connections, not ordinary use."""
    return r["host"] == "unsw-macbook" and r["dst"] == "192.168.1.192" and \
        dt.datetime.fromtimestamp(r["ts"], dt.timezone.utc).date() == dt.date(2016, 9, 28)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="data/test/merged")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    labels = host_labels()
    seen = set()
    retrans = RetransFilter()
    table = defaultdict(Counter)
    dropped = Counter()
    with open(os.path.join(a.out, "labeled.jsonl"), "w") as fl, open(os.path.join(a.out, "device_only.jsonl"), "w") as fd:
        for ds, path in SOURCES:
            with open(path) as f:
                for line in f:
                    r = json.loads(line)
                    if ds == "iot-23":
                        r["host"] = f"iot23-{r['host']}"
                    if excluded(r):
                        dropped["macbook scan"] += 1
                        continue
                    if r["conn_id"] in seen and ds.startswith("unsw"):
                        dropped["duplicate"] += 1
                        continue
                    if ds.startswith("unsw"):
                        seen.add(r["conn_id"])
                    if not retrans.keep(r):
                        dropped["late SYN retransmission"] += 1
                        continue
                    label, tier = labels.get(r["host"], (r.get("label"), TIER_OF_DATASET.get(ds, "D")))
                    r["label"], r["dataset"], r["tier"] = label, ds, tier
                    known = label and not label.startswith("device/")
                    (fl if known else fd).write(json.dumps(r) + "\n")
                    table[(ds, r["host"], label, tier)]["n"] += 1
    print(f"{'dataset':15} {'host':32} {'label':24} {'tier':11} connections")
    for (ds, h, label, tier), c in sorted(table.items(), key=lambda x: (x[0][0], str(x[0][2]), -x[1]["n"])):
        print(f"{ds:15} {h:32} {str(label):24} {tier:11} {c['n']}")
    print("dropped:", dict(dropped))


if __name__ == "__main__":
    main()
