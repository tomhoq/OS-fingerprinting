#!/usr/bin/env python3
"""
UNSW-IoTraffic: per-device pcaps named <DeviceName>_<MAC>.pcap[ng]. Builds the device
map from the file names, reusing the host id of the same MAC in the daily traces
(labels/unsw_daily_devices.csv), so one physical device stays one host, and extracts
each file separately with MAC labels.

  python scripts/ingest_unsw_iotraffic.py data/test/unsw-iotraffic/pcap \
        -o data/test/unsw-iotraffic/records/unsw_iotraffic.jsonl
"""
import argparse
import csv
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DAILY = os.path.join(HERE, "..", "labels", "unsw_daily_devices.csv")
MAP = os.path.join(HERE, "..", "labels", "unsw_iotraffic_devices.csv")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap_dir")
    ap.add_argument("-o", "--output", required=True)
    a = ap.parse_args()
    with open(DAILY, newline="") as f:
        known = {r["mac"].replace(":", "").lower(): r for r in csv.DictReader(f)}
    rows = []
    for name in sorted(os.listdir(a.pcap_dir)):
        m = re.fullmatch(r"(.+)_([0-9A-Fa-f]{12})\.pcap(ng)?", name)
        if not m:
            continue
        device, mac = m.group(1), m.group(2).lower()
        k = known.get(mac)
        host = k["host"] if k and k["host"] else f"unsw-{re.sub(r'(?<!^)(?=[A-Z])', '-', device).lower()}"
        label = k["label"] if k and k["label"] else f"device/{host[5:]}"
        rows.append({"mac": mac, "label": label, "host": host, "device": device, "file": name,
                     "also_in_daily_traces": bool(k and k["host"])})
    with open(MAP, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    os.makedirs(os.path.dirname(os.path.abspath(a.output)), exist_ok=True)
    parts = os.path.join(os.path.dirname(os.path.abspath(a.output)), "per_device")
    os.makedirs(parts, exist_ok=True)
    with open(a.output, "w") as out:
        for r in rows:
            part = os.path.join(parts, r["device"] + ".jsonl")
            if not os.path.exists(part):                 # resumable: a finished device is kept
                res = subprocess.run([sys.executable, os.path.join(HERE, "extract_connections.py"),
                                      os.path.join(a.pcap_dir, r["file"]), "-o", part + ".part", "--labels-mac", MAP,
                                      "--only-labeled", "--progress", "0"], stderr=subprocess.PIPE, text=True)
                if res.returncode:
                    print(f"{r['file']}: FAILED\n{res.stderr[-1500:]}", flush=True)
                    continue
                os.replace(part + ".part", part)
            n = 0
            with open(part) as f:
                for line in f:
                    out.write(line)
                    n += 1
            print(f"{r['file']}: {n} connections", flush=True)


if __name__ == "__main__":
    main()
