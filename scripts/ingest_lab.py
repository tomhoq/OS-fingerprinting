#!/usr/bin/env python3
"""
Turn lab captures (capture/README.md) into labeled connection records, with sanity
checks. Each instance directory holds manifest.json and capture.pcap[ng]; the label
is family/version from the manifest and the host is the instance id, so instances
that shared an IP address stay separate.

  python scripts/ingest_lab.py data/test/lab/raw -o data/test/lab/records/lab.jsonl

Labels come from what was installed, never from the traffic (SPEC 5). The checks only
warn: a TTL range or option layout unusual for the family needs a look before use.

Traffic a honeypot would never receive is dropped: connections to private addresses (a VM's
host gateway), connections the OS makes to its own vendor's network (VENDOR_NETS), and
connections during a "packages" step in tool_log.tsv (update checks, removed from the
scripts on 2026-11-02 but present in earlier captures).
"""
import argparse
import bisect
import csv
import datetime
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
EXPECTED_TTL = {"linux": 64, "macos": 64, "windows": 128}
MIN_CONNECTIONS = 2000
# OS-initiated connections to the vendor (update, telemetry, push services) never reach a honeypot.
VENDOR_NETS = {"macos": [ipaddress.ip_network("17.0.0.0/8")]}    # Apple's own /8


def tool_at(log_path):
    """Return a function giving the tool_log.tsv step running at a timestamp."""
    with open(log_path, newline="") as f:
        rows = list(csv.DictReader(f, delimiter="	"))
    times = [datetime.datetime.fromisoformat(r["time"].replace("Z", "+00:00")).timestamp() for r in rows]
    return lambda ts: rows[bisect.bisect_right(times, ts) - 1]["tool"] if times and ts >= times[0] else None


def ttl_top(t):
    return next((x for x in (32, 64, 128, 255) if t <= x), 255)


def ingest(inst_dir, out, summary):
    with open(os.path.join(inst_dir, "manifest.json"), encoding="utf-8-sig") as f:
        m = json.load(f)
    cap = next((os.path.join(inst_dir, n) for n in ("capture.pcap", "capture.pcapng")
                if os.path.exists(os.path.join(inst_dir, n))), None)
    if not cap:
        print(f"  {inst_dir}: no capture file, skipped")
        return
    label = f"{m['family']}/{m['version']}"
    vendor = VENDOR_NETS.get(m["family"], [])
    log_path = os.path.join(inst_dir, "tool_log.tsv")
    tool = tool_at(log_path) if os.path.exists(log_path) else (lambda ts: None)
    with tempfile.TemporaryDirectory() as tmp:
        lab, rec = os.path.join(tmp, "labels.csv"), os.path.join(tmp, "rec.jsonl")
        with open(lab, "w", newline="") as f:
            csv.writer(f).writerows([a, label] for a in m["addresses"])
        subprocess.run([sys.executable, os.path.join(HERE, "extract_connections.py"), cap, "-o", rec, "--labels", lab,
                        "--only-labeled", "--progress", "0"], check=True, stderr=subprocess.DEVNULL)
        n, ttl, layout, hs, ja, v6, local, own, pkg = 0, Counter(), Counter(), 0, Counter(), 0, 0, 0, 0
        with open(rec) as f:
            for line in f:
                r = json.loads(line)
                if ":" in r["dst"]:                      # lab data is IPv4 only (README rule 6)
                    v6 += 1
                    continue
                dst = ipaddress.ip_address(r["dst"])
                if dst.is_private:                       # e.g. a VM's host gateway: never on the internet
                    local += 1
                    continue
                if any(dst in net for net in vendor):
                    own += 1
                    continue
                if tool(r["ts"]) == "packages":
                    pkg += 1
                    continue
                r["host"] = m["instance_id"]
                out.write(json.dumps(r) + "\n")
                s = r["syn"]
                n += 1
                ttl[ttl_top(s["ttl"])] += 1
                layout[",".join(s.get("options") or [])] += 1
                ja[(s.get("window"), s.get("mss"), s.get("wscale"))] += 1
                hs += (r.get("hs") or {}).get("outcome") == "ACK"
    warn = []
    if v6:
        warn.append(f"{v6} IPv6 connections dropped")
    if local:
        warn.append(f"{local} connections to private addresses dropped")
    if own:
        warn.append(f"{own} connections to the vendor's network dropped")
    if pkg:
        warn.append(f"{pkg} connections during the packages step dropped")
    if n < MIN_CONNECTIONS:
        warn.append(f"only {n} connections (aim for {MIN_CONNECTIONS})")
    if n and hs / n < 0.7:
        warn.append(f"handshake seen for only {hs / n:.0%}: check the capture saw both directions")
    if n and ttl.most_common(1)[0][0] != EXPECTED_TTL.get(m["family"]):
        warn.append(f"main TTL range <= {ttl.most_common(1)[0][0]}, expected <= {EXPECTED_TTL.get(m['family'])}")
    if str(m.get("mtu")) not in ("1500", "9001") and m.get("mtu"):
        warn.append(f"MTU {m['mtu']}: a tunnel or unusual NIC changes the MSS")
    summary.append((m["instance_id"], label, n, hs / n if n else 0, ttl.most_common(1),
                    layout.most_common(2), ja.most_common(2), warn))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", help="directory with one sub-directory per instance")
    ap.add_argument("-o", "--output", required=True)
    a = ap.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(a.output)), exist_ok=True)
    summary = []
    with open(a.output, "w") as out:
        for name in sorted(os.listdir(a.root)):
            d = os.path.join(a.root, name)
            if os.path.isfile(os.path.join(d, "manifest.json")):
                ingest(d, out, summary)
    print(f"{'instance':<20} {'label':<22} {'conns':>7} {'hs':>5}  main TTL, top layouts, top (window, MSS, scale)")
    for i, label, n, hs, ttl, lay, ja, warn in summary:
        print(f"{i:<20} {label:<22} {n:>7} {hs:>5.0%}  {ttl}  {lay}  {ja}")
        for w in warn:
            print(f"    WARNING: {w}")
    fam = Counter(s[1].split("/")[0] for s in summary)
    ver = Counter(s[1] for s in summary)
    print(f"\ninstances per family: {dict(fam)}")
    print(f"versions with only one instance (always 'unseen' at version level): {[v for v, c in ver.items() if c == 1]}")


if __name__ == "__main__":
    main()
