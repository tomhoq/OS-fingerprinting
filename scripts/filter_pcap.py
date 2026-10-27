#!/usr/bin/env python3
"""
Write the TCP packets sent by a set of hosts to a classic pcap file. Used to feed
tools that cannot read pcapng (e.g. the p0f baseline, SPEC 9.4) with only the
traffic they need, from any capture extract_connections.py can read.

  python scripts/filter_pcap.py data/test/cic-ids2017/pcap/Monday-WorkingHours.pcap \
        --hosts data/test/cic-ids2017/labels.csv -o data/test/cic-ids2017/pcap/monday_labeled_tcp.pcap
"""
import argparse
import os
import sys

import dpkt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extract_connections import ip_fields, ip_layer, load_labels, read_frames  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture")
    ap.add_argument("--hosts", required=True, help="CSV ip,label (as for extract_connections.py --labels)")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--both-directions", action="store_true", help="also keep TCP packets sent to the hosts")
    a = ap.parse_args()

    hosts = set(load_labels(a.hosts))
    kept = seen = 0
    writer = out = None
    for ts, buf, linktype in read_frames(a.capture):
        seen += 1
        ip = ip_layer(buf, linktype)
        if ip is None or not isinstance(ip.data, dpkt.tcp.TCP):
            continue
        src, dst = ip_fields(ip)[:2]
        if src in hosts or (a.both_directions and dst in hosts):
            if writer is None:
                out = open(a.output, "wb")
                writer = dpkt.pcap.Writer(out, snaplen=262144, linktype=linktype, nano=False)  # default 1500 is too small
            writer.writepkt(buf, ts=ts)
            kept += 1
    if out:
        out.close()
    print(f"{seen:,} frames read, {kept:,} TCP packets from {len(hosts)} hosts -> {a.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
