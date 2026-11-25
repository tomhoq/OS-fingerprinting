#!/usr/bin/env python3
"""
Reference extractor: pcap/pcapng -> connection fingerprint records (JSONL) for
train_encoder.py. One record per client-initiated TCP connection, built from
the client's SYN and its handshake reply (ACK / RST / nothing).

  python scripts/extract_connections.py capture.pcap -o conns.jsonl
  python scripts/extract_connections.py data/test/cic-ids2017/pcap/Monday.pcap \
        -o data/test/cic-ids2017/records/cic_monday.jsonl \
        --labels data/test/cic-ids2017/labels.csv --only-labeled

--labels: CSV with columns ip,label (header optional). Connections whose
client IP is in the file get "label"; "host" is the client IP.
--labels-mac: CSV with columns mac,label,host, for captures where devices are
known by MAC (e.g. DHCP addresses change): label and host follow the source MAC
of the SYN, and the record also gets "mac". Ethernet captures only.

Streams the capture (constant memory apart from open handshakes), so large
files like the CIC-IDS2017 days work. It is a reference for the Rust port:
both must produce identical records for the same packets.

Record = the schema documented in train_encoder.py, plus metadata fields
ts, dst, dport, isn (ignored by training; useful for filtering attack windows and
for scanner fingerprints such as Masscan's IP ID relation, SPEC 9.4.2).
"""
import argparse
import csv
import json
import socket
import struct
import sys
import time

import dpkt

OPT_NAMES = {1: "NOP", 2: "MSS", 3: "WS", 4: "SOK", 5: "SACK", 8: "TS", 30: "MPTCP", 34: "TFO"}

F_FIN, F_SYN, F_RST, F_PSH, F_ACK, F_URG, F_ECE, F_CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80


def parse_options(raw):
    """Raw TCP option bytes -> (tokens in wire order, mss, wscale, ts_val, ts_ecr, eol_pad)."""
    toks, mss, ws, tsv, tse, eol_pad = [], None, None, None, None, 0
    i, n = 0, len(raw)
    while i < n:
        kind = raw[i]
        if kind == 0:                                   # EOL: rest is padding
            eol_pad = n - i - 1
            break
        if kind == 1:
            toks.append("NOP")
            i += 1
            continue
        if i + 1 >= n:
            toks.append("OTHER")
            break
        length = raw[i + 1]
        if length < 2 or i + length > n:                # malformed: stop parsing
            toks.append("OTHER")
            break
        body = raw[i + 2:i + length]
        toks.append(OPT_NAMES.get(kind, "OTHER"))
        if kind == 2 and len(body) == 2:
            mss = struct.unpack("!H", body)[0]
        elif kind == 3 and len(body) == 1:
            ws = body[0]
        elif kind == 8 and len(body) == 8:
            tsv, tse = struct.unpack("!II", body)
        i += length
    return toks, mss, ws, tsv, tse, eol_pad


def ip_layer(buf, linktype):
    """Return the IP/IP6 object for a frame, or None."""
    try:
        if linktype == dpkt.pcap.DLT_EN10MB:
            eth = dpkt.ethernet.Ethernet(buf)
            ip = eth.data
        elif linktype in (dpkt.pcap.DLT_RAW, 12, 14, 228, 229):
            ip = dpkt.ip.IP(buf) if (buf[0] >> 4) == 4 else dpkt.ip6.IP6(buf)
        elif linktype == dpkt.pcap.DLT_LINUX_SLL:
            ip = dpkt.sll.SLL(buf).data
        elif linktype == 276:                            # LINUX_SLL2
            ip = dpkt.sll2.SLL2(buf).data
        elif linktype in (dpkt.pcap.DLT_NULL, dpkt.pcap.DLT_LOOP):
            ip = dpkt.loopback.Loopback(buf).data
        else:
            return None
    except (dpkt.UnpackError, IndexError, struct.error):
        return None
    return ip if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)) else None


def ip_fields(ip):
    """(src, dst, ttl, df, ipid, raw dst bytes); ipid/df None for IPv6."""
    if isinstance(ip, dpkt.ip.IP):
        return (socket.inet_ntop(socket.AF_INET, ip.src), socket.inet_ntop(socket.AF_INET, ip.dst),
                ip.ttl, bool(ip.df), ip.id, ip.dst)
    return (socket.inet_ntop(socket.AF_INET6, ip.src), socket.inet_ntop(socket.AF_INET6, ip.dst),
            ip.hlim, None, None, ip.dst)


class Extractor:
    def __init__(self, out, timeout, labels, only_labeled, syn_only=False, mac_labels=None, retrans_window=130.0):
        self.out, self.timeout, self.syn_only = out, timeout, syn_only
        self.labels, self.only_labeled = labels, only_labeled
        self.mac_labels = mac_labels or {}               # mac hex -> (label, host)
        self.pending = {}                                # (cip, cport, sip, sport) -> state
        self.retrans_window = retrans_window
        self.unanswered = {}                             # key -> (isn, first SYN ts) of emitted unanswered SYNs
        self.n_emitted = self.n_packets = 0
        self.last_sweep = 0.0

    # -------------------------------------------------------------- output
    def emit(self, st):
        cip = st["key"][0]
        label, host = self.labels.get(cip), cip
        if self.mac_labels and st.get("mac") in self.mac_labels:
            label, host = self.mac_labels[st["mac"]]
        if self.only_labeled and label is None:
            return
        rec = {"conn_id": f"{cip}:{st['key'][1]}->{st['key'][2]}:{st['key'][3]}@{st['ts']:.6f}",
               "host": host, "ts": st["ts"], "dst": st["key"][2], "dport": st["key"][3], "isn": st["isn"],
               "syn": st["syn"], "hs": st["hs"]}
        if label is not None:
            rec["label"] = label
        if self.mac_labels and st.get("mac"):
            rec["mac"] = st["mac"]
        self.out.write(json.dumps(rec) + "\n")
        self.n_emitted += 1

    def finish(self, key):
        st = self.pending.pop(key)
        if self.syn_only:                                # capture was pre-filtered: handshake unknown
            st["hs"] = None
        elif st["hs"] is None and st["synack"]:            # server answered, client never did
            st["hs"] = {"outcome": "NONE", "ack_window_bytes": None, "ack_ttl": None, "ack_ipid": None}
        if not st["synack"] and st["hs"] is None:
            self.unanswered[key] = (st["isn"], st["ts"])
        self.emit(st)

    def sweep(self, now):
        for key in [k for k, st in self.pending.items() if now - st["ts"] > self.timeout]:
            self.finish(key)
        for key in [k for k, (_, t) in self.unanswered.items() if now - t > self.retrans_window]:
            del self.unanswered[key]

    # -------------------------------------------------------------- packets
    def packet(self, ts, ip, src_mac=None):
        tcp = ip.data
        if not isinstance(tcp, dpkt.tcp.TCP):
            return
        if isinstance(ip, dpkt.ip.IP) and (ip.mf or ip.offset):
            return                                       # skip fragments
        self.n_packets += 1
        src, dst, ttl, df, ipid, dst_raw = ip_fields(ip)
        flags = tcp.flags
        fwd = (src, tcp.sport, dst, tcp.dport)
        rev = (dst, tcp.dport, src, tcp.sport)

        if ts - self.last_sweep > 1.0:
            self.sweep(ts)
            self.last_sweep = ts

        # 1. client SYN (no ACK): start a record; keep the first of retransmitted SYNs
        if flags & F_SYN and not flags & F_ACK:
            if fwd in self.pending:
                st = self.pending[fwd]
                if tcp.seq == st["isn"]:
                    return                               # retransmission (also after a SYN-ACK the client didn't get)
                self.finish(fwd)                         # port reuse: close the old one
            elif self.unanswered.get(fwd, (None,))[0] == tcp.seq:
                return                                   # late retransmission of an unanswered SYN already emitted
                                                         # (macOS drops WS and TS from later retries)
            toks, mss, ws, tsv, tse, eol_pad = parse_options(bytes(tcp.opts))
            isn_eq_dst = len(dst_raw) == 4 and tcp.seq == struct.unpack("!I", dst_raw)[0]
            syn = {"window": tcp.win, "mss": mss, "wscale": ws, "options": toks, "eol_pad": eol_pad,
                   "ttl": ttl, "df": df, "ipid": ipid,
                   "ece": bool(flags & F_ECE), "cwr": bool(flags & F_CWR),
                   "ts_val": tsv, "ts_ecr": tse,
                   "urg_ptr_no_flag": bool(tcp.urp) and not flags & F_URG,
                   "ack_nonzero": bool(tcp.ack) and not flags & F_ACK,
                   "reserved_bits": bool((tcp._off_flags >> 8) & 0x0F),   # 3 reserved bits + NS
                   "payload_len": len(tcp.data), "isn_eq_dst": isn_eq_dst, "sport": tcp.sport}
            self.pending[fwd] = {"key": fwd, "ts": ts, "isn": tcp.seq, "syn": syn, "hs": None,
                                 "synack": False, "server_ws": False, "mac": src_mac}
            return

        # 2. server SYN-ACK: remember whether the server offered window scaling
        if flags & F_SYN and flags & F_ACK and rev in self.pending:
            st = self.pending[rev]
            if tcp.ack == (st["isn"] + 1) & 0xFFFFFFFF:
                st["synack"] = True
                st["server_ws"] = "WS" in parse_options(bytes(tcp.opts))[0]
            return

        # 2b. server RST to the SYN (closed port): no handshake info
        if flags & F_RST and rev in self.pending and not self.pending[rev]["synack"]:
            self.finish(rev)
            return

        # 3. client's reply to the SYN-ACK
        if fwd in self.pending and self.pending[fwd]["synack"]:
            st = self.pending[fwd]
            if flags & F_RST:
                st["hs"] = {"outcome": "RST", "ack_window_bytes": None, "ack_ttl": ttl, "ack_ipid": ipid}
            elif flags & F_ACK:
                cws = st["syn"]["wscale"]
                scaled = cws is not None and st["server_ws"]
                st["hs"] = {"outcome": "ACK", "ack_window_bytes": tcp.win << cws if scaled else tcp.win,
                            "ack_ttl": ttl, "ack_ipid": ipid}
            else:
                return
            self.finish(fwd)

    def close(self):
        for key in list(self.pending):
            self.finish(key)


PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",      # pcap, microsecond
               b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}      # pcap, nanosecond
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def open_capture(path):
    """Open a capture, transparently decompressing gzip (MAWI ships .pcap.gz), bz2 or xz."""
    with open(path, "rb") as f:
        head = f.read(6)
    if head[:2] == b"\x1f\x8b":
        import gzip
        return gzip.open(path, "rb")
    if head[:3] == b"BZh":
        import bz2
        return bz2.open(path, "rb")
    if head[:6] == b"\xfd7zXZ\x00":
        import lzma
        return lzma.open(path, "rb")
    return open(path, "rb")


def read_frames(path):
    f = open_capture(path)
    magic = f.read(4)
    f.close()
    if magic not in PCAP_MAGICS and magic != PCAPNG_MAGIC:
        sys.exit(f"{path}: not a pcap/pcapng file (first bytes {magic.hex(' ')}). "
                 "If it was downloaded from a web page, check it isn't an HTML error page.")
    f = open_capture(path)
    reader = dpkt.pcapng.Reader(f) if magic == PCAPNG_MAGIC else dpkt.pcap.Reader(f)
    linktype = reader.datalink()
    for ts, buf in reader:
        yield float(ts), buf, linktype
    f.close()


def load_labels(path):
    labels = {}
    if not path:
        return labels
    with open(path, newline="") as f:
        for row in csv.reader(f):
            if len(row) >= 2 and row[0].strip() and row[0].strip().lower() != "ip":
                labels[row[0].strip()] = row[1].strip()
    return labels


def load_mac_labels(path):
    """CSV with a header containing mac, label and host columns (other columns ignored)."""
    if not path:
        return {}
    with open(path, newline="") as f:
        return {r["mac"].replace(":", "").strip().lower(): (r["label"].strip(), r["host"].strip())
                for r in csv.DictReader(f) if r["mac"].strip() and r["label"].strip()}


class RetransFilter:
    """Drops records that repeat an earlier record's SYN: same 4-tuple and ISN within `window` seconds.
    Records extracted before the Extractor fix of 2026-11-02 contain them (docs/thesis_lessons.md E17)."""

    def __init__(self, window=130.0):
        self.window, self.first, self.dropped = window, {}, 0

    def keep(self, r):
        if r.get("isn") is None:
            return True
        k = (r["conn_id"].rsplit("@", 1)[0], r["isn"])
        t = self.first.get(k)
        if t is not None and abs(r["ts"] - t) <= self.window:
            self.dropped += 1
            return False
        self.first[k] = r["ts"]
        return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcaps", nargs="+")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--timeout", type=float, default=10.0, help="seconds to wait for the handshake reply")
    ap.add_argument("--retrans-window", type=float, default=130.0,
                    help="seconds during which a repeat of an unanswered SYN (same 4-tuple and ISN) is not a new connection")
    ap.add_argument("--labels", help="CSV ip,label")
    ap.add_argument("--labels-mac", help="CSV mac,label,host: label by the SYN's source MAC (Ethernet captures)")
    ap.add_argument("--only-labeled", action="store_true")
    ap.add_argument("--syn-only", action="store_true",
                    help="input was pre-filtered to SYN/RST packets: emit hs=null (group B unknown)")
    ap.add_argument("--max-packets", type=int, default=0, help="stop after this many frames (0 = all)")
    ap.add_argument("--progress", type=int, default=5_000_000, help="report every N frames (0 = off)")
    a = ap.parse_args()

    with open(a.output, "w") as out:
        ex = Extractor(out, a.timeout, load_labels(a.labels), a.only_labeled, a.syn_only, load_mac_labels(a.labels_mac),
                       a.retrans_window)
        frames, t0 = 0, time.time()
        for path in a.pcaps:                             # files should be in time order
            for ts, buf, lt in read_frames(path):
                frames += 1
                ip = ip_layer(buf, lt)
                if ip is not None:
                    ex.packet(ts, ip, buf[6:12].hex() if lt == dpkt.pcap.DLT_EN10MB else None)
                if a.progress and frames % a.progress == 0:
                    rate = frames / (time.time() - t0)
                    print(f"  {frames:,} frames, {ex.n_emitted:,} records, {rate:,.0f} frames/s",
                          file=sys.stderr, flush=True)
                if a.max_packets and frames >= a.max_packets:
                    break
            if a.max_packets and frames >= a.max_packets:
                break
        ex.close()
    print(f"{ex.n_packets} TCP packets -> {ex.n_emitted} connection records -> {a.output}", file=sys.stderr)


if __name__ == "__main__":
    main()