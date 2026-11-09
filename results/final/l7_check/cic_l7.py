"""
Read-only check: how much OS-version information do TLS ClientHello, SSH banner/KEXINIT and HTTP User-Agent carry in
CIC-IDS2017 Monday, compared with the TCP SYN fields? Input: monday_labeled_tcp.pcap (TCP sent by the 12 labeled hosts,
full payload). Output: printed tables + JSON in the scratchpad.

Per connection (src host, sport, dst, dport):
  tcp   : SYN tuple (TTL, DF, window, option kinds, MSS, WS)
  tls   : JA4-like (TLS version, SNI y/n, #ciphers, #extensions, ALPN, sorted ciphers, sorted extensions, sig algs)
          and JA3 (order kept, GREASE removed)
  ssh   : banner line, HASSH (kex;enc;mac;comp client->server lists)
  http  : User-Agent

Version information per layer:
  ceiling      : each fingerprint -> its most frequent version, all hosts known (optimistic, like the TCP ceiling)
  leave-1-host : for host h, use only the other hosts' connections; fingerprint seen elsewhere -> majority version there;
                 unseen fingerprint = 'no answer'. Scored on hosts whose version has >= 2 hosts (ubuntu14, ubuntu16, win10)
                 and as 'wrong-version rate' on single-host versions (any answer is wrong there).
"""
import csv
import hashlib
import json
import struct
import sys
from collections import Counter, defaultdict

import dpkt

PCAP, LABELS, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
lab = {r["ip"]: r["label"] for r in csv.DictReader(open(LABELS))}
GREASE = {0x0a0a + 0x1010 * i for i in range(16)}


def opts_kinds(tcp):
    k, mss, ws = [], None, None
    for o, d in dpkt.tcp.parse_opts(tcp.opts):
        k.append(o)
        if o == 2 and len(d) == 2:
            mss = struct.unpack("!H", d)[0]
        if o == 3 and len(d) == 1:
            ws = d[0]
    return tuple(k), mss, ws


def parse_ch(b):
    """TLS ClientHello from the start of a TLS stream (may be several records/segments already joined)."""
    if len(b) < 9 or b[0] != 0x16 or b[5] != 0x01:
        return None
    hl = int.from_bytes(b[6:9], "big")
    body = b[9:9 + hl]
    if len(body) < hl:
        return "incomplete"
    p = 0
    ver = struct.unpack("!H", body[p:p + 2])[0]; p += 2 + 32
    sl = body[p]; p += 1 + sl
    cl = struct.unpack("!H", body[p:p + 2])[0]; p += 2
    ciphers = [struct.unpack("!H", body[p + i:p + i + 2])[0] for i in range(0, cl, 2)]; p += cl
    ml = body[p]; p += 1 + ml
    exts, groups, pf, sig, alpn, sv, sni = [], [], [], [], [], [], False
    if p + 2 <= len(body):
        el = struct.unpack("!H", body[p:p + 2])[0]; p += 2
        end = p + el
        while p + 4 <= end:
            t, l = struct.unpack("!HH", body[p:p + 4]); d = body[p + 4:p + 4 + l]; p += 4 + l
            exts.append(t)
            try:
                if t == 0:
                    sni = True
                elif t == 10:
                    groups = [struct.unpack("!H", d[2 + i:4 + i])[0] for i in range(0, struct.unpack("!H", d[:2])[0], 2)]
                elif t == 11:
                    pf = list(d[1:1 + d[0]])
                elif t == 13:
                    sig = [struct.unpack("!H", d[2 + i:4 + i])[0] for i in range(0, struct.unpack("!H", d[:2])[0], 2)]
                elif t == 16:
                    q = 2
                    while q < len(d):
                        n = d[q]; alpn.append(d[q + 1:q + 1 + n].decode("latin1")); q += 1 + n
                elif t == 43:
                    sv = [struct.unpack("!H", d[1 + i:3 + i])[0] for i in range(0, d[0], 2)]
            except Exception:
                pass
    ng = lambda xs: [x for x in xs if x not in GREASE]
    ciphers, exts, groups, sv = ng(ciphers), ng(exts), ng(groups), ng(sv)
    tv = max(sv) if sv else ver
    ja3 = f"{ver},{'-'.join(map(str, ciphers))},{'-'.join(map(str, exts))},{'-'.join(map(str, groups))},{'-'.join(map(str, pf))}"
    h = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12]
    ja4 = (f"t{ {0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10', 0x0300: 's3'}.get(tv, '00')}"
           f"{'d' if sni else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{(alpn[0][:1] + alpn[0][-1:]) if alpn else '00'}"
           f"_{h(','.join(f'{c:04x}' for c in sorted(ciphers)))}"
           f"_{h(','.join(f'{e:04x}' for e in sorted(x for x in exts if x not in (0, 16))) + '_' + ','.join(f'{s:04x}' for s in sig))}")
    return {"ja4": ja4, "ja3": hashlib.md5(ja3.encode()).hexdigest(), "tls_max": hex(tv), "alpn": alpn[:2]}


def parse_kexinit(b):
    # SSH binary packet: uint32 len, byte padlen, byte msg(20), 16 cookie, 10 name-lists
    if len(b) < 22 or b[5] != 20:
        return None
    p = 6 + 16
    lists = []
    for _ in range(10):
        if p + 4 > len(b):
            return "incomplete"
        n = struct.unpack("!I", b[p:p + 4])[0]
        lists.append(b[p + 4:p + 4 + n].decode("latin1")); p += 4 + n
    kex, hk, enc, _, mac, _, comp = lists[0], lists[1], lists[2], lists[3], lists[4], lists[5], lists[6]
    return hashlib.md5(";".join([kex, enc, mac, comp]).encode()).hexdigest()


flows = {}          # key -> dict
buf = defaultdict(bytes)
with open(PCAP, "rb") as f:
    for ts, raw in dpkt.pcap.Reader(f):
        try:
            eth = dpkt.ethernet.Ethernet(raw)
            ip = eth.data
            if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.tcp.TCP):
                continue
        except Exception:
            continue
        tcp = ip.data
        src = ".".join(map(str, ip.src))
        if src not in lab:
            continue
        key = (src, tcp.sport, ".".join(map(str, ip.dst)), tcp.dport)
        syn = tcp.flags & dpkt.tcp.TH_SYN
        if syn and not tcp.flags & dpkt.tcp.TH_ACK:
            k, mss, ws = opts_kinds(tcp)
            flows[key] = {"host": src, "dport": tcp.dport, "sport": tcp.sport, "role": "client",
                          "tcp": f"{ip.ttl}|{int(bool(ip.off & dpkt.ip.IP_DF))}|{tcp.win}|{','.join(map(str, k))}|{mss}|{ws}"}
            buf.pop(key, None)
            continue
        if syn:   # SYN-ACK from a labeled host acting as server
            flows.setdefault(key, {"host": src, "dport": tcp.dport, "sport": tcp.sport, "role": "server"})
            continue
        fl = flows.get(key)
        if fl is None or not tcp.data or fl.get("done"):
            continue
        b = buf[key] + bytes(tcp.data)
        buf[key] = b
        if len(b) > 20000:
            fl["done"] = True; buf.pop(key, None); continue
        if b[:1] == b"\x16":
            r = parse_ch(b)
            if r == "incomplete":
                continue
            if r:
                fl.update(r)
            fl["done"] = True; buf.pop(key, None)
        elif b[:4] == b"SSH-":
            nl = b.find(b"\n")
            if nl < 0:
                continue
            fl["ssh_banner"] = b[:nl].decode("latin1").strip()
            rest = b[nl + 1:]
            if len(rest) >= 6:
                hs = parse_kexinit(rest)
                if hs == "incomplete":
                    continue
                if hs:
                    fl["hassh"] = hs
                fl["done"] = True; buf.pop(key, None)
        elif b[:4] in (b"GET ", b"POST", b"HEAD", b"PUT "):
            end = b.find(b"\r\n\r\n")
            if end < 0 and len(b) < 8000:
                continue
            for line in b[:end if end > 0 else len(b)].split(b"\r\n"):
                if line.lower().startswith(b"user-agent:"):
                    fl["ua"] = line[11:].decode("latin1").strip()
            fl["done"] = True; buf.pop(key, None)
        else:
            fl["done"] = True; buf.pop(key, None)

recs = [dict(v, label=lab[v["host"]]) for v in flows.values()]
json.dump(recs, open(OUT, "w"))
print("connections", len(recs))
