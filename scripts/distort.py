#!/usr/bin/env python3
"""
Distortion and spoofing scenarios (SPEC 9.5 #3 and #5), applied to connection
records. Three groups, each with its own expected behaviour:

  path     changes made by the network (TTL hops, MSS clamping, IP ID rewriting):
           the method should still give the right label
  tuning   a user changes one OS setting (default TTL, timestamps, SACK, window
           scaling, ECN): right label or flagged, never a wrong label
  spoof    the SYN imitates another OS (SYN-only: the kernel still sends the real
           handshake ACK; full: SYN and ACK imitated): never the imitated label

Every simulated SYN is grounded in a documented source (see SOURCES): the Linux
kernel's option writer, p0f's signature database, RFC 3168, the OS documentation
for the default TTL. Settings whose effect is not documented are left out.

The same records drive every method; syn_packet() turns a record back into a SYN
packet, so p0f sees exactly what the other methods see.
"""
import copy
import random
import socket
import struct

import dpkt

SOURCES = {
    "linux layouts": "Linux kernel, net/ipv4/tcp_output.c, tcp_options_write(): MSS; SACK_PERM+TS, or NOP NOP TS, "
                     "or NOP NOP SACK_PERM; NOP WS",
    "windows layouts": "p0f v3 p0f.fp, 'Windows 7 or 8': 8192,2:mss,nop,ws,sok,ts (timestamps on); "
                       "8192,0:mss,nop,nop,sok (window scaling off)",
    "ecn": "RFC 3168 sec. 6.1.1: an ECN-setup SYN has ECE and CWR set",
    "ttl": "Linux sysctl net.ipv4.ip_default_ttl; Windows registry DefaultTTL; macOS sysctl net.inet.ip.ttl",
    "mss clamping": "middlebox clamping rewrites the MSS option only; a host-side tunnel lowers MSS and the "
                    "MSS-derived window (rule as in train_encoder.augment)",
}
TTL_TOPS = (32, 64, 128, 255)
MSS_VALUES = (1440, 1400, 1380, 1360, 1300, 1200)
HOPS = (0, 5, 10, 15, 20, 25, 30)


def ttl_top(ttl):
    for t in TTL_TOPS:
        if ttl <= t:
            return t
    return 255


def linux_layout(ts, sack, ws):
    """Option order written by the Linux kernel for a SYN (tcp_options_write)."""
    out = ["MSS"]
    if ts:
        out += ["SOK", "TS"] if sack else ["NOP", "NOP", "TS"]
    elif sack:
        out += ["NOP", "NOP", "SOK"]
    if ws:
        out += ["NOP", "WS"]
    return out


def _has(rec, tok):
    return tok in (rec["syn"].get("options") or [])


def _set_initial_ttl(rec, new_top):
    s, hs = rec["syn"], rec.get("hs")
    shift = new_top - ttl_top(s["ttl"])
    s["ttl"] = max(1, s["ttl"] + shift)
    if hs and hs.get("ack_ttl") is not None:
        hs["ack_ttl"] = max(1, hs["ack_ttl"] + shift)


def _rescale_ack(rec, new_ws):
    """The server reads the ACK window with the ADVERTISED scale (assumes the server offered scaling)."""
    hs, old_ws = rec.get("hs"), rec["syn"].get("wscale")
    if hs and hs.get("ack_window_bytes") is not None:
        raw = hs["ack_window_bytes"] >> old_ws if old_ws is not None else hs["ack_window_bytes"]
        hs["ack_window_bytes"] = raw << new_ws if new_ws is not None else raw


# ---------------------------------------------------------------- path
def ttl_hops(k):
    def f(rec, rng, ctx):
        s, hs = rec["syn"], rec.get("hs")
        s["ttl"] = max(1, s["ttl"] - k)
        if hs and hs.get("ack_ttl") is not None:
            hs["ack_ttl"] = max(1, hs["ack_ttl"] - k)
        return rec
    return f


def mss_middlebox(m):
    def f(rec, rng, ctx):
        s = rec["syn"]
        if not s.get("mss") or s["mss"] <= m:
            return None
        s["mss"] = m
        return rec
    return f


def mss_tunnel(m):
    def f(rec, rng, ctx):
        s, hs = rec["syn"], rec.get("hs")
        mss, win = s.get("mss"), s.get("window") or 0
        if not mss or mss <= m:
            return None
        if win > 0 and win == (65535 // mss) * mss:
            new = (65535 // m) * m
        elif win > 0 and win % mss == 0:
            new = (win // mss) * m
        else:
            new = win
        if hs and hs.get("ack_window_bytes") and win > 0:
            hs["ack_window_bytes"] = int(round(hs["ack_window_bytes"] * new / win))
        s["mss"], s["window"] = m, new
        return rec
    return f


def ipid_rewrite(rec, rng, ctx):
    s, hs = rec["syn"], rec.get("hs")
    if s.get("ipid") is None:
        return None
    s["ipid"] = rng.randint(1, 65535)
    if hs and hs.get("ack_ipid") is not None:
        hs["ack_ipid"] = rng.randint(1, 65535)                # independent rewrite: the +1 step is lost
    return rec


# ---------------------------------------------------------------- tuning
def set_ttl(top):
    def f(rec, rng, ctx):
        if ttl_top(rec["syn"]["ttl"]) == top:
            return None
        _set_initial_ttl(rec, top)
        return rec
    return f


def linux_toggle(ts=None, sack=None, ws=None):
    def f(rec, rng, ctx):
        s = rec["syn"]
        cur = {"ts": _has(rec, "TS"), "sack": _has(rec, "SOK"), "ws": _has(rec, "WS")}
        new = {"ts": cur["ts"] if ts is None else ts, "sack": cur["sack"] if sack is None else sack,
               "ws": cur["ws"] if ws is None else ws}
        if new == cur:
            return None
        s["options"] = linux_layout(new["ts"], new["sack"], new["ws"])
        if not new["ts"]:
            s["ts_val"] = s["ts_ecr"] = None
        if not new["ws"]:
            s["wscale"] = None                                  # ACK window in bytes is unchanged
        return rec
    return f


def windows_ts_on(rec, rng, ctx):
    s = rec["syn"]
    if _has(rec, "TS") or not _has(rec, "WS"):
        return None
    s["options"] = ["MSS", "NOP", "WS", "SOK", "TS"]
    s["ts_val"], s["ts_ecr"] = rng.randint(1, 2 ** 31), 0
    return rec


def windows_ws_off(rec, rng, ctx):
    s = rec["syn"]
    if not _has(rec, "WS"):
        return None
    s["options"] = ["MSS", "NOP", "NOP", "SOK"]
    s["wscale"] = None
    return rec


def ecn_on(rec, rng, ctx):
    s = rec["syn"]
    if s.get("ece") and s.get("cwr"):
        return None
    s["ece"] = s["cwr"] = True
    return rec


# ---------------------------------------------------------------- spoof
SYN_FIELDS = ("window", "options", "mss", "wscale", "ttl", "df", "eol_pad", "ece", "cwr")


def spoof(target, full):
    def f(rec, rng, ctx):
        tmpl = ctx["templates"][target]
        s, ts = rec["syn"], tmpl["syn"]
        new_ws = ts.get("wscale")
        if not full:
            _rescale_ack(rec, new_ws)                           # kernel ACK, read with the spoofed scale
        for k in SYN_FIELDS:
            s[k] = copy.deepcopy(ts.get(k))
        if "TS" in (ts.get("options") or []):
            s["ts_val"] = s.get("ts_val") or rng.randint(1, 2 ** 31)
            s["ts_ecr"] = 0
        else:
            s["ts_val"] = s["ts_ecr"] = None
        if full and rec.get("hs") and tmpl.get("hs"):
            th = tmpl["hs"]
            rec["hs"] = {"outcome": rec["hs"].get("outcome"), "ack_window_bytes": th.get("ack_window_bytes"),
                         "ack_ttl": s["ttl"],
                         "ack_ipid": (s["ipid"] + th["ipid_step"]) % 65536 if s.get("ipid") is not None
                         and th.get("ipid_step") is not None else None}
            if rec["hs"]["outcome"] != "ACK":
                rec["hs"]["ack_window_bytes"] = None
        return rec
    return f


def scenarios():
    """(name, group, strength, families it applies to (None = all), function)."""
    out = []
    for k in HOPS:
        out.append((f"ttl_hops_{k}", "path", k, None, ttl_hops(k)))
    for m in MSS_VALUES:
        out.append((f"mss_middlebox_{m}", "path", m, None, mss_middlebox(m)))
        out.append((f"mss_tunnel_{m}", "path", m, None, mss_tunnel(m)))
    out.append(("ipid_rewrite", "path", None, None, ipid_rewrite))
    out += [("linux_ttl128", "tuning", None, {"linux"}, set_ttl(128)),
            ("linux_ts_off", "tuning", None, {"linux"}, linux_toggle(ts=False)),
            ("linux_sack_off", "tuning", None, {"linux"}, linux_toggle(sack=False)),
            ("linux_ws_off", "tuning", None, {"linux"}, linux_toggle(ws=False)),
            ("linux_ecn_on", "tuning", None, {"linux"}, ecn_on),
            ("windows_ttl64", "tuning", None, {"windows"}, set_ttl(64)),
            ("windows_ts_on", "tuning", None, {"windows"}, windows_ts_on),
            ("windows_ws_off", "tuning", None, {"windows"}, windows_ws_off),
            ("windows_ecn_on", "tuning", None, {"windows"}, ecn_on),
            ("macos_ttl128", "tuning", None, {"macos"}, set_ttl(128))]
    for t in ("windows", "linux", "macos"):
        for full in (False, True):
            out.append((f"spoof_{t}_{'full' if full else 'syn'}", "spoof", t,
                        {"windows", "linux", "macos"} - {t}, spoof(t, full)))
    return out


def apply(rec, fn, rng, ctx):
    r = copy.deepcopy(rec)
    return fn(r, rng, ctx)


def templates(recs):
    """Most frequent SYN per OS family (and its typical handshake) among the labeled records."""
    from collections import Counter
    by = {}
    for r in recs:
        fam = r["label"].split("/")[0]
        s = r["syn"]
        key = (s.get("window"), tuple(s.get("options") or []), s.get("mss"), s.get("wscale"), ttl_top(s["ttl"]),
               bool(s.get("df")))
        by.setdefault(fam, Counter())[key] += 1
    out = {}
    for fam, cnt in by.items():
        key = cnt.most_common(1)[0][0]
        rep = next(r for r in recs if r["label"].split("/")[0] == fam and
                   (r["syn"].get("window"), tuple(r["syn"].get("options") or []), r["syn"].get("mss"),
                    r["syn"].get("wscale"), ttl_top(r["syn"]["ttl"]), bool(r["syn"].get("df"))) == key
                   and r.get("hs") and r["hs"].get("outcome") == "ACK")
        hs = rep["hs"]
        step = (hs["ack_ipid"] - rep["syn"]["ipid"]) % 65536 if hs.get("ack_ipid") is not None and \
            rep["syn"].get("ipid") is not None else None
        out[fam] = {"syn": copy.deepcopy(rep["syn"]), "hs": {"ack_window_bytes": hs.get("ack_window_bytes"),
                                                             "ipid_step": step}, "from_host": rep["host"]}
    return out


# ---------------------------------------------------------------- packets (for p0f)
def _options_bytes(s):
    b = b""
    for t in s.get("options") or []:
        if t == "MSS":
            b += struct.pack("!BBH", 2, 4, s.get("mss") or 1460)
        elif t == "NOP":
            b += b"\x01"
        elif t == "WS":
            b += struct.pack("!BBB", 3, 3, s.get("wscale") or 0)
        elif t == "SOK":
            b += b"\x04\x02"
        elif t == "TS":
            b += struct.pack("!BBII", 8, 10, s.get("ts_val") or 0, s.get("ts_ecr") or 0)
    pad = int(s.get("eol_pad") or 0)
    if pad:
        b += b"\x00" * pad                                      # EOL followed by zero padding
    while len(b) % 4:
        b += b"\x00"
    return b


def syn_packet(rec, src_ip, sport=None):
    """Ethernet frame with the record's SYN, from src_ip (records are re-addressed so p0f can tell copies apart)."""
    s = rec["syn"]
    flags = dpkt.tcp.TH_SYN | (dpkt.tcp.TH_ECE if s.get("ece") else 0) | (dpkt.tcp.TH_CWR if s.get("cwr") else 0)
    tcp = dpkt.tcp.TCP(sport=sport or s.get("sport") or 40000, dport=rec.get("dport") or 80,
                       seq=rec.get("isn") or 1, ack=0, flags=flags, win=s.get("window") or 0,
                       opts=_options_bytes(s), data=b"\x00" * int(s.get("payload_len") or 0))
    tcp.off = 5 + len(tcp.opts) // 4                            # header length must cover the options
    ip = dpkt.ip.IP(src=socket.inet_aton(src_ip), dst=socket.inet_aton(rec.get("dst") or "192.0.2.1"),
                    p=dpkt.ip.IP_PROTO_TCP, ttl=s["ttl"], id=s.get("ipid") or 0, data=tcp)
    ip.df = 1 if s.get("df") else 0
    ip.len = len(ip)
    tcp.ulen = len(tcp)
    eth = dpkt.ethernet.Ethernet(src=b"\x02\x00\x00\x00\x00\x01", dst=b"\x02\x00\x00\x00\x00\x02",
                                 type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    return bytes(eth)
