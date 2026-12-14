"""Anonymised copies of the lab captures, the originals left untouched.

usage: anonymize_lab.py [--key KEYFILE] [--out DIR]
  defaults: key  data/test/lab/anonymization-key.PRIVATE  (created if missing)
            out  data/test/lab/anonymized/

What changes, in every packet:
- IPv4 and IPv6 addresses: a keyed, prefix-preserving mapping (two addresses
  that share an n-bit prefix share one after mapping), the same in every
  capture. Private, loopback, link-local IPv4, multicast and unspecified
  addresses are kept: they identify nobody. Link-local (fe80::/10) and ULA
  (fc00::/7) IPv6 keep their 64-bit prefix but get a new interface ID, which
  often embeds the MAC; a solicited-node multicast address gets new low 24
  bits for the same reason.
- MAC addresses: keyed, random, locally administered unicast; broadcast and
  multicast kept (but 33:33:ff:xx:xx:xx gets new low 24 bits).
- Inside packets: ARP sender/target, the header quoted in ICMP and ICMPv6
  errors, IPv6 neighbour discovery (target, link-layer options, advertised
  prefixes, RDNSS servers), and DNS / mDNS / LLMNR messages over UDP and TCP
  (A and AAAA records in every section, the ipv4hint / ipv6hint of SVCB and
  HTTPS records, the EDNS client-subnet option). An address cut short by the
  snaplen is mapped as far as it was captured: with a prefix-preserving
  mapping its first bytes are exactly those of the mapped full address.
- Checksums (IPv4 header, TCP, UDP, ICMP, ICMPv6) are updated incrementally
  (RFC 1624), so they stay exactly as valid as they were, even in packets cut
  short by the snaplen.

Nothing else in a packet changes: TTL, IP ID, TCP options, window, sequence
numbers and payload are as captured. pcap files keep their headers byte for
byte; pcapng files lose their text metadata (interface names and addresses,
OS and hardware strings, comments, name-resolution and secrets blocks) and
per-packet options, and keep the timestamp resolution.

Labels: records/lab.jsonl is rewritten with the same mapping (conn_id, dst),
so the anonymised captures stay labelled.

The key decides the mapping: keep it private. Anyone with it can undo the
anonymisation; without it, the same captures get a different mapping.
"""
import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import struct
import sys
from collections import Counter

LAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "test", "lab")


class Anonymizer:
    def __init__(self, key: bytes):
        self.key = key
        self.v4, self.v6, self.mac = {}, {}, {}
        self.changed = Counter()

    def _prf_bit(self, tag: bytes, prefix_bits: int, length: int) -> int:
        msg = tag + length.to_bytes(1, "big") + prefix_bits.to_bytes(16, "big")
        return hmac.new(self.key, msg, hashlib.sha256).digest()[0] & 1

    def _prefix_preserving(self, value: int, bits: int, tag: bytes) -> int:
        out = 0
        for i in range(bits):
            prefix = value >> (bits - i)
            bit = (value >> (bits - 1 - i)) & 1
            out = (out << 1) | (bit ^ self._prf_bit(tag, prefix, i))
        return out

    def _hash_bits(self, tag: bytes, data: bytes, bits: int) -> int:
        return int.from_bytes(hmac.new(self.key, tag + data, hashlib.sha256).digest(), "big") >> (256 - bits)

    def ipv4(self, raw: bytes) -> bytes:
        if raw not in self.v4:
            a = ipaddress.IPv4Address(raw)
            if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved \
                    or a.is_unspecified or a in ipaddress.ip_network("100.64.0.0/10"):
                self.v4[raw] = raw
            else:
                self.v4[raw] = self._prefix_preserving(int(a), 32, b"v4").to_bytes(4, "big")
        return self.v4[raw]

    def ipv6(self, raw: bytes) -> bytes:
        if raw not in self.v6:
            a = ipaddress.IPv6Address(raw)
            v = int(a)
            if a.is_unspecified or a.is_loopback:
                out = raw
            elif a.is_multicast:
                if raw[:13] == bytes.fromhex("ff0200000000000000000001ff"):  # solicited-node
                    out = raw[:13] + self._hash_bits(b"sn", raw[13:], 24).to_bytes(3, "big")
                else:
                    out = raw
            elif a.ipv4_mapped is not None:
                out = raw[:12] + self.ipv4(raw[12:])
            elif a.is_link_local or a in ipaddress.ip_network("fc00::/7"):
                out = raw[:8] + self._hash_bits(b"iid", raw[8:], 64).to_bytes(8, "big")
            else:
                out = self._prefix_preserving(v, 128, b"v6").to_bytes(16, "big")
            self.v6[raw] = out
        return self.v6[raw]

    def macaddr(self, raw: bytes) -> bytes:
        if raw not in self.mac:
            if raw in (b"\x00" * 6, b"\xff" * 6):
                out = raw
            elif raw[0] & 1:  # multicast
                out = raw[:3] + self._hash_bits(b"mm", raw[3:], 24).to_bytes(3, "big") if raw[:3] == b"\x33\x33\xff" else raw
            else:
                h = hmac.new(self.key, b"mac" + raw, hashlib.sha256).digest()[:6]
                out = bytes([(h[0] & 0xFC) | 0x02]) + h[1:]
            self.mac[raw] = out
        return self.mac[raw]


def csum_update(buf, at, old: bytes, new: bytes, udp4=False):
    """RFC 1624 incremental update of the 16-bit checksum at `at` for `old`
    replaced by `new` (even lengths, word-aligned within what it covers)."""
    if at + 2 > len(buf) or old == new:
        return
    c = (buf[at] << 8) | buf[at + 1]
    if udp4 and c == 0:  # no checksum
        return
    s = ~c & 0xFFFF
    for i in range(0, len(old), 2):
        s += ~((old[i] << 8) | old[i + 1]) & 0xFFFF
        s += (new[i] << 8) | new[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    c = ~s & 0xFFFF
    if udp4 and c == 0:
        c = 0xFFFF
    buf[at], buf[at + 1] = c >> 8, c & 0xFF


def put_aligned(buf, at, n, fn, csum_at, base):
    """Replace buf[at:at+n] with fn(old) where it may sit at an odd offset in
    the bytes the checksum at `csum_at` covers (from `base`): the update is
    made over the whole 16-bit words around it."""
    if at + n > len(buf):
        return
    old = bytes(buf[at:at + n])
    new = fn(old)
    if new == old:
        return
    lo = base + ((at - base) // 2) * 2
    hi = base + -(-(at + n - base) // 2) * 2
    if hi > len(buf):  # the last word is cut short: pad it as the checksum does
        before = bytes(buf[lo:]) + b"\x00" * (hi - len(buf))
    else:
        before = bytes(buf[lo:hi])
    buf[at:at + n] = new
    after = (bytes(buf[lo:]) + b"\x00" * (hi - len(buf))) if hi > len(buf) else bytes(buf[lo:hi])
    if csum_at is not None:
        csum_update(buf, csum_at, before, after)


def put(buf, at, n, fn, checksums=()):
    """Replace buf[at:at+n] with fn(old), updating each (offset, udp4) checksum."""
    if at + n > len(buf):
        return b"", b""
    old = bytes(buf[at:at + n])
    new = fn(old)
    if new != old:
        buf[at:at + n] = new
        for c_at, udp4 in checksums:
            csum_update(buf, c_at, old, new, udp4)
    return old, new


class Rewriter:
    def __init__(self, anon: Anonymizer):
        self.a = anon
        self.stats = Counter()

    def frame(self, buf: bytearray):
        if len(buf) < 14:
            return
        put(buf, 0, 6, self.a.macaddr)
        put(buf, 6, 6, self.a.macaddr)
        off, etype = 14, (buf[12] << 8) | buf[13]
        while etype in (0x8100, 0x88A8) and off + 4 <= len(buf):
            etype, off = (buf[off + 2] << 8) | buf[off + 3], off + 4
        if etype == 0x0800:
            self.ipv4(buf, off, outer_csums=())
            self.stats["ipv4"] += 1
        elif etype == 0x86DD:
            self.ipv6(buf, off, outer_csums=())
            self.stats["ipv6"] += 1
        elif etype == 0x0806:
            self.arp(buf, off)
            self.stats["arp"] += 1
        else:
            self.stats[f"other ethertype {etype:#06x}"] += 1

    def arp(self, buf, off):
        if off + 28 > len(buf) or buf[off:off + 4] != b"\x00\x01\x08\x00":
            return
        put(buf, off + 8, 6, self.a.macaddr)
        put(buf, off + 14, 4, self.a.ipv4)
        put(buf, off + 18, 6, self.a.macaddr)
        put(buf, off + 24, 4, self.a.ipv4)

    def ipv4(self, buf, off, outer_csums, quoted=False):
        """`outer_csums`: checksums of an enclosing ICMP message covering these bytes."""
        if off + 20 > len(buf):
            return
        ihl = (buf[off] & 0x0F) * 4
        proto = buf[off + 9]
        frag = ((buf[off + 6] << 8) | buf[off + 7]) & 0x1FFF
        t = off + ihl
        tcsum = []
        if not quoted and frag == 0:
            if proto == 6:
                tcsum = [(t + 16, False)]
            elif proto == 17:
                tcsum = [(t + 6, True)]
        hdr = [(off + 10, False)]
        old_hdr_sum = bytes(buf[off + 10:off + 12])
        for at in (off + 12, off + 16):
            put(buf, at, 4, self.a.ipv4, hdr + tcsum + list(outer_csums))
        if not quoted and frag == 0 and proto in (6, 17):
            self.dns(buf, t, proto)
        # The IPv4 header checksum moved too: an enclosing ICMP checksum covers it.
        if outer_csums:
            for c_at, udp4 in outer_csums:
                csum_update(buf, c_at, old_hdr_sum, bytes(buf[off + 10:off + 12]), udp4)
        if not quoted and frag == 0 and proto == 1 and t + 8 <= len(buf):
            if buf[t] in (3, 4, 5, 11, 12):  # errors quote the offending header
                self.ipv4(buf, t + 8, outer_csums=[(t + 2, False)], quoted=True)

    def ipv6(self, buf, off, outer_csums, quoted=False):
        if off + 40 > len(buf):
            return
        nh, p = buf[off + 6], off + 40
        transport = None
        while p + 2 <= len(buf):
            if nh in (0, 43, 60):
                nh, p = buf[p], p + (buf[p + 1] + 1) * 8
            elif nh == 44:
                if p + 8 > len(buf):
                    break
                first = (((buf[p + 2] << 8) | buf[p + 3]) & 0xFFF8) == 0
                nh, p = buf[p], p + 8
                if not first:
                    break
            else:
                transport = (nh, p)
                break
        tcsum = []
        if transport and not quoted:
            nh, p = transport
            if nh == 6:
                tcsum = [(p + 16, False)]
            elif nh == 17:
                tcsum = [(p + 6, False)]
            elif nh == 58:
                tcsum = [(p + 2, False)]
        for at in (off + 8, off + 24):
            put(buf, at, 16, self.a.ipv6, tcsum + list(outer_csums))
        if transport and not quoted and transport[0] == 58:
            self.icmpv6(buf, transport[1])
        if transport and not quoted and transport[0] in (6, 17):
            self.dns(buf, transport[1], transport[0])

    DNS_PORTS = (53, 5353, 5355)  # DNS, mDNS, LLMNR

    def partial(self, buf, at, width, mapper, csum_at, t):
        """An address that may be cut short by the snaplen: the bytes that
        were captured are mapped as the start of the full address, which a
        prefix-preserving mapping does exactly."""
        n = min(width, len(buf) - at)
        if n <= 0:
            return
        put_aligned(buf, at, n, lambda old: mapper(old + b"\x00" * (width - len(old)))[:len(old)], csum_at, t)

    def svcb(self, buf, r, rdlen, csum_at, t):
        end = r + rdlen
        i = r + 2  # priority
        for _ in range(128):  # target name, uncompressed
            if i >= len(buf):
                return
            n = buf[i]
            i += 1 + n
            if n == 0:
                break
        while i + 4 <= min(end, len(buf)):
            key, vlen = (buf[i] << 8) | buf[i + 1], (buf[i + 2] << 8) | buf[i + 3]
            v = i + 4
            if key == 4:
                for at in range(v, v + vlen, 4):
                    self.partial(buf, at, 4, self.a.ipv4, csum_at, t)
                self.stats["dns ipv4hint"] += 1
            elif key == 6:
                for at in range(v, v + vlen, 16):
                    self.partial(buf, at, 16, self.a.ipv6, csum_at, t)
                self.stats["dns ipv6hint"] += 1
            i = v + vlen

    def dns(self, buf, t, proto):
        """Addresses in a DNS message: A and AAAA records in every section,
        and the EDNS client-subnet option. Over TCP the message follows a
        2-byte length; a message continued from an earlier segment does not
        parse and is left alone."""
        if t + 8 > len(buf):
            return
        sport, dport = (buf[t] << 8) | buf[t + 1], (buf[t + 2] << 8) | buf[t + 3]
        if sport not in self.DNS_PORTS and dport not in self.DNS_PORTS:
            return
        if proto == 6:
            if t + 13 > len(buf):
                return
            # One segment can hold several messages, each after its 2-byte length.
            q, csum_at = t + (buf[t + 12] >> 4) * 4, t + 16
            while q + 2 <= len(buf):
                mlen = (buf[q] << 8) | buf[q + 1]
                if mlen < 12:
                    return
                self.dns_message(buf, q + 2, csum_at, t)
                q += 2 + mlen
            return
        csum_at = t + 6
        if buf[csum_at] == 0 and buf[csum_at + 1] == 0:
            csum_at = None  # UDP over IPv4 without a checksum
        self.dns_message(buf, t + 8, csum_at, t)

    def dns_message(self, buf, p, csum_at, t):
        """One DNS message at `p`; `t` is where the checksum's coverage starts."""
        if p + 12 > len(buf):
            return
        counts = [(buf[p + i] << 8) | buf[p + i + 1] for i in (4, 6, 8, 10)]
        if sum(counts) > 512:
            return  # not a DNS header
        i = p + 12

        def skip_name(i):
            for _ in range(128):
                if i >= len(buf):
                    return None
                n = buf[i]
                if n == 0:
                    return i + 1
                if n & 0xC0 == 0xC0:
                    return i + 2
                if n & 0xC0:
                    return None
                i += 1 + n
            return None

        for _ in range(counts[0]):  # questions
            i = skip_name(i)
            if i is None or i + 4 > len(buf):
                return
            i += 4
        for _ in range(sum(counts[1:])):  # answers, authority, additional
            i = skip_name(i)
            if i is None or i + 10 > len(buf):
                return
            rtype = (buf[i] << 8) | buf[i + 1]
            rdlen = (buf[i + 8] << 8) | buf[i + 9]
            r = i + 10
            if rtype == 1 and rdlen == 4:
                self.partial(buf, r, 4, self.a.ipv4, csum_at, t)
                self.stats["dns A"] += 1
            elif rtype == 28 and rdlen == 16:
                self.partial(buf, r, 16, self.a.ipv6, csum_at, t)
                self.stats["dns AAAA"] += 1
            elif rtype in (64, 65):  # SVCB / HTTPS: ipv4hint (4) and ipv6hint (6)
                self.svcb(buf, r, rdlen, csum_at, t)
            elif rtype == 41:  # OPT: look for the client-subnet option (code 8)
                o = r
                while o + 4 <= min(r + rdlen, len(buf)):
                    code, olen = (buf[o] << 8) | buf[o + 1], (buf[o + 2] << 8) | buf[o + 3]
                    if code == 8 and olen >= 4 and o + 4 + olen <= len(buf):
                        family, nbytes = (buf[o + 4] << 8) | buf[o + 5], olen - 4
                        width = 4 if family == 1 else 16
                        if family in (1, 2) and nbytes <= width:
                            mapper = self.a.ipv4 if family == 1 else self.a.ipv6
                            put_aligned(buf, o + 8, nbytes,
                                        lambda old: mapper(old + b"\x00" * (width - len(old)))[:len(old)], csum_at, t)
                            self.stats["dns client subnet"] += 1
                    o += 4 + olen
            i = r + rdlen

    def icmpv6(self, buf, p):
        if p + 8 > len(buf):
            return
        typ, cs = buf[p], [(p + 2, False)]
        if typ < 128:  # errors quote the offending packet
            self.ipv6(buf, p + 8, outer_csums=cs, quoted=True)
            return
        if typ in (135, 136):  # neighbour solicitation / advertisement: target
            put(buf, p + 8, 16, self.a.ipv6, cs)
            opts = p + 24
        elif typ == 137:  # redirect: target and destination
            put(buf, p + 8, 16, self.a.ipv6, cs)
            put(buf, p + 24, 16, self.a.ipv6, cs)
            opts = p + 40
        elif typ == 133:
            opts = p + 8
        elif typ == 134:
            opts = p + 16
        else:
            return
        while opts + 8 <= len(buf):
            otype, olen = buf[opts], buf[opts + 1] * 8
            if olen == 0:
                break
            if otype in (1, 2) and olen >= 8:  # source / target link-layer address
                put(buf, opts + 2, 6, self.a.macaddr, cs)
            elif otype == 3 and olen >= 32:  # prefix information
                put(buf, opts + 16, 16, self.a.ipv6, cs)
            elif otype == 25:  # RDNSS: DNS server addresses
                for at in range(opts + 8, opts + olen, 16):
                    put(buf, at, 16, self.a.ipv6, cs)
            opts += olen


def rewrite_pcap(src, dst, rw):
    with open(src, "rb") as f, open(dst, "wb") as g:
        head = f.read(24)
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            end = ">"
        else:
            raise ValueError(f"{src}: not a pcap file")
        if struct.unpack(end + "I", head[20:24])[0] != 1:
            raise ValueError(f"{src}: only Ethernet captures are handled")
        g.write(head)
        n = 0
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            incl = struct.unpack(end + "IIII", rec)[2]
            data = bytearray(f.read(incl))
            rw.frame(data)
            g.write(rec)
            g.write(data)
            n += 1
    return n, Counter()


def rewrite_pcapng(src, dst, rw):
    dropped = Counter()
    n = 0
    with open(src, "rb") as f, open(dst, "wb") as g:
        end = "<"
        while True:
            head = f.read(8)
            if len(head) < 8:
                break
            btype = struct.unpack("<I", head[:4])[0]
            if btype == 0x0A0D0D0A:  # section header: byte order from its magic
                peek = f.read(4)
                end = "<" if peek == b"\x4d\x3c\x2b\x1a" else ">"
                blen = struct.unpack(end + "I", head[4:])[0]
                body = peek + f.read(blen - 12)
            else:
                blen = struct.unpack(end + "I", head[4:])[0]
                body = f.read(blen - 8)
            btype = struct.unpack(end + "I", head[:4])[0]
            core = body[:-4]  # without the trailing length

            def block(t, payload):
                pad = (-len(payload)) % 4
                payload = payload + b"\x00" * pad
                length = 12 + len(payload)
                return struct.pack(end + "II", t, length) + payload + struct.pack(end + "I", length)

            def options(raw, keep):
                out, i = b"", 0
                while i + 4 <= len(raw):
                    code, olen = struct.unpack(end + "HH", raw[i:i + 4])
                    if code == 0:
                        break
                    val = raw[i + 4:i + 4 + olen]
                    if code in keep:
                        out += struct.pack(end + "HH", code, olen) + val + b"\x00" * ((-olen) % 4)
                    i += 4 + olen + ((-olen) % 4)
                return out + (struct.pack(end + "HH", 0, 0) if out else b"")

            if btype == 0x0A0D0D0A:
                g.write(block(btype, core[:8] + struct.pack(end + "q", -1)))
            elif btype == 1:  # interface: keep link type, snaplen, timestamp resolution, FCS length
                g.write(block(btype, core[:8] + options(core[8:], keep={9, 13})))
            elif btype == 6:  # enhanced packet: rewrite, drop per-packet options (hash, comments)
                caplen = struct.unpack(end + "I", core[12:16])[0]
                data = bytearray(core[20:20 + caplen])
                rw.frame(data)
                g.write(block(btype, core[:20] + bytes(data)))
                n += 1
            elif btype == 3:  # simple packet
                data = bytearray(core[4:])
                rw.frame(data)
                g.write(block(btype, core[:4] + bytes(data)))
                n += 1
            elif btype == 5:  # interface statistics: keep, without options
                g.write(block(btype, core[:12]))
            else:  # name resolution, decryption secrets, custom, journal, ...
                dropped[f"block {btype:#x}"] += 1
    return n, dropped


def anonymize_labels(src, dst, anon):
    def addr(text):
        a = ipaddress.ip_address(text)
        return str(ipaddress.ip_address(anon.ipv4(a.packed) if a.version == 4 else anon.ipv6(a.packed)))

    def endpoint(ep):
        host, _, port = ep.rpartition(":")
        return f"{addr(host)}:{port}"

    n = 0
    with open(src, encoding="utf-8") as f, open(dst, "w", encoding="utf-8", newline="\n") as g:
        for line in f:
            r = json.loads(line)
            pair, _, ts = r["conn_id"].partition("@")
            client, server = pair.split("->")
            r["conn_id"] = f"{endpoint(client)}->{endpoint(server)}@{ts}"
            if "dst" in r:
                r["dst"] = addr(r["dst"])
            g.write(json.dumps(r) + "\n")
            n += 1
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--key", default=os.path.join(LAB, "anonymization-key.PRIVATE"))
    ap.add_argument("--out", default=os.path.join(LAB, "anonymized"))
    args = ap.parse_args()

    if not os.path.exists(args.key):
        with open(args.key, "w") as f:
            f.write(secrets.token_hex(32) + "\n")
        print(f"new key written to {args.key} (keep it private)")
    key = bytes.fromhex(open(args.key).read().strip())
    anon = Anonymizer(key)

    captures = []
    for run in ("raw", "ipv6_first_run"):
        for host in sorted(os.listdir(os.path.join(LAB, run))):
            for name in ("capture.pcap", "capture.pcapng"):
                p = os.path.join(LAB, run, host, name)
                if os.path.exists(p):
                    captures.append((run, host, name, p))

    for run, host, name, src in captures:
        out_dir = os.path.join(args.out, run, host)
        os.makedirs(out_dir, exist_ok=True)
        dst = os.path.join(out_dir, name)
        rw = Rewriter(anon)
        n, dropped = (rewrite_pcapng if name.endswith("pcapng") else rewrite_pcap)(src, dst, rw)
        print(f"{run}/{host}/{name}: {n:,} packets {dict(rw.stats)}" + (f" dropped {dict(dropped)}" if dropped else ""))

    labels_src = os.path.join(LAB, "records", "lab.jsonl")
    os.makedirs(os.path.join(args.out, "records"), exist_ok=True)
    n = anonymize_labels(labels_src, os.path.join(args.out, "records", "lab.jsonl"), anon)
    print(f"records/lab.jsonl: {n:,} labelled connections")
    print(f"addresses mapped: {len(anon.v4):,} IPv4, {len(anon.v6):,} IPv6, {len(anon.mac):,} MAC")


if __name__ == "__main__":
    sys.exit(main())
