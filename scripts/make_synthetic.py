#!/usr/bin/env python3
"""
Synthetic connections in the extractor's JSONL format, ONLY for smoke-testing
train_encoder.py end to end. The per-stack values are illustrative, not ground
truth; real evaluation must use CIC-IDS2017 / ToN_IoT / honeypot captures.

  python scripts/make_synthetic.py      (writes data/synthetic/syn_train.jsonl, syn_eval.jsonl)
"""
import argparse
import json
import random


def largest_mult(mss):
    return (65535 // mss) * mss


def stack_record(kind, rng, host):
    hops = rng.randint(2, 20)
    mss = rng.choice([1460] * 6 + [1440, 1400, 1380, 1360])  # some VPN / tunnel paths
    ipid = rng.randint(1, 65535)
    ts = rng.randint(1, 2**32 - 1)
    if kind == "linux":
        win = largest_mult(mss)
        syn = dict(window=win, mss=mss, wscale=7, options=["MSS", "SOK", "TS", "NOP", "WS"],
                   ttl=64 - hops, df=True, ipid=ipid, ts_val=ts, ts_ecr=0, sport=rng.randint(32768, 60999))
        hs = dict(outcome="ACK", ack_window_bytes=-(-win // 128) * 128, ack_ttl=64 - hops, ack_ipid=ipid + 1)
    elif kind == "windows":
        syn = dict(window=64240, mss=mss, wscale=8, options=["MSS", "NOP", "WS", "NOP", "NOP", "SOK"],
                   ttl=128 - hops, df=True, ipid=ipid, sport=rng.randint(49152, 65535))
        hs = dict(outcome="ACK", ack_window_bytes=1026 * 256, ack_ttl=128 - hops, ack_ipid=ipid + 1)
    elif kind == "macos":
        syn = dict(window=65535, mss=mss, wscale=6,
                   options=["MSS", "NOP", "WS", "NOP", "NOP", "TS", "SOK", "EOL"], eol_pad=2,
                   ttl=64 - hops, df=True, ipid=0, ts_val=ts, ts_ecr=0,
                   ece=rng.random() < 0.6, cwr=None, sport=rng.randint(49152, 65535))
        syn["cwr"] = syn["ece"]
        hs = dict(outcome="ACK", ack_window_bytes=131072, ack_ttl=64 - hops, ack_ipid=0)
    elif kind == "masscan":
        syn = dict(window=1024, mss=1460, wscale=None, options=["MSS"], ttl=255 - hops, df=False,
                   ipid=ipid, sport=rng.choice([40000, 40001, 61000]))
        hs = dict(outcome="RST", ack_window_bytes=None, ack_ttl=64 - hops, ack_ipid=None)
    elif kind == "zmap":
        syn = dict(window=65535, mss=None, wscale=None, options=[], ttl=255 - hops, df=False,
                   ipid=54321, sport=rng.randint(32768, 61000))
        hs = dict(outcome="RST", ack_window_bytes=None, ack_ttl=64 - hops, ack_ipid=None)
    else:
        raise ValueError(kind)
    if hs.get("ack_ipid") is not None:
        hs["ack_ipid"] %= 65536
    return {"host": host, "label": kind, "syn": syn, "hs": hs if rng.random() < 0.8 else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-train", default="data/synthetic/syn_train.jsonl")
    ap.add_argument("--out-eval", default="data/synthetic/syn_eval.jsonl")
    ap.add_argument("--n", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    kinds = ["linux", "windows", "macos", "masscan", "zmap"]
    weights = [0.35, 0.25, 0.1, 0.2, 0.1]
    hosts = {k: [f"{k}-{i}" for i in range(4)] for k in kinds}
    for path, n in ((a.out_train, a.n), (a.out_eval, a.n // 4)):
        with open(path, "w") as f:
            for i in range(n):
                k = rng.choices(kinds, weights)[0]
                r = stack_record(k, rng, rng.choice(hosts[k]))
                r["conn_id"] = f"{path}-{i}"
                f.write(json.dumps(r) + "\n")
    print(f"wrote {a.out_train} ({a.n}) and {a.out_eval} ({a.n // 4})")


if __name__ == "__main__":
    main()
