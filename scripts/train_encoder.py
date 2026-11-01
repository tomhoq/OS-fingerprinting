#!/usr/bin/env python3
"""
Contrastive encoder for passive TCP fingerprinting (one embedding per client connection).

Subcommands
-----------
  train   train the encoder on unlabeled connections (+ optional labeled eval set)
  embed   embed a JSONL file with a trained encoder (for clustering / evaluation)

Input format (JSONL, one record per client-initiated TCP connection)
--------------------------------------------------------------------
Produced by the Rust extractor. Only `syn` is required; everything else is optional.

{
  "conn_id": "...",            # metadata, never a feature
  "host":    "192.168.10.15",  # metadata: used for host-split evaluation only
  "label":   "windows",        # metadata: only used in the eval set
  "syn": {
    "window": 64240,           # raw 16-bit window field
    "mss": 1460,               # null if MSS option absent
    "wscale": 8,               # shift count, null if WS option absent
    "options": ["MSS","NOP","WS","NOP","NOP","SOK"],   # wire order, EOL excluded
    "eol_pad": 0,              # number of EOL/padding bytes after the options
    "ttl": 117,                # observed TTL (bucketed here, hop count discarded)
    "df": true,
    "ipid": 12345,             # null for IPv6
    "ece": false, "cwr": false,
    "ts_val": null, "ts_ecr": null,          # null if TS option absent
    "urg_ptr_no_flag": false, "ack_nonzero": false, "reserved_bits": false,
    "payload_len": 0,
    "isn_eq_dst": false,       # ISN == destination IPv4 address (Mirai tell)
    "sport": 51234
  },
  "hs": {                      # handshake ACK info, or null if unknown
    "outcome": "ACK",          # "ACK" | "RST" | "NONE"
    "ack_window_bytes": 262656,# ACK window field already scaled to bytes by the extractor
                               # (shifted by the client's wscale only if both sides sent WS)
    "ack_ttl": 117,
    "ack_ipid": 12346
  }
}

Option tokens: MSS NOP WS SOK TS EOL SACK TFO MPTCP OTHER (anything else -> OTHER).

Feature groups (see FEATURE LAYOUT below)
  A1  JA4T-equivalent: option layout, window, MSS, shift count       (always on)
  A2  extended SYN: TTL bucket, DF, IP ID, ECN, TS quirks, header quirks,
      option padding, crafted-packet tells                          (optional)
      (source port is NOT a feature since FEATURE_VERSION 2: it reflects host
       configuration and NAT, and split hosts of one OS into separate clusters)
  B   handshake: outcome, ACK window, ACK/SYN window ratio, TTL and
      IP ID change SYN->ACK                                          (optional)

All numeric transforms are fixed formulas (no learned statistics), so the
Rust featurizer can reproduce them exactly. `train` writes test_vectors.json
with inputs and expected embeddings to verify the Rust port.
"""
import argparse
import copy
import json
import math
import os
import random
import sys
import time

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

FEATURE_VERSION = 3

# ---------------------------------------------------------------- vocabularies
OPT_VOCAB = ["PAD", "EMPTY", "MSS", "NOP", "WS", "SOK", "TS", "EOL", "SACK", "TFO", "MPTCP", "OTHER"]
OPT_INDEX = {t: i for i, t in enumerate(OPT_VOCAB)}
MAX_OPTS = 12
TTL_BUCKETS = [32, 64, 128, 255]          # index 0..3, 4 = missing
HS_OUTCOMES = ["ACK", "RST", "NONE"]      # index 0..2, 3 = missing
SHIFT_ABSENT = 15                          # shift 0..14, 15 = WS option absent

# categorical features: (name, cardinality, embedding dim, group)
CAT_SPECS = [
    ("shift", 16, 4, "A1"),
    ("ttl_bucket", 5, 4, "A2"),
    ("hs_outcome", 4, 3, "B"),
    ("ipid_change", 5, 3, "B"),
]
CAT_MISSING = {"ttl_bucket": 4, "hs_outcome": 3, "ipid_change": 4}
CAT_INDEX = {n: i for i, (n, _, _, _) in enumerate(CAT_SPECS)}

# numeric features: (name, group)
NUM_SPECS = [
    # A1
    ("win_norm", "A1"), ("win_per_mss_log", "A1"),     # win_is_mss_mult removed in FEATURE_VERSION 3 (brittle)
    ("mss_log", "A1"), ("mss_absent", "A1"),
    # A2
    ("df", "A2"), ("ipid_zero", "A2"), ("ecn_setup", "A2"), ("ts_val_zero", "A2"),
    ("ts_ecr_nonzero", "A2"), ("urg_ptr_no_flag", "A2"), ("ack_nonzero", "A2"),
    ("reserved_bits", "A2"), ("payload_in_syn", "A2"), ("eol_pad", "A2"),
    ("isn_eq_dst", "A2"), ("ipid_54321", "A2"),
    # B
    ("ack_bytes_log", "B"), ("ack_ratio_log", "B"), ("ttl_change", "B"), ("ack_win_absent", "B"),
    # presence bits
    ("present_a2", "P"), ("present_b", "P"),
]
NUM_INDEX = {n: i for i, (n, _) in enumerate(NUM_SPECS)}
N_NUM = len(NUM_SPECS)
N_CAT = len(CAT_SPECS)

MASK_CONFIGS = {
    "A1": (False, False),
    "A1+A2": (True, False),
    "A1+B": (False, True),
    "A1+A2+B": (True, True),
}


# ---------------------------------------------------------------- featurization
def ttl_bucket(ttl):
    if ttl is None:
        return CAT_MISSING["ttl_bucket"]
    for i, b in enumerate(TTL_BUCKETS):
        if ttl <= b:
            return i
    return len(TTL_BUCKETS) - 1


def ipid_change(syn_ipid, ack_ipid):
    if syn_ipid is None or ack_ipid is None:
        return CAT_MISSING["ipid_change"]
    d = (ack_ipid - syn_ipid) % 65536
    if d == 0:
        return 0
    if d == 1:
        return 1
    if d <= 1024:
        return 2
    return 3


def featurize(rec, use_a2=True, use_b=True):
    """Raw record -> (opt_ids[MAX_OPTS], opt_len, cats[N_CAT], nums[N_NUM]).
    Must be mirrored exactly by the Rust featurizer."""
    syn = rec["syn"]
    hs = rec.get("hs")

    # option layout
    toks = [t if t in OPT_INDEX and t not in ("PAD", "EMPTY") else "OTHER" for t in (syn.get("options") or [])]
    toks = toks[:MAX_OPTS] or ["EMPTY"]
    opt_ids = [OPT_INDEX[t] for t in toks] + [0] * (MAX_OPTS - len(toks))
    opt_len = len(toks)

    nums = [0.0] * N_NUM
    cats = [0] * N_CAT

    # A1
    win = int(syn.get("window") or 0)
    mss = syn.get("mss")
    nums[NUM_INDEX["win_norm"]] = win / 65535.0
    if mss:
        nums[NUM_INDEX["win_per_mss_log"]] = math.log2(1.0 + win / mss) / 7.0
        nums[NUM_INDEX["mss_log"]] = math.log(mss) / math.log(65535.0)
    else:
        nums[NUM_INDEX["mss_absent"]] = 1.0
    ws = syn.get("wscale")
    cats[0] = SHIFT_ABSENT if ws is None else min(max(int(ws), 0), 14)

    # A2
    if use_a2:
        ipid = syn.get("ipid")
        ts_val, ts_ecr = syn.get("ts_val"), syn.get("ts_ecr")
        nums[NUM_INDEX["df"]] = float(bool(syn.get("df")))
        nums[NUM_INDEX["ipid_zero"]] = float(ipid == 0)
        nums[NUM_INDEX["ecn_setup"]] = float(bool(syn.get("ece")) and bool(syn.get("cwr")))
        nums[NUM_INDEX["ts_val_zero"]] = float(ts_val is not None and ts_val == 0)
        nums[NUM_INDEX["ts_ecr_nonzero"]] = float(ts_ecr is not None and ts_ecr != 0)
        nums[NUM_INDEX["urg_ptr_no_flag"]] = float(bool(syn.get("urg_ptr_no_flag")))
        nums[NUM_INDEX["ack_nonzero"]] = float(bool(syn.get("ack_nonzero")))
        nums[NUM_INDEX["reserved_bits"]] = float(bool(syn.get("reserved_bits")))
        nums[NUM_INDEX["payload_in_syn"]] = float((syn.get("payload_len") or 0) > 0)
        nums[NUM_INDEX["eol_pad"]] = min(int(syn.get("eol_pad") or 0), 8) / 8.0
        nums[NUM_INDEX["isn_eq_dst"]] = float(bool(syn.get("isn_eq_dst")))
        nums[NUM_INDEX["ipid_54321"]] = float(ipid == 54321)
        nums[NUM_INDEX["present_a2"]] = 1.0
        cats[CAT_INDEX["ttl_bucket"]] = ttl_bucket(syn.get("ttl"))
    else:
        cats[CAT_INDEX["ttl_bucket"]] = CAT_MISSING["ttl_bucket"]

    # B
    if use_b and hs:
        outcome = hs.get("outcome")
        cats[CAT_INDEX["hs_outcome"]] = HS_OUTCOMES.index(outcome) if outcome in HS_OUTCOMES else CAT_MISSING["hs_outcome"]
        ack_bytes = hs.get("ack_window_bytes")
        if outcome == "ACK" and ack_bytes is not None:
            nums[NUM_INDEX["ack_bytes_log"]] = math.log2(1.0 + ack_bytes) / 30.0
            if win > 0:
                r = math.log2(max(ack_bytes, 1) / win)
                nums[NUM_INDEX["ack_ratio_log"]] = max(-4.0, min(8.0, r)) / 8.0
        else:
            nums[NUM_INDEX["ack_win_absent"]] = 1.0
        ack_ttl, syn_ttl = hs.get("ack_ttl"), syn.get("ttl")
        if ack_ttl is not None and syn_ttl is not None:
            nums[NUM_INDEX["ttl_change"]] = max(-8, min(8, ack_ttl - syn_ttl)) / 8.0
        cats[CAT_INDEX["ipid_change"]] = ipid_change(syn.get("ipid"), hs.get("ack_ipid"))
        nums[NUM_INDEX["present_b"]] = 1.0
    else:
        cats[CAT_INDEX["hs_outcome"]] = CAT_MISSING["hs_outcome"]
        cats[CAT_INDEX["ipid_change"]] = CAT_MISSING["ipid_change"]

    return opt_ids, opt_len, cats, nums


def feature_key(rec, use_a2=True, use_b=True):
    """Exact feature tuple of the active groups, used for deduplication (SPEC 6.1)."""
    o, l, c, n = featurize(rec, use_a2, use_b)
    return (tuple(o), l, tuple(c), tuple(round(x, 6) for x in n))


def collate(feats):
    o, l, c, n = zip(*feats)
    return (torch.tensor(o, dtype=torch.long), torch.tensor(l, dtype=torch.long),
            torch.tensor(c, dtype=torch.long), torch.tensor(n, dtype=torch.float32))


# ---------------------------------------------------------------- augmentations
# Only "tolerant" properties are changed: what the network path, NAT or tuning
# changes, not what the OS stack decides. Hard features are never changed,
# except two rare middlebox effects (option stripping, ECN bleaching).
MSS_CANDIDATES = [1460, 1452, 1440, 1420, 1400, 1380, 1360, 1340, 1320, 1300, 1280, 1240, 1200]


def augment(rec, rng, p):
    r = copy.deepcopy(rec)
    syn = r["syn"]
    hs = r.get("hs")

    # 1. TTL: more or fewer hops, staying inside the same initial-TTL bucket
    ttl = syn.get("ttl")
    if ttl is not None and rng.random() < p["ttl"]:
        b = ttl_bucket(ttl)
        lower = 0 if b == 0 else TTL_BUCKETS[b - 1]
        top = TTL_BUCKETS[b]
        new_ttl = rng.randint(max(lower + 1, top - 30), top)            # 0 to 30 hops
        delta = new_ttl - ttl
        syn["ttl"] = new_ttl
        if hs and hs.get("ack_ttl") is not None:
            hs["ack_ttl"] = max(1, hs["ack_ttl"] + delta)   # same path, same shift

    # 2. MSS clamping, two real cases (exclusive):
    #    tunnel     the host itself has a smaller MTU (VPN/tunnel interface): the kernel lowers the MSS and
    #               recomputes an MSS-derived window (Linux: 20 x MSS)
    #    middlebox  a router rewrites the MSS option of passing SYNs ("MSS clamping", e.g. iptables TCPMSS,
    #               Cisco ip tcp adjust-mss): only the MSS changes, the window the host computed stays
    mss = syn.get("mss")
    win = syn.get("window") or 0
    u = rng.random()
    tunnel, mbox = u < p["mss"], p["mss"] <= u < p["mss"] + p.get("mss_mbox", 0.0)
    if mss and (tunnel or mbox):
        cands = [m for m in MSS_CANDIDATES if m < mss]
        if cands:
            new_mss = rng.choice(cands)
            if mbox:
                new_win = win
            elif win > 0 and win == (65535 // mss) * mss:
                new_win = (65535 // new_mss) * new_mss       # "largest multiple <= 65535" rule
            elif win > 0 and win % mss == 0:
                new_win = (win // mss) * new_mss             # "N x MSS" rule
            else:
                new_win = win
            syn["mss"], syn["window"] = new_mss, new_win
            if hs and hs.get("ack_window_bytes") and win > 0 and new_win != win:
                hs["ack_window_bytes"] = int(round(hs["ack_window_bytes"] * new_win / win))

    # 3. NAT rewriting IP IDs
    if syn.get("ipid") is not None and rng.random() < p["ipid"]:
        syn["ipid"] = rng.randint(1, 65535)
        if hs and hs.get("ack_ipid") is not None:
            step = 1 if rng.random() < 0.5 else rng.randint(2, 65535)
            hs["ack_ipid"] = (syn["ipid"] + step) % 65536

    # 4. rare: middlebox strips an unusual option
    if rng.random() < p["strip_opt"]:
        opts = syn.get("options") or []
        for i, t in enumerate(opts):
            if t in ("TFO", "MPTCP", "OTHER"):
                syn["options"] = opts[:i] + opts[i + 1:]
                break

    # 5. rare: ECN bleaching
    if rng.random() < p["ecn_bleach"]:
        syn["ece"] = syn["cwr"] = False

    # 6. optional (--middlebox-quirks): the header changes p0f treats as middlebox effects, i.e. only a fuzzy
    #    match and not a different stack (p0f fp_tcp.c; mirrored in Telltale's f0p quirks_fit): DF cleared
    #    (its non-zero-ID quirk goes with it), IP ID zeroed, ECN set on the SYN
    if rng.random() < p.get("df_clear", 0.0):
        syn["df"] = False
    if syn.get("ipid") is not None and rng.random() < p.get("ipid_zero", 0.0):
        syn["ipid"] = 0
        if hs and hs.get("ack_ipid") is not None:
            hs["ack_ipid"] = 0
    if rng.random() < p.get("ecn_set", 0.0):
        syn["ece"] = syn["cwr"] = True

    return r


# ---------------------------------------------------------------- model
class Encoder(nn.Module):
    def __init__(self, emb_dim=32, hidden=128):
        super().__init__()
        self.opt_emb = nn.Embedding(len(OPT_VOCAB), 16, padding_idx=0)
        self.gru = nn.GRU(16, 32, batch_first=True)
        self.cat_embs = nn.ModuleList([nn.Embedding(n, d) for _, n, d, _ in CAT_SPECS])
        in_dim = 32 + sum(d for _, _, d, _ in CAT_SPECS) + N_NUM
        self.trunk = nn.Sequential(
            nn.Linear(in_dim, hidden), nn.ReLU(),
            nn.Linear(hidden, hidden), nn.ReLU(),
            nn.Linear(hidden, emb_dim),
        )

    def forward(self, opt_ids, opt_len, cats, nums):
        out, _ = self.gru(self.opt_emb(opt_ids))                       # [B, T, 32]
        idx = (opt_len - 1).clamp(min=0).view(-1, 1, 1).expand(-1, 1, out.size(2))
        seq = out.gather(1, idx).squeeze(1)                             # state after last real token
        c = [emb(cats[:, i]) for i, emb in enumerate(self.cat_embs)]
        h = torch.cat([seq] + c + [nums], dim=1)
        return F.normalize(self.trunk(h), dim=1)


class ProjectionHead(nn.Module):
    """Only used for the contrastive loss; discarded after training."""

    def __init__(self, emb_dim=32):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(emb_dim, 64), nn.ReLU(), nn.Linear(64, 32))

    def forward(self, e):
        return F.normalize(self.net(e), dim=1)


def nt_xent(z1, z2, temperature):
    """SimCLR loss: each view must find its partner among 2N-1 candidates."""
    n = z1.size(0)
    z = torch.cat([z1, z2], dim=0)
    sim = z @ z.T / temperature
    sim = sim.masked_fill(torch.eye(2 * n, dtype=torch.bool), -1e9)
    targets = torch.cat([torch.arange(n, 2 * n), torch.arange(0, n)])
    return F.cross_entropy(sim, targets)


# ---------------------------------------------------------------- data helpers
def load_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def dedup(records, extra_key=None, use_a2=True, use_b=True):
    """Keep one record per exact feature tuple (optionally per tuple+extra), with counts."""
    seen = {}
    for r in records:
        k = feature_key(r, use_a2, use_b)
        if extra_key:
            k = (k, extra_key(r))
        if k in seen:
            seen[k][1] += 1
        else:
            seen[k] = [r, 1]
    return [v[0] for v in seen.values()], np.array([v[1] for v in seen.values()])


def family_key(rec):
    """Coarse stack family: option layout + initial-TTL bucket."""
    syn = rec["syn"]
    return (",".join(syn.get("options") or []), ttl_bucket(syn.get("ttl")))


def cap_families(uniq, counts, cap, rng):
    """Keep at most `cap` unique tuples per family (random sample), so tools that
    randomize header fields (thousands of distinct tuples from one scanner) do not
    crowd real stacks out of the training batches."""
    groups = {}
    for i, r in enumerate(uniq):
        groups.setdefault(family_key(r), []).append(i)
    keep, capped = [], []
    for fam, idx in groups.items():
        if len(idx) > cap:
            capped.append((fam, len(idx)))
            idx = rng.sample(idx, cap)
        keep.extend(idx)
    keep.sort()
    print(f"family cap {cap}: {len(groups)} families, {len(capped)} capped, "
          f"{len(uniq)} -> {len(keep)} unique tuples")
    for (lay, b), n in sorted(capped, key=lambda x: -x[1])[:10]:
        ttl = TTL_BUCKETS[b] if b < len(TTL_BUCKETS) else "?"
        print(f"    capped {n:>7} -> {cap}  layout={lay or '(none)'}  ttl<={ttl}")
    return [uniq[i] for i in keep], counts[keep]


@torch.no_grad()
def embed_records(model, records, use_a2=True, use_b=True, batch=4096):
    """Embed a list of records with the encoder, in batches. Returns [N, emb_dim] array."""
    model.eval()
    out = []
    for i in range(0, len(records), batch):
        feats = [featurize(r, use_a2, use_b) for r in records[i:i + batch]]
        out.append(model(*collate(feats)))
    model.train()
    return torch.cat(out).numpy() if out else np.zeros((0, model.trunk[-1].out_features))


def knn_eval(model, eval_recs, eval_counts, k=5):
    """Host-split kNN: each point is classified only by neighbours from OTHER hosts.
    Returns per mask config: connection-weighted acc, per-host mean acc."""
    labels = np.array([r["label"] for r in eval_recs])
    hosts = np.array([r.get("host", "?") for r in eval_recs])
    results = {}
    for name, (a2, b) in MASK_CONFIGS.items():
        E = embed_records(model, eval_recs, a2, b)
        sims = E @ E.T
        sims[hosts[:, None] == hosts[None, :]] = -np.inf               # exclude same host
        correct = np.zeros(len(E), dtype=bool)
        for i in range(len(E)):
            row = sims[i]
            valid = np.isfinite(row)
            if not valid.any():
                continue
            kk = min(k, int(valid.sum()))
            nn_idx = np.argpartition(-row, kk - 1)[:kk]
            votes = {}
            for j in nn_idx:
                votes[labels[j]] = votes.get(labels[j], 0) + eval_counts[j] * (1 + row[j])
            correct[i] = max(votes, key=votes.get) == labels[i]
        conn_acc = float((correct * eval_counts).sum() / eval_counts.sum())
        host_accs = []
        for h in np.unique(hosts):
            m = hosts == h
            host_accs.append((correct[m] * eval_counts[m]).sum() / eval_counts[m].sum())
        results[name] = (conn_acc, float(np.mean(host_accs)))
    return results


# ---------------------------------------------------------------- train
def cmd_train(args):
    rng = random.Random(args.seed)
    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    os.makedirs(args.out, exist_ok=True)

    # masked: one model, A2 and B hidden at random per view (any feature set at embed time);
    # a named feature set: a dedicated model, unused groups always hidden, dedup on the active groups (SPEC 8.3)
    fixed = None if args.features == "masked" else MASK_CONFIGS[args.features]
    raw = load_jsonl(args.train)
    uniq, counts = dedup(raw, use_a2=fixed[0] if fixed else True, use_b=fixed[1] if fixed else True)
    print(f"train: {len(raw)} connections -> {len(uniq)} unique feature tuples")
    if args.cap_per_family:
        uniq, counts = cap_families(uniq, counts, args.cap_per_family, rng)
    if len(uniq) < 2:
        sys.exit("need at least 2 unique records")

    eval_recs = eval_counts = None
    if args.eval:
        ev = [r for r in load_jsonl(args.eval) if r.get("label")]
        eval_recs, eval_counts = dedup(ev, extra_key=lambda r: (r.get("host"), r.get("label")))
        print(f"eval:  {len(ev)} labeled connections -> {len(eval_recs)} unique (tuple, host, label)")

    # "mss_mbox" (middlebox clamping) was tried in model v3 and retired: once win_is_mss_mult was removed it made
    # no measurable difference (SPEC 8.2 #2b); augment() still supports it.
    aug_p = {"ttl": 0.8, "mss": 0.4, "ipid": 0.1, "strip_opt": 0.02, "ecn_bleach": 0.02}
    if args.middlebox_quirks:
        aug_p.update({"df_clear": 0.05, "ipid_zero": 0.05, "ecn_set": 0.1, "ecn_bleach": 0.1})
    model, head = Encoder(args.dim), ProjectionHead(args.dim)
    opt = torch.optim.AdamW(list(model.parameters()) + list(head.parameters()), lr=args.lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=args.steps)
    bs = min(args.batch, len(uniq))
    print(f"encoder parameters: {sum(p.numel() for p in model.parameters()):,}, batch size {bs}")

    def view(r):
        if fixed:
            a2, b = fixed
        else:
            a2 = rng.random() >= args.mask_a2
            b = rng.random() >= args.mask_b
        return featurize(augment(r, rng, aug_p), a2, b)

    order, pos = list(range(len(uniq))), len(uniq)
    t0 = time.time()
    for step in range(1, args.steps + 1):
        if pos + bs > len(order):                                       # new epoch over unique tuples
            rng.shuffle(order)
            pos = 0
        batch = [uniq[i] for i in order[pos:pos + bs]]
        pos += bs
        x1 = collate([view(r) for r in batch])
        x2 = collate([view(r) for r in batch])
        loss = nt_xent(head(model(*x1)), head(model(*x2)), args.temperature)
        opt.zero_grad()
        loss.backward()
        opt.step()
        sched.step()

        if step % args.eval_every == 0 or step == args.steps:
            E = embed_records(model, uniq, *(fixed or (True, True)))
            spread = float(E.std(axis=0).mean())                       # collapse check
            msg = f"step {step:5d}  loss {loss.item():.3f}  emb-std {spread:.3f}  ({time.time() - t0:.0f}s)"
            if eval_recs is not None:
                res = knn_eval(model, eval_recs, eval_counts)
                msg += "  kNN " + "  ".join(f"{n}={c:.2f}/{h:.2f}" for n, (c, h) in res.items())
            print(msg, flush=True)

    # ---- save
    torch.save(model.state_dict(), os.path.join(args.out, "encoder.pt"))
    meta = {
        "feature_version": FEATURE_VERSION, "emb_dim": args.dim,
        "opt_vocab": OPT_VOCAB, "max_opts": MAX_OPTS, "ttl_buckets": TTL_BUCKETS,
        "hs_outcomes": HS_OUTCOMES, "cat_specs": CAT_SPECS, "cat_missing": CAT_MISSING,
        "num_specs": NUM_SPECS, "augment": aug_p, "args": vars(args),
    }
    with open(os.path.join(args.out, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)

    # test vectors for the Rust port: inputs + expected embeddings, all mask configs
    vec = []
    for r in uniq[:20]:
        for name, (a2, b) in ({args.features: fixed}.items() if fixed else MASK_CONFIGS.items()):
            o, l, c, n = featurize(r, a2, b)
            e = embed_records(model, [r], a2, b)[0]
            vec.append({"conn_id": r.get("conn_id"), "mask": name, "opt_ids": o, "opt_len": l,
                        "cats": c, "nums": n, "embedding": e.tolist()})
    with open(os.path.join(args.out, "test_vectors.json"), "w") as f:
        json.dump(vec, f)

    # ONNX export (encoder only) for the Rust adapter (`ort` crate)
    try:
        model.eval()
        dummy = collate([featurize(uniq[0], *(fixed or (True, True)))] * 2)
        torch.onnx.export(
            model, dummy, os.path.join(args.out, "encoder.onnx"),
            input_names=["opt_ids", "opt_len", "cats", "nums"], output_names=["embedding"],
            dynamic_axes={k: {0: "batch"} for k in ["opt_ids", "opt_len", "cats", "nums", "embedding"]},
            opset_version=17, dynamo=False,
        )
        print("exported encoder.onnx")
    except Exception as e:                                              # export is optional
        print(f"ONNX export skipped: {e}")
    print(f"saved to {args.out}")


# ---------------------------------------------------------------- embed
def cmd_embed(args):
    with open(os.path.join(args.model, "meta.json")) as f:
        meta = json.load(f)
    if meta["feature_version"] != FEATURE_VERSION:
        sys.exit("feature version mismatch between model and this script")
    model = Encoder(meta["emb_dim"])
    model.load_state_dict(torch.load(os.path.join(args.model, "encoder.pt")))
    a2, b = MASK_CONFIGS[args.features]
    recs = load_jsonl(args.input)
    E = embed_records(model, recs, a2, b)
    np.save(args.output, E)
    with open(args.output + ".meta.jsonl", "w") as f:
        for r in recs:
            f.write(json.dumps({k: r.get(k) for k in ("conn_id", "host", "label")}) + "\n")
    print(f"embedded {len(recs)} connections with {args.features} -> {args.output}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("train")
    t.add_argument("--train", required=True, help="unlabeled connections JSONL")
    t.add_argument("--eval", help="labeled connections JSONL (needs 'label' and 'host')")
    t.add_argument("--out", default="models/encoder")
    t.add_argument("--steps", type=int, default=3000)
    t.add_argument("--batch", type=int, default=512)
    t.add_argument("--lr", type=float, default=1e-3)
    t.add_argument("--temperature", type=float, default=0.1)
    t.add_argument("--dim", type=int, default=32)
    t.add_argument("--mask-a2", type=float, default=0.3, help="prob. of hiding group A2 in a view")
    t.add_argument("--mask-b", type=float, default=0.3, help="prob. of hiding group B in a view")
    t.add_argument("--middlebox-quirks", action="store_true",
                   help="also augment DF cleared, IP ID zeroed, ECN set/cleared (p0f's middlebox effects)")
    t.add_argument("--features", default="masked", choices=["masked"] + list(MASK_CONFIGS),
                   help="masked = one model for all feature sets (random group hiding); otherwise a dedicated model "
                        "with the unused groups always hidden")
    t.add_argument("--cap-per-family", type=int, default=3200,
                   help="max unique tuples per (option layout, TTL bucket) family; 0 = no cap")
    t.add_argument("--eval-every", type=int, default=250)
    t.add_argument("--seed", type=int, default=0)

    e = sub.add_parser("embed")
    e.add_argument("--model", required=True)
    e.add_argument("--input", required=True)
    e.add_argument("--output", required=True, help=".npy file")
    e.add_argument("--features", default="A1+A2+B", choices=list(MASK_CONFIGS))

    args = ap.parse_args()
    {"train": cmd_train, "embed": cmd_embed}[args.cmd](args)


if __name__ == "__main__":
    main()