#!/usr/bin/env python3
"""
Open-set evaluation (SPEC section 9).

Design: clusters are built on an UNLABELED reference set only (e.g. a MAWI sample
plus honeypot traffic); labels are attached afterwards. In each leave-one-host-out
fold, the connections of the training hosts are assigned to the existing
clusters (nearest cluster member, within that member's core distance) and each cluster is named by the
labeled connections it received; clusters that receive none stay unnamed. The
held-out host is then assigned the same way: named cluster, mixed cluster,
unnamed cluster, or novel. Compared on the same protocol with JA4T exact
matching, Gower + HDBSCAN and a supervised random forest (closed-set upper bound).

  python scripts/evaluate.py --model models \
        --test data/test/cic-ids2017/records/cic_monday.jsonl \
        --reference data/train/mawi/records/mawi_day1.jsonl \
                    data/test/honeypot/records/hp-20260928-23.jsonl \
        --out results/eval_monday

Labels are "family/version" (e.g. windows/10); both levels are evaluated. Hosts whose version is
unknown ("macos/unknown", "linux/unspecified") are scored and name clusters at family level only.

--holdout host (default) holds out one host per fold; --holdout dataset holds out every host of
the same dataset group (the two UNSW datasets are one group: same lab, same devices); --holdout family
holds out every host of one OS family, so that family is unseen (the family-level novelty test); --holdout version
holds out every host of one label (the version-level novelty test). --partition k2 clusters within family-key groups
(option layout, TTL bucket, DF; read from the packet) and assigns only within a tuple's own group. --tiers
keeps only those label tiers of a merged file (scripts/build_labeled.py); the main result uses A C.
Outputs in --out:
  summary.txt          main tables at --main-scale
  metrics.json         all aggregated metrics, reference clustering statistics
  curves.csv           accuracy vs coverage, assignment threshold scale swept over --scales
  hosts.csv            per held-out host metrics (incl. unique-fingerprint counts)
  confusion.csv        true vs predicted label at --main-scale (both levels)
  hints_<m>_<fs>.csv   flagged connections with their "closest known OS" hint and what differs (--main-scale)
  clusters_<m>_<fs>.csv  reference clusters with their names when all labeled hosts label them
  assignments_<m>_<fs>.csv  per host and tuple: cluster, the family predicted in its own fold, connections
  run.json             provenance: arguments, model metadata, data files, library versions
With --clusters-only (no --test): only the reference clusters, built without labels, in
  clusters_summary.txt/.json and clusters_<m>_<fs>.csv (reference names only); same clusters as an
  evaluation run with the same reference and settings (compare cluster_hash).

Implementation choices (SPEC 9.4.1): each reference file contributes a uniform random
sample of --reference-sample connections; each unique feature tuple is fed to HDBSCAN
min(count, --max-repeat) times, so that chatty tuples do not dominate the density.
"""
import argparse
import csv
import datetime
import hashlib
import json
import os
import platform
import random
import sys
from collections import Counter, defaultdict

import numpy as np
import sklearn
import torch
from sklearn.cluster import HDBSCAN
from sklearn.ensemble import RandomForestClassifier
from sklearn.neighbors import NearestNeighbors

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extract_connections import RetransFilter  # noqa: E402
from reference_labels import CITATIONS, FEATURE_DEPENDENT, SIGNATURE_LABELS, source_stats  # noqa: E402
from train_encoder import (FEATURE_VERSION, MASK_CONFIGS, NUM_SPECS, TTL_BUCKETS, Encoder,  # noqa: E402
                           CAT_INDEX, augment, embed_records, featurize, load_jsonl, ttl_bucket)

NOVEL, MIXED, UNNAMED = "novel", "mixed", "unnamed"
REF_FAMILIES = ("scanner",)               # family that only reference labels give (SPEC 9.4.2)
LEVELS = ("family", "version")
REF_PREFIX = "ref:"                       # reference hosts are kept apart from labeled hosts
NO_VERSION = ("unknown", "unspecified")   # label versions that mean "family known, version not"
VALIDATION_GROUP = "cic-ids2017"          # development / validation set (SPEC 9.3); scores reported apart
TEST_ROW = "test (not CIC)"


def has_version(label):
    return "/" in label and label.split("/", 1)[1] not in NO_VERSION


def dataset_group(ds):
    """Holdout group of a dataset: the UNSW daily traces and UNSW-IoTraffic share devices."""
    return "unsw" if (ds or "").startswith("unsw") else (ds or "single")

# Gower baseline: hard features define blocks (exact match), soft features are compared
# with Gower inside a block. Hard = what the augmentations never change (SPEC 8.2).
HARD_NUM = {"mss_absent", "df", "ecn_setup", "ts_val_zero", "ts_ecr_nonzero", "urg_ptr_no_flag",
            "ack_nonzero", "reserved_bits", "payload_in_syn", "isn_eq_dst", "ipid_54321",
            "present_a2", "present_b"}
SOFT_NUM = {"win_norm", "win_per_mss_log", "mss_log", "ipid_zero", "eol_pad",
            "ack_bytes_log", "ack_ratio_log", "ttl_change", "ack_win_absent"}
assert HARD_NUM | SOFT_NUM == {n for n, _ in NUM_SPECS} and not HARD_NUM & SOFT_NUM
HARD_CAT = (CAT_INDEX["shift"], CAT_INDEX["ttl_bucket"], CAT_INDEX["hs_outcome"])
SOFT_CAT = ((CAT_INDEX["ipid_change"], "B"),)

JA4T_KIND = {"MSS": "2", "NOP": "1", "WS": "3", "SOK": "4", "TS": "8", "SACK": "5",
             "TFO": "34", "MPTCP": "30"}


def ja4t(rec):
    """JA4T string window_options_mss_wscale ("00" for an absent option)."""
    s = rec["syn"]
    opts = "-".join(JA4T_KIND.get(t, "x") for t in s.get("options") or []) or "00"
    return f"{s.get('window') or 0}_{opts}_{s.get('mss') or 0:02d}_{s.get('wscale') or 0:02d}"


def level_label(label, level):
    return label.split("/")[0] if level == "family" else label


def describe(rec):
    """Readable summary of the features beyond JA4T, for cluster tables."""
    s, hs = rec["syn"], rec.get("hs") or {}
    b = ttl_bucket(s.get("ttl"))
    ipid = s.get("ipid")
    parts = [ja4t(rec), f"ttl<={TTL_BUCKETS[b]}" if b < len(TTL_BUCKETS) else "ttl?",
             "DF" if s.get("df") else "noDF",
             "ipid=0" if ipid == 0 else "ipid=54321" if ipid == 54321 else "ipid=?" if ipid is None else "ipid"]
    if s.get("ece") and s.get("cwr"):
        parts.append("ECN")
    if not hs:
        parts.append("no handshake")
    else:
        parts.append(f"hs={hs.get('outcome')}")
        if hs.get("ack_window_bytes") is not None:
            parts.append(f"ackwin={hs['ack_window_bytes']}")
        if ipid is not None and hs.get("ack_ipid") is not None:
            parts.append(f"ipid+{(hs['ack_ipid'] - ipid) % 65536}")
    return " | ".join(parts)


def tuple_diff(a, b):
    """What differs between two connections' fingerprints, in words (for hints)."""
    sa, sb, ha, hb = a["syn"], b["syn"], a.get("hs") or {}, b.get("hs") or {}
    out = []
    if (sa.get("options") or []) != (sb.get("options") or []):
        out.append(f"options {','.join(sa.get('options') or []) or '-'} vs {','.join(sb.get('options') or []) or '-'}")
    for k, lab in (("window", "window"), ("mss", "MSS"), ("wscale", "scale")):
        if sa.get(k) != sb.get(k):
            out.append(f"{lab} {sa.get(k)} vs {sb.get(k)}")
    ta, tb = ttl_bucket(sa.get("ttl")), ttl_bucket(sb.get("ttl"))
    if ta != tb:
        rng = lambda t: f"<={TTL_BUCKETS[t]}" if t < len(TTL_BUCKETS) else "?"  # noqa: E731
        out.append(f"TTL range {rng(ta)} vs {rng(tb)}")
    if bool(sa.get("df")) != bool(sb.get("df")):
        out.append("DF")
    if (sa.get("ipid") == 0) != (sb.get("ipid") == 0):
        out.append("IP ID zero")
    if bool(sa.get("ece") and sa.get("cwr")) != bool(sb.get("ece") and sb.get("cwr")):
        out.append("ECN")
    if ha.get("outcome") != hb.get("outcome"):
        out.append(f"handshake {ha.get('outcome')} vs {hb.get('outcome')}")
    elif ha and hb:
        if ha.get("ack_window_bytes") != hb.get("ack_window_bytes"):
            out.append(f"ACK window {ha.get('ack_window_bytes')} vs {hb.get('ack_window_bytes')}")
        if a["syn"].get("ttl") is not None and ha.get("ack_ttl") is not None and \
                (ha["ack_ttl"] - sa["ttl"]) != (hb.get("ack_ttl", 0) - (sb.get("ttl") or 0)):
            out.append(f"SYN->ACK TTL change {ha['ack_ttl'] - sa['ttl']} vs {hb.get('ack_ttl', 0) - (sb.get('ttl') or 0)}")
    return "; ".join(out) or "nothing visible (embedding distance only)"


def hint_members(ref_cluster, names):
    """Member keys of clusters that carry an OS name from lab hosts (not mixed, unnamed or scanner)."""
    return np.array(sorted(k for k, c in ref_cluster.items()
                           if names["family"][c] not in (UNNAMED, MIXED) and names["family"][c] not in REF_FAMILIES),
                    dtype=np.int64)


def closest_known(space, keys, ref_cluster, names, max_dist):
    """For each key: (family of the nearest lab-named cluster member, distance, that member) or None."""
    mk = hint_members(ref_cluster, names)
    if not len(keys) or not len(mk):
        return {int(k): None for k in keys}
    idx, d = space.nearest(np.asarray(keys, dtype=np.int64), mk)
    return {int(k): (names["family"][ref_cluster[int(mk[i])]], float(dd), int(mk[i]))
            if i >= 0 and dd <= max_dist else None for k, i, dd in zip(keys, idx, d)}


def auto_epsilon(space, model, table, keys, args, aug_p):
    """Label-free merge distance: how far the distance moves a reference tuple when one training
    augmentation (path / NAT / middlebox change) is applied. Returns (epsilon, distances)."""
    rng = random.Random(args.seed)
    keys = list(keys)
    if len(keys) > args.epsilon_sample:
        keys = rng.sample(keys, args.epsilon_sample)
    orig, aug = [], []
    for k in keys:
        r = table.reps[k]
        f0 = featurize(r, table.a2, table.b)
        for kind in aug_p:
            a = augment(r, rng, {x: float(x == kind) for x in aug_p})
            if featurize(a, table.a2, table.b) != f0:                  # only augmentations that change the tuple
                orig.append(r)
                aug.append(a)
    d = space.pair_dist(model, table.a2, table.b, orig, aug)
    d = d[np.isfinite(d)]
    return (float(np.percentile(d, args.epsilon_pct)) if len(d) else 0.0), d


# ---------------------------------------------------------------- data
def sample_reference(paths, n, seed, labeled_hosts, min_dst=100):
    """Uniform random sample of n connections per file (reservoir), labels stripped. Each record gets
    the reference label of its source (reference_labels.py), computed over the WHOLE file."""
    rng = random.Random(seed)
    out, stats = [], []
    for fi, path in enumerate(paths):
        srcs = source_stats(path, min_dst)
        res, total, retrans = [], 0, RetransFilter()
        with open(path) as f:
            for line in f:
                if not line.strip() or not retrans.keep(json.loads(line)):
                    continue
                if len(res) < n:
                    res.append(line)
                else:
                    j = rng.randrange(total + 1)
                    if j < n:
                        res[j] = line
                total += 1
        recs = [json.loads(line) for line in res]
        kept = [r for r in recs if r.get("host") not in labeled_hosts]
        lab_count = Counter()
        for r in kept:
            r.pop("label", None)                                       # unlabeled by design
            info = srcs.get(r.get("host"), {})
            r["ref_label"], r["ref_scan"] = info.get("label"), bool(info.get("scanner_behaviour"))
            r["ref_src"] = f"{fi}:{r.get('host')}"
            r["host"] = REF_PREFIX + str(r.get("host"))
            lab_count[r["ref_label"]] += 1
        stats.append({"path": path, "records": total, "dropped_retransmissions": retrans.dropped, "sampled": len(kept),
                      "dropped_labeled_hosts": len(recs) - len(kept),
                      "reference_labels_in_sample": {str(k): v for k, v in lab_count.items()}})
        out.extend(kept)
    return out, stats


class Table:
    """Unique feature tuples (keys) of one feature set and the (key, host) rows with counts."""

    def __init__(self, recs, fs):
        a2, b = MASK_CONFIGS[fs]
        index, self.reps, self.feats, self.keys, rows = {}, [], [], [], Counter()
        self.ref_lab = defaultdict(Counter)                    # key -> reference label counts (None = no label)
        self.ref_srcs = defaultdict(lambda: defaultdict(set))  # key -> label -> sources (capped)
        self.ref_sig = defaultdict(lambda: [0, 0])             # key -> [signature-labeled conns, of which scan-like]
        self.ref_beh = defaultdict(lambda: [0, 0])             # key -> [reference conns, of which from scan-like sources]
        for r in recs:
            f = featurize(r, a2, b)
            k = (tuple(f[0]), f[1], tuple(f[2]), tuple(round(x, 6) for x in f[3]))
            ki = index.get(k)
            if ki is None:
                ki = index[k] = len(self.reps)
                self.reps.append(r)
                self.feats.append(f)
                self.keys.append(k)
            rows[(ki, r["host"])] += 1
            if "ref_label" in r:
                lab = r["ref_label"]
                self.ref_lab[ki][lab] += 1
                if lab and len(self.ref_srcs[ki][lab]) < 50:
                    self.ref_srcs[ki][lab].add(r["ref_src"])
                if lab in SIGNATURE_LABELS:
                    self.ref_sig[ki][0] += 1
                    self.ref_sig[ki][1] += r["ref_scan"]
                self.ref_beh[ki][0] += 1
                self.ref_beh[ki][1] += r["ref_scan"]
        self.fs, self.a2, self.b = fs, a2, b
        self.row_key = np.array([k for k, _ in rows], dtype=np.int64)
        self.row_host = np.array([h for _, h in rows])
        self.row_count = np.array(list(rows.values()), dtype=np.int64)
        self.n_keys = len(self.reps)


# ---------------------------------------------------------------- spaces
def core_from_neighbours(d, mult, min_samples):
    """Core distance per row: distance to the min_samples-th nearest point, counting duplicates
    (mult = multiplicity of each neighbour; rows sorted by distance, the point itself first)."""
    cum = np.cumsum(mult, axis=1)
    pos = np.argmax(cum >= min_samples, axis=1)
    pos = np.where(cum[:, -1] >= min_samples, pos, d.shape[1] - 1)
    return d[np.arange(len(d)), pos]


class EncoderSpace:
    def __init__(self, E, args):
        self.E, self.args = E.astype(np.float64), args       # float64: identical tuples must be at distance 0
        self.eps = 0.0                                        # merge distance and minimum assignment threshold

    def hdbscan(self, points, single=False):
        if len(points) < self.args.min_cluster_size:
            return np.full(len(points), -1)
        return HDBSCAN(min_cluster_size=self.args.min_cluster_size, min_samples=self.args.min_samples,
                       allow_single_cluster=single,
                       copy=True).fit_predict(self.E[points])

    def close_pairs(self, keys, eps):
        """Index pairs (i < j) of `keys` whose embeddings are within eps."""
        X = self.E[keys]
        sq = (X * X).sum(1)
        for i in range(0, len(keys), 1024):
            d2 = sq[i:i + 1024, None] + sq[None, :] - 2 * X[i:i + 1024] @ X.T   # float64: fine for a threshold
            for a, b in zip(*np.nonzero(d2 <= eps * eps)):
                if a + i < b:
                    yield a + i, b

    def pair_dist(self, model, a2, b, recs_a, recs_b):
        Ea = embed_records(model, recs_a, a2, b).astype(np.float64)
        Eb = embed_records(model, recs_b, a2, b).astype(np.float64)
        return np.linalg.norm(Ea - Eb, axis=1)

    def core_distances(self, points):
        """HDBSCAN core distance of every distinct key among the fitted points."""
        uk, cnt = np.unique(points, return_counts=True)
        k = min(self.args.min_samples, len(uk))
        d, idx = NearestNeighbors(n_neighbors=k).fit(self.E[uk]).kneighbors(self.E[uk])
        return dict(zip(uk.tolist(), core_from_neighbours(d, cnt[idx], self.args.min_samples).tolist()))

    def nearest(self, keys, member_keys):
        """Index into member_keys of each key's nearest member, and the distance."""
        if not len(member_keys):
            return np.full(len(keys), -1), np.full(len(keys), np.inf)
        d, i = NearestNeighbors(n_neighbors=1).fit(self.E[member_keys]).kneighbors(self.E[keys])
        return i[:, 0], d[:, 0]


class GowerSpace:
    def __init__(self, table, args):
        self.args = args
        self.rng = np.random.default_rng(args.seed)
        groups = {"A1"} | ({"A2"} if table.a2 else set()) | ({"B"} if table.b else set())
        soft_num = [i for i, (n, g) in enumerate(NUM_SPECS) if n in SOFT_NUM and g in groups]
        hard_num = [i for i, (n, _) in enumerate(NUM_SPECS) if n in HARD_NUM]
        soft_cat = [i for i, g in SOFT_CAT if g in groups]
        self.soft_num, self.hard_num, self.soft_cat = soft_num, hard_num, soft_cat
        self.block, self.num, self.cat = self._parts(table.feats)
        self.n_feat = max(len(soft_num) + len(soft_cat), 1)
        self.range = np.ones(len(soft_num))
        self.eps = 0.0                                        # merge distance and minimum assignment threshold

    def _parts(self, feats):
        block = [(tuple(o), tuple(c[i] for i in HARD_CAT), tuple(n[i] for i in self.hard_num)) for o, _, c, n in feats]
        num = np.array([[f[3][i] for i in self.soft_num] for f in feats],
                       dtype=np.float64).reshape(len(feats), len(self.soft_num))
        cat = np.array([[f[2][i] for i in self.soft_cat] for f in feats],
                       dtype=np.int64).reshape(len(feats), len(self.soft_cat))
        return block, num, cat

    def close_pairs(self, keys, eps):
        """Index pairs (i < j) of `keys` in the same block whose Gower distance is within eps."""
        by_block = defaultdict(list)
        for i, k in enumerate(keys):
            by_block[self.block[k]].append(i)
        for idx in by_block.values():
            if len(idx) < 2:
                continue
            idx = np.array(idx)
            kk = keys[idx]
            for s0 in range(0, len(idx), 256):
                d = self._gower(self.num[kk[s0:s0 + 256]], self.cat[kk[s0:s0 + 256]], self.num[kk], self.cat[kk])
                for a, b in zip(*np.nonzero(d <= eps)):
                    if a + s0 < b:
                        yield idx[a + s0], idx[b]

    def set_range(self, keys):
        """Numeric ranges from the reference data only (fixed before clustering)."""
        if len(keys) and self.num.shape[1]:
            v = self.num[keys]
            self.range = v.max(0) - v.min(0)

    def pair_dist(self, model, a2, b, recs_a, recs_b):
        ba, na, ca = self._parts([featurize(r, a2, b) for r in recs_a])
        bb, nb, cb = self._parts([featurize(r, a2, b) for r in recs_b])
        d = np.array([self._gower(na[i:i + 1], ca[i:i + 1], nb[i:i + 1], cb[i:i + 1])[0, 0] for i in range(len(ba))])
        return np.where([x == y for x, y in zip(ba, bb)], d, np.inf)   # other block: never merged

    def _gower(self, num_a, cat_a, num_b, cat_b):
        """Gower distance between rows of a and rows of b (same block assumed)."""
        r = self.range
        dn = np.abs(num_a[:, None, :] - num_b[None, :, :])
        dn = np.where(r > 0, np.minimum(dn / np.where(r > 0, r, 1), 1.0), (dn > 0).astype(float))
        dc = (cat_a[:, None, :] != cat_b[None, :, :]).astype(float)
        return (dn.sum(2) + dc.sum(2)) / self.n_feat

    def hdbscan(self, points, single=True):
        out, nxt = np.full(len(points), -1), 0
        by_block = defaultdict(list)
        for i, p in enumerate(points):
            by_block[self.block[p]].append(i)
        for idx in by_block.values():
            idx = np.array(idx)
            if len(idx) < self.args.min_cluster_size:
                continue
            if len(idx) > self.args.max_block:                   # precomputed matrix must fit in memory
                idx = np.sort(self.rng.choice(idx, self.args.max_block, replace=False))
            pts = points[idx]
            uk, inv = np.unique(pts, return_inverse=True)
            if len(uk) == 1:
                lab = np.zeros(len(idx), dtype=int)
            else:
                Du = self._gower(self.num[uk], self.cat[uk], self.num[uk], self.cat[uk])
                lab = HDBSCAN(min_cluster_size=self.args.min_cluster_size, min_samples=self.args.min_samples,
                              metric="precomputed",
                              allow_single_cluster=single, copy=True).fit_predict(Du[np.ix_(inv, inv)])
            ok = lab >= 0
            out[idx[ok]] = lab[ok] + nxt
            nxt += lab.max() + 1 if ok.any() else 0
        return out

    def core_distances(self, points):
        """HDBSCAN core distance (Gower, within the block) of every distinct key among the fitted points."""
        uk, cnt = np.unique(points, return_counts=True)
        mult = dict(zip(uk.tolist(), cnt.tolist()))
        by_block = defaultdict(list)
        for k in uk:
            by_block[self.block[k]].append(int(k))
        out = {}
        for ks in by_block.values():
            ks = np.array(ks)
            m = np.array([mult[k] for k in ks])
            for s0 in range(0, len(ks), 64):
                rows = ks[s0:s0 + 64]
                d = self._gower(self.num[rows], self.cat[rows], self.num[ks], self.cat[ks])
                order = np.argsort(d, axis=1)
                out.update(zip(rows.tolist(), core_from_neighbours(np.take_along_axis(d, order, 1), m[order],
                                                                    self.args.min_samples).tolist()))
        return out

    def nearest(self, keys, member_keys):
        """Nearest member in the same block (other blocks are never compared): index and distance."""
        idx, dist = np.full(len(keys), -1), np.full(len(keys), np.inf)
        by_block = defaultdict(list)
        for j, k in enumerate(member_keys):
            by_block[self.block[k]].append(j)
        for i, k in enumerate(keys):
            js = by_block.get(self.block[k])
            if js:
                js = np.array(js)
                d = self._gower(self.num[k:k + 1], self.cat[k:k + 1], self.num[member_keys[js]], self.cat[member_keys[js]])[0]
                j = int(np.argmin(d))
                idx[i], dist[i] = js[j], d[j]
        return idx, dist


# ---------------------------------------------------------------- clustering
def fit_points(keys, counts, args, rng):
    rep = np.minimum(counts, args.max_repeat)
    points = np.repeat(keys, rep)
    if len(points) > args.max_fit:
        points = np.sort(rng.choice(points, args.max_fit, replace=False))
    return points


def merge_close(space, points, lab, eps):
    """Merge HDBSCAN clusters whose closest members are within eps (single linkage over clusters).
    Plays the role of HDBSCAN's cluster_selection_epsilon, whose scikit-learn implementation fails on
    data with many duplicate points."""
    key_lab = {int(p): int(l) for p, l in zip(points, lab) if l >= 0}
    keys = np.array(sorted(key_lab), dtype=np.int64)
    kl = np.array([key_lab[k] for k in keys])
    parent = list(range(int(lab.max()) + 1))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i, j in space.close_pairs(keys, eps):
        a, b = find(kl[i]), find(kl[j])
        if a != b:
            parent[a] = b
    roots = {}
    return np.array([-1 if l < 0 else roots.setdefault(find(int(l)), len(roots)) for l in lab])


def fit_clusters(space, keys, counts, args, rng, table=None):
    """HDBSCAN (+ merge) -> key -> cluster, core distance of every member key, number of clusters.
    With --partition k2 (and the table), HDBSCAN runs separately inside each family-key group (SPEC 9.4.5);
    the groups come from the packet alone (k2_key), never from labels."""
    if getattr(args, "partition", "none") == "k2" and table is not None:
        groups = defaultdict(list)
        for i, k in enumerate(keys):
            groups[k2_key(table.reps[int(k)])].append(i)
        key_cluster, core, n = {}, {}, 0
        for gi, g in enumerate(sorted(groups, key=repr)):       # fixed order and one generator per group:
            idx = np.array(groups[g])                           # a group's clusters do not depend on the others
            kc, cr, ng = _fit_one(space, keys[idx], counts[idx], args, np.random.default_rng([args.seed, gi]), True)
            key_cluster.update({k: c + n for k, c in kc.items()})
            core.update(cr)
            n += ng
        return key_cluster, core, n
    return _fit_one(space, keys, counts, args, rng, False)


def _fit_one(space, keys, counts, args, rng, single):
    points = fit_points(keys, counts, args, rng)
    lab = space.hdbscan(points, single=single) if single else space.hdbscan(points)
    if space.eps > 0 and len(lab) and lab.max() > 0:
        lab = merge_close(space, points, lab, space.eps)
    ids = {}
    key_cluster = {}
    for p_, l in zip(points, lab):
        if l >= 0:
            key_cluster[int(p_)] = ids.setdefault(int(l), len(ids))
    core = space.core_distances(points) if key_cluster else {}
    return key_cluster, {k: core[k] for k in key_cluster}, len(ids)


def k2_text(k):
    o, b, df = k
    return (",".join(o) or "none", f"<={TTL_BUCKETS[b]}" if b < len(TTL_BUCKETS) else "?", "DF" if df else "no DF")


def k2_key(rec):
    """Family key K2 (SPEC 9.4.4): option layout, initial TTL bucket, DF. Read from the packet, label-free."""
    s = rec["syn"]
    return (tuple(x for x in (s.get("options") or []) if x != "EOL"), ttl_bucket(s.get("ttl")), bool(s.get("df")))


def assign_within(space, keys, key_cluster, core, scales, table, args):
    """assign(), restricted to members of the key's own K2 group with --partition k2 (no group: novel)."""
    if getattr(args, "partition", "none") != "k2":
        return assign(space, keys, key_cluster, core, scales)
    kg = defaultdict(list)
    for k in keys:
        kg[k2_key(table.reps[int(k)])].append(int(k))
    mg = defaultdict(dict)
    for k, c in key_cluster.items():
        mg[k2_key(table.reps[k])][k] = c
    out, detail = {s: {} for s in scales}, {}
    for g, ks in kg.items():
        if not mg.get(g):
            for s in scales:
                out[s].update({k: -1 for k in ks})
            detail.update({k: (-1, float("inf"), float("inf"), -1) for k in ks})
            continue
        o, d = assign(space, np.array(ks, dtype=np.int64), mg[g], core, scales)
        for s in scales:
            out[s].update(o[s])
        detail.update(d)
    return out, detail


def cluster_hash(table, key_cluster):
    """Fingerprint of a clustering by its feature tuples (not key indices): equal hashes = same clusters."""
    members = defaultdict(list)
    for k, c in key_cluster.items():
        members[c].append(repr(table.keys[k]))
    return hashlib.sha256(repr(sorted(sorted(m) for m in members.values())).encode()).hexdigest()[:16]


def build_reference(space, table, ref_keys, ref_counts, ref_kc, args, model, aug_p):
    """Label-free reference clustering of one method: merge distance, HDBSCAN + merge, reference names.
    Its own generator, so the clusters do not depend on anything run before them."""
    if args.epsilon == "auto":
        space.eps, _ = auto_epsilon(space, model, table, ref_keys, args, aug_p)
    else:
        space.eps = float(args.epsilon)
    ref_cluster, core, n_clusters = fit_clusters(space, ref_keys, ref_counts, args, np.random.default_rng(args.seed), table)
    members = defaultdict(list)
    for k, c in ref_cluster.items():
        members[c].append(k)
    ref_info = reference_names({c: members.get(c, []) for c in range(n_clusters)}, table,
                               args.purity, args.ref_min_sources, args.ref_min_labeled)
    return ref_cluster, core, n_clusters, ref_info, sum(ref_kc[k] for k in ref_cluster)


def assign(space, keys, key_cluster, core, scales):
    """Graph-consistent assignment: a key joins the cluster of its nearest member if it lies within that
    member's core distance (floored by epsilon) times `scale`. Returns {scale: {key: cluster or -1}} and,
    per key, the nearest member, its distance and threshold (for inspection)."""
    mk = np.array(sorted(key_cluster), dtype=np.int64)
    mc = np.array([key_cluster[k] for k in mk], dtype=np.int64)
    thr = np.array([max(core[k], space.eps) for k in mk])
    idx, d = space.nearest(keys, mk)
    has = idx >= 0
    t = np.where(has, thr[np.where(has, idx, 0)], np.inf)
    c = np.where(has, mc[np.where(has, idx, 0)], -1)
    out = {s: {int(k): int(c[i]) if has[i] and d[i] <= s * t[i] else -1 for i, k in enumerate(keys)} for s in scales}
    detail = {int(k): (int(mk[idx[i]]) if has[i] else -1, float(d[i]), float(t[i]), int(c[i])) for i, k in enumerate(keys)}
    return out, detail


def name_from_counts(cnt, purity, level):
    """Name from label counts. A label with >= purity wins. At version level, otherwise the smallest set of
    versions (most frequent first) reaching purity, if they share a family: "linux/{ubuntu12|ubuntu16}".
    No labels -> unnamed; otherwise mixed."""
    tot = sum(cnt.values())
    if not tot:
        return UNNAMED
    top, n = cnt.most_common(1)[0]
    if n / tot >= purity:
        return top
    if level == "version":
        chosen, acc = [], 0
        for lab, c in cnt.most_common():
            chosen.append(lab)
            acc += c
            if acc / tot >= purity:
                break
        fams = {level_label(l, "family") for l in chosen}
        if len(fams) == 1:
            return f"{fams.pop()}/{{{'|'.join(sorted(l.split('/', 1)[1] for l in chosen))}}}"
    return MIXED


def version_set(name):
    """Set of full version labels named by a set-valued name, else None."""
    if "/{" not in name:
        return None
    fam, rest = name.split("/{", 1)
    return {f"{fam}/{v}" for v in rest.rstrip("}").split("|")}


def name_clusters(key_cluster, n_clusters, labeled_rows, purity):
    """Cluster label per level from the labeled connections assigned to it (see name_from_counts)."""
    comp = {lv: [Counter() for _ in range(n_clusters)] for lv in LEVELS}
    for k, label, n in labeled_rows:
        c = key_cluster.get(k, -1)
        if c >= 0:
            for lv in LEVELS:
                if lv == "family" or has_version(label):
                    comp[lv][c][level_label(label, lv)] += n
    names = {lv: [name_from_counts(cnt, purity, lv) for cnt in comp[lv]] for lv in LEVELS}
    return names, comp


def purity_of(clusters_rows):
    """Connection-weighted majority share over clustered connections; noise share."""
    out = {}
    for lv in LEVELS:
        comp, noise, total = defaultdict(Counter), 0, 0
        for c, label, n in clusters_rows:
            total += n
            if c < 0:
                noise += n
            else:
                comp[c][level_label(label, lv)] += n
        clustered = total - noise
        maj = sum(cnt.most_common(1)[0][1] for cnt in comp.values())
        out[lv] = {"clusters": len(comp), "noise_share": noise / total if total else None,
                   "purity": maj / clustered if clustered else None}
    return out


# ---------------------------------------------------------------- scoring
def host_record(method, fs, level, scale, host, label, seen, n, uniq, preds, hints=None):
    """preds: list of (predicted label, NOVEL or UNNAMED, count)."""
    rec = {"method": method, "features": fs, "level": level, "scale": scale, "host": host,
           "label": level_label(label, level), "seen": seen, "n": n, "unique_tuples": uniq,
           "assigned": 0, "correct": 0, "mixed": 0, "unnamed": 0, "ref_labeled": 0, "set_size": 0,
           "flagged_hintable": 0, "hinted": 0, "hint_correct": 0}
    if hints is not None:                                      # [(hint family or None, count)] for flagged conns
        for hf, c in hints:
            rec["flagged_hintable"] += c
            rec["hinted"] += c if hf else 0
            rec["hint_correct"] += c if hf and hf == level_label(label, "family") else 0
    votes = Counter()
    for p, c in preds:
        votes[p] += c
        if p == UNNAMED:
            rec["unnamed"] += c
        elif p != NOVEL:
            rec["assigned"] += c
            rec["mixed"] += c if p == MIXED else 0
            rec["ref_labeled"] += c if level_label(p, "family") in REF_FAMILIES else 0   # always wrong for a lab host
            vs = version_set(p)
            rec["correct"] += c if (p == rec["label"] or (vs and rec["label"] in vs)) else 0
            rec["set_size"] += c * (len(vs) if vs else 1)
    # per-machine verdict: the host's most frequent outcome
    verdict = votes.most_common(1)[0][0] if votes else NOVEL
    vs = version_set(verdict)
    rec["verdict"] = verdict
    rec["verdict_ok"] = (verdict == rec["label"] or bool(vs and rec["label"] in vs)) if seen \
        else verdict in (NOVEL, UNNAMED)
    return rec


def aggregate(recs):
    seen = [r for r in recs if r["seen"]]
    unseen = [r for r in recs if not r["seen"]]

    def ratio(a, b):
        return a / b if b else None

    def mean(xs):
        xs = [x for x in xs if x is not None]
        return float(np.mean(xs)) if xs else None

    s = lambda rs, f: sum(r[f] for r in rs)  # noqa: E731
    novel = lambda r: r["n"] - r["assigned"] - r["unnamed"]  # noqa: E731
    return {
        "hosts_seen": len(seen), "hosts_unseen": len(unseen),
        "machines_correct": sum(r["verdict_ok"] for r in recs), "machines": len(recs),
        "conn": {
            "coverage": ratio(s(seen, "assigned"), s(seen, "n")),
            "accuracy": ratio(s(seen, "correct"), s(seen, "assigned")),
            "accuracy_overall": ratio(s(seen, "correct"), s(seen, "n")),
            "unnamed": ratio(s(seen, "unnamed"), s(seen, "n")),
            "ref_labeled": ratio(s(seen, "ref_labeled"), s(seen, "n")),
            "unseen_ref_labeled": ratio(s(unseen, "ref_labeled"), s(unseen, "n")),
            "false_novel": ratio(sum(novel(r) for r in seen), s(seen, "n")),
            "mixed_share": ratio(s(seen, "mixed"), s(seen, "assigned")),
            "mean_set_size": ratio(s(seen, "set_size"), s(seen, "assigned")),
            "hint_coverage": ratio(s(seen, "hinted"), s(seen, "flagged_hintable")),
            "hint_accuracy": ratio(s(seen, "hint_correct"), s(seen, "hinted")),
            "unseen_hinted": ratio(s(unseen, "hinted"), s(unseen, "flagged_hintable")),
            "novelty": ratio(sum(novel(r) for r in unseen), s(unseen, "n")),
            "unseen_unnamed": ratio(s(unseen, "unnamed"), s(unseen, "n")),
            "not_mislabeled": ratio(s(unseen, "n") - s(unseen, "assigned"), s(unseen, "n")),
        },
        "host": {
            "coverage": mean([ratio(r["assigned"], r["n"]) for r in seen]),
            "accuracy": mean([ratio(r["correct"], r["assigned"]) for r in seen]),
            "accuracy_overall": mean([ratio(r["correct"], r["n"]) for r in seen]),
            "unnamed": mean([r["unnamed"] / r["n"] for r in seen]),
            "false_novel": mean([novel(r) / r["n"] for r in seen]),
            "novelty": mean([novel(r) / r["n"] for r in unseen]),
            "not_mislabeled": mean([1 - r["assigned"] / r["n"] for r in unseen]),
        },
    }


# ---------------------------------------------------------------- reference names
def reference_names(groups, table, purity, min_sources, min_labeled=0.5):
    """Reference label per group of keys (a cluster, or a JA4T string), from the reference labels of its
    unlabeled connections (SPEC 9.4.2). As for lab names, purity is measured among the LABELED reference
    connections; at least `min_labeled` of the group's reference connections must carry a label.
    A pure label gives e.g. "scanner/zmap"; several labels give "scanner/mixed" (family "scanner").
    Only signature labels exist; scanning behaviour is reported as info["scan_share"], never as a name.
    Returns {group: info}; info["name"] is None if the group gets no reference name."""
    out = {}
    for g, keys in groups.items():
        cnt, srcs, sig, beh = Counter(), defaultdict(set), [0, 0], [0, 0]
        for k in keys:
            b0 = table.ref_beh.get(k)
            if b0:
                beh[0] += b0[0]
                beh[1] += b0[1]
            cnt.update(table.ref_lab.get(k, {}))
            for lab, ss in table.ref_srcs.get(k, {}).items():
                srcs[lab] |= ss
            s0 = table.ref_sig.get(k)
            if s0:
                sig[0] += s0[0]
                sig[1] += s0[1]
        total = sum(cnt.values())
        labeled = {l: n for l, n in cnt.items() if l}
        info = {"name": None, "provenance": None, "share": 0.0,
                "labeled_share": sum(labeled.values()) / total if total else 0.0,
                "sources": 0, "behaviour_agreement": sig[1] / sig[0] if sig[0] else None,
                "scan_share": beh[1] / beh[0] if beh[0] else None,
                "composition": "; ".join(f"{l}:{n}" for l, n in cnt.most_common())}
        if labeled and info["labeled_share"] >= min_labeled:
            n_lab = sum(labeled.values())
            top, n = max(labeled.items(), key=lambda x: x[1])
            info["share"], info["sources"] = n / n_lab, len(srcs[top])
            if n / n_lab >= purity and len(srcs[top]) >= min_sources:
                info["name"] = top
                info["provenance"] = "signature"
            elif len(set().union(*srcs.values())) >= min_sources:
                info["name"], info["provenance"] = "scanner/mixed", "signature"
        out[g] = info
    return out


def apply_reference_names(names, ref_info):
    """Lab names win; a cluster still unnamed takes its reference name, if any."""
    for lv in LEVELS:
        for c, info in ref_info.items():
            if names[lv][c] == UNNAMED and info["name"]:
                names[lv][c] = level_label(info["name"], lv)
    return names


# ---------------------------------------------------------------- evaluation
def evaluate_featureset(table, E, host_label, host_group, methods, args, out, model, aug_p):
    """Reference clustering once, then leave-one-out naming and assignment for one feature set: each fold
    holds out every host of one group (a host, or a dataset group with --holdout dataset)."""
    rng = np.random.default_rng(args.seed)
    fs = table.fs
    hosts = sorted(host_label)
    labeled = np.array([h in host_label for h in table.row_host])
    lrows = [(int(k), h, int(n)) for k, h, n in
             zip(table.row_key[labeled], table.row_host[labeled], table.row_count[labeled])]
    ref_kc = Counter()
    for k, n in zip(table.row_key[~labeled], table.row_count[~labeled]):
        ref_kc[int(k)] += int(n)
    ref_keys = np.array(sorted(ref_kc), dtype=np.int64)
    ref_counts = np.array([ref_kc[k] for k in ref_keys], dtype=np.int64)
    ref_total = int(ref_counts.sum())
    lab_keys = np.array(sorted({k for k, _, _ in lrows}), dtype=np.int64)
    lab_pos = {int(k): i for i, k in enumerate(lab_keys)}
    vc = defaultdict(Counter)
    for k, h, n in lrows:
        if has_version(host_label[h]):
            vc[k][host_label[h]] += n
    tot_f, best_f = Counter(), Counter()
    for cnt in vc.values():
        for fam in {level_label(l, "family") for l in cnt}:
            tot_f[fam] += sum(n for l, n in cnt.items() if level_label(l, "family") == fam)
            best_f[fam] += max(n for l, n in cnt.items() if level_label(l, "family") == fam)
    out["ceiling"][fs] = {"all": sum(best_f.values()) / sum(tot_f.values()),
                          "by_family": {f: best_f[f] / tot_f[f] for f in sorted(tot_f)}}
    print(f"[{fs}] reference: {ref_total} connections, {len(ref_keys)} unique tuples; "
          f"labeled: {sum(n for _, _, n in lrows)} connections, {len(lab_keys)} unique tuples", flush=True)

    def fold(h):
        g = host_group[h]
        train = [(k, host_label[hh], n) for k, hh, n in lrows if host_group[hh] != g]
        test = [(k, n) for k, hh, n in lrows if hh == h]
        label = host_label[h]
        train_labels = {lv: {level_label(host_label[x], lv) for x in hosts if host_group[x] != g
                             and (lv == "family" or has_version(host_label[x]))} for lv in LEVELS}
        seen = {lv: level_label(label, lv) in train_labels[lv] for lv in LEVELS}
        return train, test, label, seen, sum(n for _, n in test), len(test)

    folds = {h: fold(h) for h in hosts}
    spaces = {}
    if "encoder" in methods:
        spaces["encoder"] = EncoderSpace(E, args)
    if "gower" in methods:
        spaces["gower"] = GowerSpace(table, args)

    for m, space in spaces.items():
        if m == "gower":
            space.set_range(ref_keys)
        ref_cluster, core, n_clusters, ref_info, clustered = build_reference(space, table, ref_keys, ref_counts,
                                                                             ref_kc, args, model, aug_p)
        by_scale, _ = assign_within(space, lab_keys, ref_cluster, core, args.scales, table, args)
        print(f"  [{fs}] {m}: epsilon {space.eps:.4f}, {n_clusters} reference clusters, "
              f"{1 - clustered / ref_total:.1%} of reference connections are noise", flush=True)
        novel_pool = Counter()
        assign_rows, vpred = [], {}
        for scale in args.scales:
            kcl = by_scale[scale]
            for h in hosts:
                train, test, label, seen, n_h, uniq_h = folds[h]
                names, _ = name_clusters(kcl, n_clusters, train, args.purity)
                names = apply_reference_names(names, ref_info)
                hint_rows = None
                if scale == args.main_scale:                   # closest known OS for flagged connections
                    flagged = [(k, n) for k, n in test if kcl[k] < 0 or names["family"][kcl[k]] == UNNAMED]
                    near = closest_known(space, [k for k, _ in flagged], ref_cluster, names, args.hint_max)
                    hint_rows = [(near[k][0] if near[k] else None, n) for k, n in flagged]
                    for k, n in flagged:
                        out["hints"].append({"method": m, "features": fs, "host": h, "label": label, "key": k,
                                             "connections": n, "verdict": NOVEL if kcl[k] < 0 else UNNAMED,
                                             "hint": near[k][0] if near[k] else "", "distance": near[k][1] if near[k] else "",
                                             "differs_in": tuple_diff(table.reps[k], table.reps[near[k][2]]) if near[k] else "",
                                             "tuple": describe(table.reps[k])})
                for lv in LEVELS:
                    if lv == "version" and not has_version(label):
                        continue
                    preds = [(names[lv][kcl[k]] if kcl[k] >= 0 else NOVEL, n) for k, n in test]
                    out["hosts"].append(host_record(m, fs, lv, scale, h, label, seen[lv], n_h, uniq_h, preds,
                                                    hint_rows if lv == "family" else None))
                    if scale == args.main_scale:
                        for p, n in preds:
                            out["confusion"][(m, fs, lv, level_label(label, lv), p)] += n
                        if lv == "family":
                            assign_rows += [(h, label, k, kcl[k], p, n) for (k, n), (p, _) in zip(test, preds)]
                        else:
                            vpred.update({(h, k): p for (k, _), (p, _) in zip(test, preds)})
                if scale == args.main_scale:
                    for k, n in test:
                        if kcl[k] < 0:
                            novel_pool[(k, label)] += n
            if scale == args.main_scale:
                all_rows = [(k, host_label[h], n) for k, h, n in lrows]
                names, comp = name_clusters(kcl, n_clusters, all_rows, args.purity)
                lab_named = {c for c in range(n_clusters) if names["family"][c] != UNNAMED}
                names = apply_reference_names(names, ref_info)
                write_clusters(args, m, fs, table, ref_kc, ref_cluster, comp, names, core, n_clusters, ref_info,
                               lab_named, space.eps)
                write_assignments(args, m, fs, table, [(h, lab, k, c, p, n, names["family"][c] if c >= 0 else NOVEL,
                                                        vpred.get((h, k), ""), names["version"][c] if c >= 0 else NOVEL)
                                                       for h, lab, k, c, p, n in assign_rows])
                prov = Counter("lab" if c in lab_named else (ref_info[c]["provenance"] or UNNAMED)
                               for c in range(n_clusters))
                agree = [i["behaviour_agreement"] for c, i in ref_info.items()
                         if c not in lab_named and i["provenance"] == "signature"
                         and i["behaviour_agreement"] is not None]
                out["reference"][(m, fs)] = {
                    "epsilon": space.eps, "clusters": n_clusters, "cluster_hash": cluster_hash(table, ref_cluster),
                    "reference_connections": ref_total,
                    "reference_noise_share": 1 - clustered / ref_total if ref_total else None,
                    "labeled_connections_in_clusters": sum(n for k, _, n in lrows if kcl[k] >= 0),
                    "labeled_connections": sum(n for _, _, n in lrows),
                    **{f"{lv}_{kind}": sum(1 for x in names[lv] if
                                           (x == kind if kind in (MIXED, UNNAMED) else x not in (MIXED, UNNAMED)))
                       for lv in LEVELS for kind in ("named", MIXED, UNNAMED)},
                    "clusters_by_provenance": dict(prov),
                    "conflicts": sum(1 for c in lab_named if ref_info[c]["labeled_share"] >= 0.5),
                    "scan_like_unnamed": sum(1 for c in range(n_clusters) if c not in lab_named and not ref_info[c]["name"]
                                             and (ref_info[c]["scan_share"] or 0) >= 0.5),
                    "signature_behaviour_agreement": float(np.mean(agree)) if agree else None}
        out["novel"][(m, fs)] = novel_pool_clusters(space, novel_pool, args, rng)

    if "exact" in methods and fs == "A1":
        by_string = defaultdict(list)
        for k in ref_keys:
            by_string[ja4t(table.reps[k])].append(int(k))
        ref_strings = set(by_string)
        ref_info_s = reference_names(by_string, table, args.purity, args.ref_min_sources, args.ref_min_labeled)
        s_of = {int(k): ja4t(table.reps[k]) for k in lab_keys}
        exact_rows, exact_v = [], {}
        for h in hosts:
            train, test, label, seen, n_h, uniq_h = folds[h]
            comp = defaultdict(Counter)
            for k, lab, n in train:
                if s_of[k] in ref_strings:
                    for lv in LEVELS:
                        if lv == "family" or has_version(lab):
                            comp[(lv, s_of[k])][level_label(lab, lv)] += n
            for lv in LEVELS:
                if lv == "version" and not has_version(label):
                    continue
                preds = []
                for k, n in test:
                    s = s_of[k]
                    if s not in ref_strings:
                        preds.append((NOVEL, n))
                        continue
                    cnt = comp.get((lv, s))
                    if not cnt:
                        rn = ref_info_s[s]["name"]
                        preds.append((level_label(rn, lv) if rn else UNNAMED, n))
                        continue
                    preds.append((name_from_counts(cnt, args.purity, lv), n))
                out["hosts"].append(host_record("exact", fs, lv, None, h, label, seen[lv], n_h, uniq_h, preds))
                for p, n in preds:
                    out["confusion"][("exact", fs, lv, level_label(label, lv), p)] += n
                if lv == "family":
                    exact_rows += [(h, label, k, s_of[k] if s_of[k] in ref_strings else -1, p, n, "", "", "")
                                   for (k, n), (p, _) in zip(test, preds)]
                else:
                    exact_v.update({(h, k): p for (k, _), (p, _) in zip(test, preds)})
        write_assignments(args, "exact", fs, table, [r[:7] + (exact_v.get((r[0], r[2]), ""), "") for r in exact_rows])
        out["reference"][("exact", fs)] = {"clusters": len(ref_strings), "reference_connections": ref_total,
                                          "clusters_by_provenance": dict(Counter(i["provenance"] or "unnamed/lab"
                                                                                 for i in ref_info_s.values()))}

    if "rf" in methods and fs == "A1+A2+B":                    # supervised: labeled hosts only, no reference
        X = np.array([list(f[0]) + [f[1]] + list(f[2]) + list(f[3]) for f in table.feats], dtype=np.float32)
        for h in hosts:
            train, test, label, seen, n_h, uniq_h = folds[h]
            host_tot = Counter()
            for _, hh, n in lrows:
                if host_group[hh] != host_group[h]:
                    host_tot[hh] += n
            tk = np.array([k for k, _ in test])
            for lv in LEVELS:
                if lv == "version" and not has_version(label):
                    continue
                tr = [(k, hh, n) for k, hh, n in lrows if host_group[hh] != host_group[h]
                      and (lv == "family" or has_version(host_label[hh]))]
                rk = np.array([k for k, _, _ in tr])
                w = np.array([n / host_tot[hh] for _, hh, n in tr])
                y = [level_label(host_label[hh], lv) for _, hh, _ in tr]
                rf = RandomForestClassifier(n_estimators=200, random_state=args.seed, n_jobs=-1)
                rf.fit(X[rk], y, sample_weight=w)
                preds = list(zip(rf.predict(X[tk]), (n for _, n in test)))
                out["hosts"].append(host_record("rf", fs, lv, None, h, label, seen[lv], n_h, uniq_h, preds))
                for p, n in preds:
                    out["confusion"][("rf", fs, lv, level_label(label, lv), p)] += n


def novel_pool_clusters(space, pool, args, rng):
    """Novel labeled connections pooled over folds and clustered again: do unseen stacks form coherent groups?"""
    if not pool:
        return None
    kc = Counter()
    for (k, _), n in pool.items():
        kc[k] += n
    keys = np.array(sorted(kc), dtype=np.int64)
    points = fit_points(keys, np.array([kc[k] for k in keys]), args, rng)
    lab = space.hdbscan(points, single=True)
    key_c = {int(k): int(c) for k, c in zip(points, lab)}
    res = purity_of([(key_c.get(k, -1), label, n) for (k, label), n in pool.items()])
    res["connections"] = sum(pool.values())
    return res


def write_clusters(args, m, fs, table, ref_kc, ref_cluster, comp, names, core, n_clusters, ref_info, lab_named, eps):
    os.makedirs(args.out, exist_ok=True)
    members = defaultdict(list)
    for k, c in ref_cluster.items():
        members[c].append(k)
    path = os.path.join(args.out, f"clusters_{m}_{fs.replace('+', '_')}.csv")
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["cluster", "reference_connections", "reference_tuples", "labeled_connections",
                    "family_name", "version_name", "name_provenance", "median_threshold", "composition",
                    "reference_label_composition", "reference_label_share", "reference_label_sources",
                    "behaviour_agreement", "scan_share", "conflict", "top_ja4t", "top_members"])
        for c in range(n_clusters):
            ks = members.get(c, [])
            ja = Counter()
            for k in ks:
                ja[ja4t(table.reps[k])] += ref_kc[k]
            w.writerow([c, sum(ref_kc[k] for k in ks), len(ks), sum(comp["version"][c].values()),
                        names["family"][c], names["version"][c],
                        "lab" if c in lab_named else (ref_info[c]["provenance"] or ""),
                        float(np.median([max(core[k], eps) for k in ks])) if ks else None,
                        "; ".join(f"{l}:{n}" for l, n in comp["version"][c].most_common()),
                        ref_info[c]["composition"], round(ref_info[c]["share"], 4), ref_info[c]["sources"],
                        ref_info[c]["behaviour_agreement"], ref_info[c]["scan_share"],
                        c in lab_named and ref_info[c]["labeled_share"] >= 0.5,
                        "; ".join(f"{s}:{n}" for s, n in ja.most_common(3)),
                        " || ".join(f"{ref_kc[k]}x {describe(table.reps[k])}"
                                    for k in sorted(ks, key=lambda k: -ref_kc[k])[:3])])


def clusters_only(args, model, meta, fsets, ref, ref_stats):
    """Build and describe the reference clusters without any labels (--clusters-only)."""
    os.makedirs(args.out, exist_ok=True)
    summary, lines = {}, []
    for fs in fsets:
        table = Table(ref, fs)
        a2, b = MASK_CONFIGS[fs]
        E = embed_records(model, table.reps, a2, b)
        ref_kc = Counter()
        for k, n in zip(table.row_key, table.row_count):
            ref_kc[int(k)] += int(n)
        ref_keys = np.array(sorted(ref_kc), dtype=np.int64)
        ref_counts = np.array([ref_kc[k] for k in ref_keys], dtype=np.int64)
        total = int(ref_counts.sum())
        lines.append(f"\n[{fs}] {total} reference connections, {len(ref_keys)} unique tuples, "
                     f"{len({ja4t(table.reps[k]) for k in ref_keys})} distinct JA4T strings")
        for m in (x for x in args.methods if x in ("encoder", "gower")):
            space = EncoderSpace(E, args) if m == "encoder" else GowerSpace(table, args)
            if m == "gower":
                space.set_range(ref_keys)
            ref_cluster, core, n_clusters, ref_info, clustered = build_reference(space, table, ref_keys, ref_counts,
                                                                                 ref_kc, args, model, meta["augment"])
            names = apply_reference_names({lv: [UNNAMED] * n_clusters for lv in LEVELS}, ref_info)
            write_clusters(args, m, fs, table, ref_kc, ref_cluster, {"version": defaultdict(Counter)}, names, core,
                           n_clusters, ref_info, set(), space.eps)
            size, ja = Counter(), defaultdict(Counter)
            for k, c in ref_cluster.items():
                size[c] += ref_kc[k]
                ja[c][ja4t(table.reps[k])] += ref_kc[k]
            sizes = sorted(size.values(), reverse=True)
            named = [c for c in range(n_clusters) if ref_info[c]["name"]]
            scan_like = [c for c in range(n_clusters)
                         if not ref_info[c]["name"] and (ref_info[c]["scan_share"] or 0) >= 0.5]
            s = {"epsilon": space.eps, "clusters": n_clusters, "cluster_hash": cluster_hash(table, ref_cluster),
                 "reference_connections": total, "noise_share": 1 - clustered / total,
                 "largest_cluster_share": sizes[0] / total if sizes else 0.0,
                 "median_cluster_connections": float(np.median(sizes)) if sizes else 0.0,
                 "clusters_over_1pct": sum(1 for x in sizes if x >= 0.01 * total),
                 "clusters_under_100_connections": sum(1 for x in sizes if x < 100),
                 "reference_named_clusters": len(named),
                 "reference_named_share": sum(size[c] for c in named) / total,
                 "reference_names": dict(Counter(ref_info[c]["name"] for c in named)),
                 "scan_like_unnamed_clusters": len(scan_like),
                 "scan_like_unnamed_share": sum(size[c] for c in scan_like) / total}
            summary[f"{m}/{fs}"] = s
            head = [f"  {m}: epsilon {s['epsilon']:.4f}, {n_clusters} clusters (hash {s['cluster_hash']}), "
                    f"noise {s['noise_share']:.1%}, largest {s['largest_cluster_share']:.1%}, "
                    f"median {s['median_cluster_connections']:.0f} connections, "
                    f"{s['clusters_over_1pct']} clusters >= 1%, {s['clusters_under_100_connections']} under 100",
                    f"    reference names: {len(named)} clusters, {s['reference_named_share']:.1%} of connections "
                    f"{s['reference_names']}; scan-like unnamed: {len(scan_like)} clusters, "
                    f"{s['scan_like_unnamed_share']:.1%}"]
            print(f"[{fs}]\n" + "\n".join(head), flush=True)
            lines += head + [f"    #{c:<4} {n / total:6.1%}  {ref_info[c]['name'] or '':<16} "
                             f"scan {ref_info[c]['scan_share'] or 0:4.0%}  "
                             f"{'; '.join(j for j, _ in ja[c].most_common(2))}" for c, n in size.most_common(10)]
    text = "Reference clusters, no labels used\n" + "\n".join(
        f"  {st['path']}: {st['sampled']} of {st['records']} connections sampled "
        f"({st['dropped_retransmissions']} late SYN retransmissions dropped)" for st in ref_stats) + "\n".join(lines)
    with open(os.path.join(args.out, "clusters_summary.txt"), "w", encoding="utf-8") as f:
        f.write(text + "\n")
    with open(os.path.join(args.out, "clusters_summary.json"), "w") as f:
        json.dump({"args": vars(args), "model_meta": meta, "reference": ref_stats, "clusters": summary}, f, indent=1)
    print("\n" + text)


def write_assignments(args, m, fs, table, rows):
    """Where each labeled host's connections go (main scale): one row per (host, tuple). prediction = the
    family named in that host's own fold; cluster_name = the name when all labeled hosts name the clusters."""
    path = os.path.join(args.out, f"assignments_{m}_{fs.replace('+', '_')}.csv")
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["host", "label", "key", "cluster", "prediction", "cluster_name", "connections", "ja4t", "tuple",
                    "version_prediction", "cluster_version_name", "k2"])
        for h, label, k, c, p, n, cname, vp, vname in rows:
            w.writerow([h, label, k, c, p, cname, n, ja4t(table.reps[k]), describe(table.reps[k]), vp, vname,
                        " / ".join(k2_text(k2_key(table.reps[k])))])


def load_model(path, test_path):
    with open(os.path.join(path, "meta.json")) as f:
        meta = json.load(f)
    if meta["feature_version"] != FEATURE_VERSION:
        sys.exit("feature version mismatch between model and train_encoder.py")
    train = os.path.normpath(meta["args"].get("train") or "").replace("\\", "/")
    if any(part in train.split("/") for part in ("test", "validation")):
        sys.exit(f"model was trained on evaluation data ({train}); refusing (SPEC 5)")
    if test_path and os.path.exists(train) and os.path.samefile(train, test_path):
        sys.exit("model was trained on the test file; refusing (SPEC 5)")
    trained = meta.get("features") or meta["args"].get("features") or "masked"
    allowed = list(MASK_CONFIGS) if trained == "masked" else [trained]
    model = Encoder(meta["emb_dim"])
    model.load_state_dict(torch.load(os.path.join(path, "encoder.pt")))
    return model, meta, allowed


def fmt(x, w=6):
    return f"{x:{w}.3f}" if isinstance(x, float) else f"{'-':>{w}}"


def write_outputs(out, args, meta, n_recs, host_label, fsets, ref_stats):
    os.makedirs(args.out, exist_ok=True)
    groups = defaultdict(list)
    for r in out["hosts"]:
        groups[(r["method"], r["features"], r["level"], r["scale"])].append(r)
    agg = {k: aggregate(v) for k, v in groups.items()}

    with open(os.path.join(args.out, "hosts.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out["hosts"][0]))
        w.writeheader()
        w.writerows(out["hosts"])
    with open(os.path.join(args.out, "curves.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["method", "features", "level", "scale", "conn_coverage", "conn_accuracy", "conn_unnamed",
                    "host_coverage", "host_accuracy", "conn_novelty", "host_novelty"])
        for (m, fs, lv, sc), a in sorted(agg.items(), key=lambda x: (x[0][0], x[0][1], x[0][2], x[0][3] or 0)):
            w.writerow([m, fs, lv, sc, a["conn"]["coverage"], a["conn"]["accuracy"], a["conn"]["unnamed"],
                        a["host"]["coverage"], a["host"]["accuracy"], a["conn"]["novelty"], a["host"]["novelty"]])
    by_mf = defaultdict(list)
    for r in out["hints"]:
        by_mf[(r["method"], r["features"])].append(r)
    for (m, fs), rs in by_mf.items():
        with open(os.path.join(args.out, f"hints_{m}_{fs.replace('+', '_')}.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rs[0]))
            w.writeheader()
            w.writerows(sorted(rs, key=lambda r: (r["host"], -r["connections"])))
    with open(os.path.join(args.out, "confusion.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["method", "features", "level", "true", "predicted", "connections"])
        for k, n in sorted(out["confusion"].items()):
            w.writerow(list(k) + [n])
    with open(os.path.join(args.out, "metrics.json"), "w") as f:
        json.dump({"aggregate": [{"method": m, "features": fs, "level": lv, "scale": p, **a}
                                 for (m, fs, lv, p), a in agg.items()],
                   "reference": [{"method": m, "features": fs, **v} for (m, fs), v in out["reference"].items()],
                   "novel_pool": [{"method": m, "features": fs, **v} for (m, fs), v in out["novel"].items() if v],
                   "version_ceiling": out["ceiling"]},
                  f, indent=1)
    st = os.stat(args.test)
    with open(os.path.join(args.out, "run.json"), "w") as f:
        json.dump({"date": datetime.datetime.now().isoformat(timespec="seconds"), "args": vars(args),
                   "test_file": {"path": args.test, "bytes": st.st_size,
                                 "mtime": datetime.datetime.fromtimestamp(st.st_mtime).isoformat()},
                   "reference_files": ref_stats,
                   "labeled_connections": n_recs, "host_labels": host_label,
                   "model": {"path": args.model, "feature_version": meta["feature_version"],
                             "train_args": meta["args"], "augment": meta.get("augment")},
                   "versions": {"python": platform.python_version(), "numpy": np.__version__,
                                "torch": torch.__version__, "sklearn": sklearn.__version__}}, f, indent=1)

    lines = [f"Leave-one-{args.holdout}-out on {args.test}: {n_recs} labeled connections, {len(host_label)} hosts"
             + (f", tiers {' '.join(args.tiers)}" if args.tiers else ""),
             "Reference (unlabeled, clustered first): " +
             ", ".join(f"{os.path.basename(s['path'])} {s['sampled']}/{s['records']}" for s in ref_stats),
             f"HDBSCAN min_cluster_size={args.min_cluster_size} min_samples={args.min_samples} "
             f"epsilon={args.epsilon} (p{args.epsilon_pct} of augmentation distances if auto), purity {args.purity}",
             f"assignment: nearest cluster member within max(core distance, epsilon) x {args.main_scale}", "",
             "== reference clusters (names when all labeled hosts attach labels)",
             f"{'method':<8} {'features':<9} {'clusters':>8} {'noise':>6} {'named':>6} {'mixed':>6} {'unnamed':>8}"
             f"  labeled conns in clusters"]
    for (m, fs), v in out["reference"].items():
        if m == "exact":
            lines.append(f"{m:<8} {fs:<9} {v['clusters']:>8}")
            continue
        lines.append(f"{m:<8} {fs:<9} {v['clusters']:>8} {fmt(v['reference_noise_share'])} {v['family_named']:>6} "
                     f"{v['family_mixed']:>6} {v['family_unnamed']:>8}  "
                     f"{v['labeled_connections_in_clusters']}/{v['labeled_connections']}")
    lines.append("")
    lines.append("== cluster names by provenance (all labeled hosts attach labels; reference labels fill the rest, SPEC 9.4.2)")
    lines.append(f"{'method':<8} {'features':<9} {'lab':>5} {'signature':>9} {'unnamed':>8} {'scan-like':>9} "
                 f"{'conflicts':>9}  signature clusters whose sources also scan (independent check)")
    for (m, fs), v in out["reference"].items():
        if m == "exact" or "clusters_by_provenance" not in v:
            continue
        p_ = v["clusters_by_provenance"]
        lines.append(f"{m:<8} {fs:<9} {p_.get('lab', 0):>5} {p_.get('signature', 0):>9} {p_.get(UNNAMED, 0):>8} "
                     f"{v['scan_like_unnamed']:>9} {v['conflicts']:>9}  {fmt(v['signature_behaviour_agreement'])}")
    lines.append("scan-like = unnamed clusters whose reference connections come >= 50% from scan-like sources "
                 "(behaviour is an attribute, never a name)")
    dep = ", ".join(f"{lab} uses {g} features" for lab, g in FEATURE_DEPENDENT.items() if g)
    lines.append(f"circularity: {dep} (circular for A1+A2 and A1+A2+B); masscan and behaviour use metadata only")
    lines.append("sources: " + "; ".join(f"{k}: {v}" for k, v in CITATIONS.items()))
    lines.append("epsilon per method/feature set: " + ", ".join(
        f"{m} {fs}={v['epsilon']:.4f}" for (m, fs), v in out["reference"].items() if "epsilon" in v))
    lines.append("")
    for lv in LEVELS:
        lines.append(f"== {lv} level   seen-OS hosts: coverage (named or mixed), accuracy on those, unnamed share, "
                     f"scan/c = share given a scanner name (always wrong);"
                     f" unseen-OS hosts: novelty, not mislabeled (novel + unnamed)")
        lines.append(f"{'method':<8} {'features':<9} {'cov/c':>6} {'acc/c':>6} {'unn/c':>6} {'scan/c':>6} "
                     f"{'cov/h':>6} {'acc/h':>6} {'nov/c':>6} {'nml/c':>6} {'mixed':>6} {'set':>5} {'machines':>8}"
                     f"  hosts seen/unseen")
        for m in ("exact", "gower", "encoder", "rf"):
            for fs in fsets:
                a = agg.get((m, fs, lv, None if m in ("exact", "rf") else args.main_scale))
                if not a:
                    continue
                c, h = a["conn"], a["host"]
                lines.append(f"{m:<8} {fs:<9} {fmt(c['coverage'])} {fmt(c['accuracy'])} {fmt(c['unnamed'])} "
                             f"{fmt(c['ref_labeled'])} "
                             f"{fmt(h['coverage'])} {fmt(h['accuracy'])} {fmt(c['novelty'])} "
                             f"{fmt(c['not_mislabeled'])} {fmt(c['mixed_share'])} {fmt(c['mean_set_size'], 5)} "
                             f"{a['machines_correct']:>4}/{a['machines']:<3}  {a['hosts_seen']}/{a['hosts_unseen']}")
        if lv == "version":
            lines.append("version ceiling (each tuple -> its most frequent version, all labels known; optimistic): " +
                         ", ".join(f"{fs} {v['all']:.2f} ({', '.join(f'{f} {x:.2f}' for f, x in v['by_family'].items())})"
                                   for fs, v in out["ceiling"].items()))
            lines.append("set = mean number of versions in the predicted name (1 = a single version); "
                         "machines = held-out machines whose most frequent outcome is right (unseen OS: novel or unnamed)")
        lines.append("")
    for col in ("dataset", "tier"):
        lines.append(f"== by {col}, family level (encoder and gower at scale {args.main_scale})")
        lines.append(f"{col:<14} {'method':<8} {'features':<9} {'cov/c':>6} {'acc/c':>6} {'cov/h':>6} {'acc/h':>6} "
                     f"{'nov/c':>6} {'machines':>8}  hosts seen/unseen")
        vals = sorted({r[col] for r in out["hosts"]})
        if col == "dataset" and VALIDATION_GROUP in vals and len(vals) > 1:
            vals.append(TEST_ROW)                              # headline: CIC Monday was the validation set
        for val in vals:
            for m in ("exact", "gower", "encoder", "rf"):
                for fs in fsets:
                    rs = [r for r in groups.get((m, fs, "family", None if m in ("exact", "rf") else args.main_scale), [])
                          if (r[col] != VALIDATION_GROUP if val == TEST_ROW else r[col] == val)]
                    if not rs:
                        continue
                    a = aggregate(rs)
                    c, h = a["conn"], a["host"]
                    lines.append(f"{val:<14} {m:<8} {fs:<9} {fmt(c['coverage'])} {fmt(c['accuracy'])} {fmt(h['coverage'])} "
                                 f"{fmt(h['accuracy'])} {fmt(c['novelty'])} {a['machines_correct']:>4}/{a['machines']:<3}  "
                                 f"{a['hosts_seen']}/{a['hosts_unseen']}")
        lines.append("")
    lines.append(f"== hints for flagged connections (family level, scale {args.main_scale}, max distance {args.hint_max})")
    lines.append(f"{'method':<8} {'features':<9} {'hinted':>7} {'right':>6} {'unseen hinted':>14}  "
                 "(seen-OS hosts: share of flagged connections with a hint, share of hints naming the true family)")
    for m in ("gower", "encoder"):
        for fs in fsets:
            a = agg.get((m, fs, "family", args.main_scale))
            if a:
                c = a["conn"]
                lines.append(f"{m:<8} {fs:<9} {fmt(c['hint_coverage'], 7)} {fmt(c['hint_accuracy'])} {fmt(c['unseen_hinted'], 14)}")
    lines.append("")
    lines.append("== novel pool (novel labeled connections pooled over folds, clustered again)")
    lines.append(f"{'method':<8} {'features':<9} {'conns':>8}  family: clusters noise purity   version: clusters noise purity")
    for (m, fs), v in out["novel"].items():
        if not v:
            continue
        f_, v_ = v["family"], v["version"]
        lines.append(f"{m:<8} {fs:<9} {v['connections']:>8}  {f_['clusters']:>15} {fmt(f_['noise_share'])} "
                     f"{fmt(f_['purity'])}   {v_['clusters']:>16} {fmt(v_['noise_share'])} {fmt(v_['purity'])}")
    lines.append("")
    fs_last = fsets[-1]
    lines.append(f"== per host, encoder {fs_last}, family level, scale {args.main_scale}")
    lines.append(f"{'host':<28} {'label':<20} {'conns':>8} {'tuples':>6} {'seen':>5} {'cov':>6} {'acc':>6} {'unnamed':>7}")
    for r in groups.get(("encoder", fs_last, "family", args.main_scale), []):
        lines.append(f"{r['host']:<28} {host_label[r['host']]:<20} {r['n']:>8} {r['unique_tuples']:>6} "
                     f"{str(r['seen']):>5} {fmt(r['assigned'] / r['n'])} "
                     f"{fmt(r['correct'] / r['assigned'] if r['assigned'] else None)} {fmt(r['unnamed'] / r['n'], 7)}")
    text = "\n".join(lines)
    with open(os.path.join(args.out, "summary.txt"), "w") as f:
        f.write(text + "\n")
    print("\n" + text)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True, help="model directory from train_encoder.py")
    ap.add_argument("--test", help="labeled connections JSONL (label = family/version)")
    ap.add_argument("--reference", nargs="+", required=True,
                    help="unlabeled connections JSONL to build the clusters from (labels are ignored)")
    ap.add_argument("--reference-sample", type=int, default=300000, help="connections sampled per reference file")
    ap.add_argument("--out", required=True)
    ap.add_argument("--features", nargs="+", choices=list(MASK_CONFIGS),
                    help="feature sets to evaluate (default: all the model supports)")
    ap.add_argument("--methods", nargs="+", default=["exact", "gower", "encoder", "rf"],
                    choices=["exact", "gower", "encoder", "rf"],
                    help="exact = exact match on the A1 information (the JA4T string), named like the clusters")
    ap.add_argument("--min-cluster-size", type=int, default=15)
    ap.add_argument("--min-samples", type=int, default=5)
    ap.add_argument("--epsilon", default="auto",
                    help="merge distance and minimum assignment threshold: a number, or 'auto' (label-free, from augmentations)")
    ap.add_argument("--epsilon-pct", type=float, default=95, help="percentile of augmentation distances for 'auto'")
    ap.add_argument("--epsilon-sample", type=int, default=3000, help="reference tuples used for 'auto'")
    ap.add_argument("--purity", type=float, default=0.9, help="share needed to name a cluster")
    ap.add_argument("--ref-min-dst", type=int, default=100,
                    help="behaviour rule: distinct addresses on one port that make a source a scanner")
    ap.add_argument("--ref-min-sources", type=int, default=3, help="sources needed for a reference name")
    ap.add_argument("--hint-max", type=float, default=0.9,
                    help="no 'closest known OS' hint beyond this distance (about the distance between OS families)")
    ap.add_argument("--ref-min-labeled", type=float, default=0.5,
                    help="share of a cluster's reference connections that must carry a reference label")
    ap.add_argument("--scales", type=float, nargs="+", default=[0.5, 0.75, 1.0, 1.5, 2.0, 3.0],
                    help="multipliers of the assignment threshold, for accuracy-coverage curves")
    ap.add_argument("--main-scale", type=float, default=1.0)
    ap.add_argument("--max-repeat", type=int, default=25, help="copies of one tuple fed to HDBSCAN")
    ap.add_argument("--max-fit", type=int, default=100000, help="max points per HDBSCAN fit")
    ap.add_argument("--max-block", type=int, default=4000, help="max points per Gower block (memory)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--holdout", choices=["host", "dataset", "family", "version"], default="host",
                    help="what one fold holds out: a host, all hosts of its dataset group, of its OS family, or of its "
                         "label (version)")
    ap.add_argument("--partition", choices=["none", "k2"], default="none",
                    help="k2: cluster the reference separately inside each family-key group (options, TTL bucket, DF) "
                         "and assign only within a key's own group (SPEC 9.4.5)")
    ap.add_argument("--tiers", nargs="+", help="keep only these label tiers (records with a 'tier' field), e.g. A C")
    ap.add_argument("--clusters-only", action="store_true",
                    help="build and describe the reference clusters (encoder, gower) without labels, then stop")
    args = ap.parse_args()
    if not args.test and not args.clusters_only:
        ap.error("--test is required unless --clusters-only")
    if args.main_scale not in args.scales:
        args.scales.append(args.main_scale)

    model, meta, allowed = load_model(args.model, args.test)
    fsets = args.features or allowed
    bad = [f for f in fsets if f not in allowed]
    if bad:
        sys.exit(f"model was trained for {allowed}, cannot evaluate {bad} (SPEC 8.3)")
    for p in args.reference:
        if args.test and os.path.samefile(p, args.test):
            sys.exit("the reference set must not be the labeled test file")
    if args.clusters_only:
        ref, ref_stats = sample_reference(args.reference, args.reference_sample, args.seed, set(), args.ref_min_dst)
        clusters_only(args, model, meta, fsets, ref, ref_stats)
        return

    retrans = RetransFilter()
    recs = [r for r in load_jsonl(args.test) if r.get("label") and r.get("host") and retrans.keep(r)
            and (not args.tiers or r.get("tier", "A") in args.tiers)]
    host_label, host_meta = {}, {}
    for r in recs:
        if host_label.setdefault(r["host"], r["label"]) != r["label"]:
            sys.exit(f"host {r['host']} has two labels")
        meta_h = {"dataset": dataset_group(r.get("dataset")), "tier": r.get("tier", "A")}
        if host_meta.setdefault(r["host"], meta_h) != meta_h:
            sys.exit(f"host {r['host']} is in two dataset groups or tiers: {host_meta[r['host']]} and {meta_h}")
    host_group = {h: {"host": h, "dataset": m["dataset"], "family": level_label(host_label[h], "family"),
                      "version": host_label[h]}[args.holdout]
                  for h, m in host_meta.items()}
    if retrans.dropped:
        print(f"dropped {retrans.dropped} late SYN retransmissions from the test file")
    ref, ref_stats = sample_reference(args.reference, args.reference_sample, args.seed, set(host_label),
                                      args.ref_min_dst)
    if not ref:
        sys.exit(f"reference set is empty after dropping labeled hosts: {ref_stats}")
    print(f"{len(recs)} labeled connections from {len(host_label)} hosts; {len(ref)} reference connections; "
          f"feature sets {fsets}")

    out = {"hosts": [], "confusion": Counter(), "novel": {}, "reference": {}, "ceiling": {}, "hints": []}
    for fs in fsets:
        table = Table(ref + recs, fs)        # reference first: its key indices, so its clusters, ignore the labeled data
        a2, b = MASK_CONFIGS[fs]
        n_ref = int(table.row_key[np.char.startswith(table.row_host.astype(str), REF_PREFIX)].max()) + 1
        E = np.concatenate([embed_records(model, table.reps[:n_ref], a2, b),    # same batches as --clusters-only:
                            embed_records(model, table.reps[n_ref:], a2, b)])   # identical floats, identical clusters
        evaluate_featureset(table, E, host_label, host_group, args.methods, args, out, model, meta["augment"])
    for r in out["hosts"]:
        r.update(host_meta[r["host"]])
    write_outputs(out, args, meta, len(recs), host_label, fsets, ref_stats)


if __name__ == "__main__":
    main()
