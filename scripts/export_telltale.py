#!/usr/bin/env python3
"""
Export the final configuration (SPEC 9.4.8; spoof check from SPEC 9.4.6 and thesis lessons E30) as data files
for a Telltale method.

The method answers, for one connection after the client's ACK: is its A1+A2+B tuple known (the fingerprint), and
which named encoder cluster is it in (family, version set, or none)? Fusion compares that with f0p's family.

What runs in Telltale, and the file each step loads:
  1. raw key: the integer fields the featurizer reads, before any maths (raw_key below; exact, no floats)
  2. fingerprints.tsv: raw key -> cluster, family, version set. Every tuple seen in the reference or the labeled
     data. A hit needs nothing else.
  3. on a miss only: featurizer -> encoder (encoder.bin + encoder.yaml) -> 32-number embedding
  4. on a miss only: nearest member in search.tsv, within that member's threshold -> its cluster (clusters.tsv)
  5. with --anchors, only if step 4 gives no named cluster: nearest anchor in anchors.tsv within epsilon -> its own
     family and version set. Anchors are labeled tuples in no named cluster (e.g. Server 2019 / 2025), named by their
     own labels. Without --anchors, anchors.tsv is empty and the anchor column is -1.

Clustering, thresholds and naming are those of evaluate.py with the settings of results/final/AC_host (the
evaluated run), except that clusters are named with ALL labeled hosts, as in deployment (no host held out).

search.tsv holds only what can change an answer: every member of a named cluster, plus the members of unnamed
clusters that can be nearer than one of them. An unnamed member u can only win over a named member m that would
accept the query q if d(u, m) <= d(u, q) + d(q, m) <= 2 * thr(m). Members farther than that from every named member
are dropped; the answer (named cluster or none) stays exactly that of the full search. The script verifies this on
every known tuple and on augmented (unseen) tuples, in float64 and in float32 (what Rust computes in).

  python scripts/export_telltale.py --model models/v4_nomult --test data/test/merged/labeled.jsonl \\
      --reference <the three reference files of AC_host> --out models/v4_nomult/telltale
"""
import argparse
import datetime
import hashlib
import json
import os
import random
import sys
from collections import Counter, defaultdict

import numpy as np
import torch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from train_encoder import (CAT_MISSING, FEATURE_VERSION, HS_OUTCOMES, MASK_CONFIGS, MAX_OPTS, OPT_INDEX,  # noqa: E402
                           SHIFT_ABSENT, augment, collate, embed_records, featurize, ipid_change, ttl_bucket)

FS = "A1+A2+B"
NAMED_OUT = (ev.UNNAMED, ev.MIXED)


# ---------------------------------------------------------------- raw key (mirrored by the Rust method)
def raw_key(rec):
    """The integer inputs of featurize(rec, a2=True, b=True), before any maths. '-' = absent.
    Fields, '|'-separated:
      options (featurizer tokens, ',' joined, max 12, EMPTY if none) | window | mss | wscale (0-14, 15 = absent) |
      df ipid0 ecn tsval0 tsecr urg acknz reserved payload isn_eq_dst ipid54321 (11 bits as 0/1) | eol_pad (0-8) |
      ttl bucket (0-3, 4 = missing) | hs outcome (0-2, 3 = missing) | ack window bytes (on ACK) |
      ttl change ack - syn (clipped -8..8) | ipid change (0-3, 4 = missing)"""
    syn, hs = rec["syn"], rec.get("hs")
    toks = [t if t in OPT_INDEX and t not in ("PAD", "EMPTY") else "OTHER" for t in (syn.get("options") or [])]
    toks = toks[:MAX_OPTS] or ["EMPTY"]
    win = int(syn.get("window") or 0)
    mss = syn.get("mss")
    ws = syn.get("wscale")
    ipid, ts_val, ts_ecr = syn.get("ipid"), syn.get("ts_val"), syn.get("ts_ecr")
    bits = [bool(syn.get("df")), ipid == 0, bool(syn.get("ece")) and bool(syn.get("cwr")),
            ts_val is not None and ts_val == 0, ts_ecr is not None and ts_ecr != 0, bool(syn.get("urg_ptr_no_flag")),
            bool(syn.get("ack_nonzero")), bool(syn.get("reserved_bits")), (syn.get("payload_len") or 0) > 0,
            bool(syn.get("isn_eq_dst")), ipid == 54321]
    f = [",".join(toks), str(win), str(int(mss)) if mss else "-",
         str(SHIFT_ABSENT if ws is None else min(max(int(ws), 0), 14)),
         "".join("1" if b else "0" for b in bits), str(min(int(syn.get("eol_pad") or 0), 8)),
         str(ttl_bucket(syn.get("ttl")))]
    if hs:
        outcome = hs.get("outcome")
        f.append(str(HS_OUTCOMES.index(outcome) if outcome in HS_OUTCOMES else CAT_MISSING["hs_outcome"]))
        ab = hs.get("ack_window_bytes")
        f.append(str(int(ab)) if outcome == "ACK" and ab is not None else "-")
        at, st = hs.get("ack_ttl"), syn.get("ttl")
        f.append(str(max(-8, min(8, at - st))) if at is not None and st is not None else "-")
        f.append(str(ipid_change(ipid, hs.get("ack_ipid"))))
    else:
        f += [str(CAT_MISSING["hs_outcome"]), "-", "-", str(CAT_MISSING["ipid_change"])]
    return "|".join(f)


def feat_key(rec):
    o, l, c, n = featurize(rec, True, True)
    return (tuple(o), l, tuple(c), tuple(round(x, 6) for x in n))


# ---------------------------------------------------------------- search
def search(E_q, M, thr, mcl):
    """Nearest member (rows of M) per query; cluster if within that member's threshold, else -1."""
    out = np.empty(len(E_q), dtype=np.int64)
    for i in range(0, len(E_q), 2048):
        q = E_q[i:i + 2048]
        d2 = (q * q).sum(1)[:, None] + (M * M).sum(1)[None, :] - 2 * q @ M.T
        j = d2.argmin(1)
        d = np.sqrt(np.maximum(d2[np.arange(len(q)), j], 0))
        out[i:i + 2048] = np.where(d <= thr[j], mcl[j], -1)
    return out


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True)
    ap.add_argument("--test", required=True, help="labeled records (names the clusters)")
    ap.add_argument("--reference", nargs="+", required=True)
    ap.add_argument("--tiers", nargs="+", default=["A", "C"])
    ap.add_argument("--reference-sample", type=int, default=300000)
    ap.add_argument("--max-fit", type=int, default=100000)
    ap.add_argument("--augmented", type=int, default=20000, help="unseen tuples for the pruning check")
    ap.add_argument("--test-vectors", type=int, default=400)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--anchors", action="store_true",
                    help="deployment addition (SPEC 9.4.8): labeled tuples in no named cluster become anchors, named by "
                         "their own labels and matched within epsilon, only when the clusters give no name")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    # settings of results/final/AC_host (evaluate.py defaults)
    a.min_cluster_size, a.min_samples, a.epsilon, a.epsilon_pct, a.epsilon_sample = 15, 5, "auto", 95, 3000
    a.max_repeat, a.max_block, a.purity, a.main_scale = 25, 4000, 0.9, 1.0
    a.ref_min_dst, a.ref_min_sources, a.ref_min_labeled = 100, 3, 0.5
    os.makedirs(a.out, exist_ok=True)
    log = lambda *x: print(*x, file=sys.stderr, flush=True)  # noqa: E731

    model, meta, _ = ev.load_model(a.model, a.test)
    model.eval()
    rfl = ev.RetransFilter()
    recs = [r for r in ev.load_jsonl(a.test) if r.get("label") and r.get("host") and rfl.keep(r)
            and r.get("tier", "A") in a.tiers]
    host_label = {r["host"]: r["label"] for r in recs}
    ref, _ = ev.sample_reference(a.reference, a.reference_sample, a.seed, set(host_label), a.ref_min_dst)
    table = ev.Table(recs + ref, FS)
    log(f"{len(recs)} labeled + {len(ref)} reference connections -> {table.n_keys} tuples")

    # raw key -> feature key must be a function (the raw key is the exact input of the features)
    index = {k: i for i, k in enumerate(table.keys)}
    raw_of, raw_conns, raw_lab = {}, Counter(), Counter()
    for r in recs + ref:
        rk, fk = raw_key(r), index[feat_key(r)]
        if raw_of.setdefault(rk, fk) != fk:
            sys.exit(f"raw key maps to two feature tuples: {rk}")
        raw_conns[rk] += 1
        raw_lab[rk] += r.get("host") in host_label
    log(f"{len(raw_of)} raw keys for {table.n_keys} feature tuples (raw key -> features checked)")

    # clusters, as in evaluate.py
    lab = np.array([h in host_label for h in table.row_host])
    ref_kc = Counter()
    for k, n in zip(table.row_key[~lab], table.row_count[~lab]):
        ref_kc[int(k)] += int(n)
    ref_keys = np.array(sorted(ref_kc), dtype=np.int64)
    ref_counts = np.array([ref_kc[k] for k in ref_keys], dtype=np.int64)
    E = embed_records(model, table.reps, *MASK_CONFIGS[FS])
    space = ev.EncoderSpace(E, a)
    space.eps, _ = ev.auto_epsilon(space, model, table, ref_keys, a, meta["augment"])
    member_cl, core, n_cl = ev.fit_clusters(space, ref_keys, ref_counts, a, np.random.default_rng(a.seed))
    all_keys = np.arange(table.n_keys, dtype=np.int64)
    kcl = ev.assign(space, all_keys, member_cl, core, [a.main_scale])[0][a.main_scale]
    log(f"epsilon {space.eps:.4f}, {n_cl} clusters, {len(member_cl)} member tuples")

    # names: all labeled hosts, then reference names (as evaluate.py)
    lrows = [(int(k), host_label[h], int(n)) for k, h, n in zip(table.row_key[lab], table.row_host[lab], table.row_count[lab])]
    names, comp = ev.name_clusters(kcl, n_cl, lrows, a.purity)
    groups = defaultdict(list)
    for k, c in member_cl.items():
        groups[c].append(k)
    ref_info = ev.reference_names({c: groups.get(c, []) for c in range(n_cl)}, table, a.purity,
                                  a.ref_min_sources, a.ref_min_labeled)
    names = ev.apply_reference_names(names, ref_info)
    fam, ver = names["family"], names["version"]
    named = np.array([fam[c] not in NAMED_OUT for c in range(n_cl)])

    # anchors: labeled tuples in no named cluster, named by their own labels (purity as for clusters)
    alab = {lv: defaultdict(Counter) for lv in ev.LEVELS}
    if a.anchors:
        for k, label, n in lrows:
            if not (kcl[k] >= 0 and named[kcl[k]]):
                for lv in ev.LEVELS:
                    if lv == "family" or ev.has_version(label):
                        alab[lv][k][ev.level_label(label, lv)] += n
    anchors = []                                              # (key, family, versions)
    for k, c in sorted(alab["family"].items()):
        f = ev.name_from_counts(c, a.purity, "family")
        if f not in NAMED_OUT:
            vc = alab["version"].get(k)
            anchors.append((k, f, ev.name_from_counts(vc, a.purity, "version") if vc else ev.UNNAMED))
    A = space.E[[k for k, _, _ in anchors]] if anchors else np.zeros((0, space.E.shape[1]))

    def anchor_of(Q):
        """Index of the nearest anchor within epsilon, else -1 (used only where the clusters give no name)."""
        if not len(A):
            return np.full(len(Q), -1)
        return search(Q, A, np.full(len(A), space.eps), np.arange(len(A)))
    if a.anchors:
        log(f"anchors: {len(anchors)} labeled tuples in no named cluster")

    # pruned search table
    mk = np.array(sorted(member_cl), dtype=np.int64)
    mcl = np.array([member_cl[k] for k in mk], dtype=np.int64)
    thr = np.array([max(core[k], space.eps) * a.main_scale for k in mk])
    M = space.E[mk]
    is_named = named[mcl]
    Mn, tn = M[is_named], thr[is_named]
    keep = is_named.copy()
    for i in np.nonzero(~is_named)[0]:
        keep[i] = bool((np.linalg.norm(Mn - M[i], axis=1) <= 2 * tn).any())
    log(f"search table: {is_named.sum()} named members + {keep.sum() - is_named.sum()} blocking unnamed "
        f"of {len(mk)} members")

    # check: pruned == full on known tuples and on augmented (unseen) tuples, float64 and float32
    rng = random.Random(a.seed)
    aug = [augment(table.reps[rng.randrange(table.n_keys)], rng, meta["augment"]) for _ in range(a.augmented)]
    E_aug = embed_records(model, aug, *MASK_CONFIGS[FS]).astype(np.float64)
    checks = {}
    for what, Q in (("known", space.E), ("augmented", E_aug)):
        full = search(Q, M, thr, mcl)
        full_named = np.where((full >= 0) & named[np.maximum(full, 0)], full, -1)
        p64 = search(Q, M[keep], thr[keep], mcl[keep])
        p64 = np.where((p64 >= 0) & named[np.maximum(p64, 0)], p64, -1)
        p32 = search(Q.astype(np.float32), M[keep].astype(np.float32), thr[keep].astype(np.float32), mcl[keep])
        p32 = np.where((p32 >= 0) & named[np.maximum(p32, 0)], p32, -1)
        checks[what] = {"tuples": len(Q), "named_by_full_search": int((full_named >= 0).sum()),
                        "pruned_float64_differs": int((p64 != full_named).sum()),
                        "pruned_float32_differs": int((p32 != full_named).sum())}
        log(what, checks[what])
    if checks["known"]["pruned_float64_differs"] or checks["augmented"]["pruned_float64_differs"]:
        sys.exit("pruned search disagrees with the full search; not exporting")
    full_aug = search(E_aug, M, thr, mcl)
    un = np.nonzero(~((full_aug >= 0) & named[np.maximum(full_aug, 0)]))[0]
    checks["augmented"]["named_by_anchor"] = int((anchor_of(E_aug[un]) >= 0).sum())
    # the full search (assign) and search() must agree on known tuples
    agree = np.mean([kcl[int(k)] == c for k, c in zip(all_keys, search(space.E, M, thr, mcl))])
    log(f"search() agrees with evaluate.assign on {agree:.4%} of known tuples")

    # ---- write
    def cl_name(c, an=-1):
        if c >= 0 and named[c]:
            return fam[c], ver[c]
        return (anchors[an][1], anchors[an][2]) if an >= 0 else ("-", "-")
    known_c = np.array([kcl[k] if kcl[k] >= 0 and named[kcl[k]] else -1 for k in range(table.n_keys)])
    known_a = np.full(table.n_keys, -1)
    miss = np.nonzero(known_c < 0)[0]
    known_a[miss] = anchor_of(space.E[miss])
    if a.anchors:
        log(f"known tuples named through an anchor: {(known_a >= 0).sum()}")
    with open(os.path.join(a.out, "fingerprints.tsv"), "w", newline="\n") as f:
        f.write("# raw_key\tcluster\tanchor\tfamily\tversions\tconnections\tlabeled_connections\n")
        for rk in sorted(raw_of):
            c, an = known_c[raw_of[rk]], known_a[raw_of[rk]]
            f.write(f"{rk}\t{c}\t{an}\t{cl_name(c, an)[0]}\t{cl_name(c, an)[1]}\t{raw_conns[rk]}\t{raw_lab[rk]}\n")
    with open(os.path.join(a.out, "anchors.tsv"), "w", newline="\n") as f:
        f.write("# anchor\tfamily\tversions\tthreshold\tembedding (32 float32); searched only when search.tsv "
                "gives no named cluster\n")
        for i, (k, fa, ve) in enumerate(anchors):
            f.write(f"{i}\t{fa}\t{ve}\t{np.float32(space.eps):.9g}\t"
                    + "\t".join(f"{x:.9g}" for x in space.E[k].astype(np.float32)) + "\n")
    with open(os.path.join(a.out, "search.tsv"), "w", newline="\n") as f:
        f.write("# cluster\tthreshold\tembedding (32 float32, float32 round-trip exact); cluster -1 = unnamed\n")
        for e, t, c in zip(M[keep].astype(np.float32), thr[keep].astype(np.float32), mcl[keep]):
            f.write(f"{c if named[c] else -1}\t{t:.9g}\t" + "\t".join(f"{x:.9g}" for x in e) + "\n")
    with open(os.path.join(a.out, "clusters.tsv"), "w", newline="\n") as f:
        f.write("# cluster\tfamily\tversions\treference_tuples\tlabeled_connections\n")
        for c in np.nonzero(named)[0]:
            f.write(f"{c}\t{fam[c]}\t{ver[c]}\t{len(groups.get(c, []))}\t{sum(comp['family'][c].values())}\n")

    # encoder weights: float32 little-endian, in this order; GRU gates in PyTorch order (r, z, n)
    sd = model.state_dict()
    offset, layout = 0, []
    with open(os.path.join(a.out, "encoder.bin"), "wb") as f:
        for name, t in sd.items():
            arr = t.detach().cpu().numpy().astype("<f4")
            f.write(arr.tobytes())
            layout.append({"name": name, "shape": list(arr.shape), "offset": offset})
            offset += arr.size
    with open(os.path.join(a.out, "encoder.yaml"), "w", newline="\n") as f:
        f.write("# float32 little-endian tensors in encoder.bin; offset in floats. Linear: y = x W^T + b.\n"
                "# GRU (1 layer, batch_first): PyTorch gate order r, z, n; output = hidden state after the last real token.\n"
                "# Forward: GRU(opt_emb[opt_ids]) | cat_embs[i][cats[i]] | nums -> trunk (Linear ReLU Linear ReLU Linear)"
                " -> L2 normalise.\n")
        f.write(f"floats: {offset}\ntensors:\n")
        for t in layout:
            f.write(f"  - {{name: {t['name']}, shape: {t['shape']}, offset: {t['offset']}}}\n")

    # test vectors: raw fields -> raw key, model inputs, embedding, answer
    syn_f = ["options", "window", "mss", "wscale", "df", "ipid", "ece", "cwr", "ts_val", "ts_ecr", "urg_ptr_no_flag",
             "ack_nonzero", "reserved_bits", "payload_len", "eol_pad", "isn_eq_dst", "ttl"]
    hs_f = ["outcome", "ack_window_bytes", "ack_ttl", "ack_ipid"]
    pick = [table.reps[i] for i in rng.sample(range(table.n_keys), min(a.test_vectors // 2, table.n_keys))]
    pick += aug[:a.test_vectors - len(pick)]
    Ev = embed_records(model, pick, *MASK_CONFIGS[FS])
    ans = search(Ev.astype(np.float64), M, thr, mcl)
    ans = np.where((ans >= 0) & named[np.maximum(ans, 0)], ans, -1)
    ans_a = np.full(len(ans), -1)
    ans_a[ans < 0] = anchor_of(Ev[ans < 0].astype(np.float64))
    with open(os.path.join(a.out, "test_vectors.jsonl"), "w", newline="\n") as f:
        for r, e, c, an in zip(pick, Ev, ans, ans_a):
            o, l, ca, nu = featurize(r, True, True)
            c, an = int(c), int(an)
            f.write(json.dumps({"syn": {k: r["syn"].get(k) for k in syn_f},
                                "hs": {k: r["hs"].get(k) for k in hs_f} if r.get("hs") else None,
                                "raw_key": raw_key(r), "known": raw_key(r) in raw_of,
                                "opt_ids": o, "opt_len": l, "cats": ca,
                                "nums": [float(np.float32(x)) for x in nu], "embedding": [float(x) for x in e],
                                "cluster": c, "anchor": an, "family": cl_name(c, an)[0],
                                "versions": cl_name(c, an)[1]}) + "\n")

    files = ["fingerprints.tsv", "search.tsv", "anchors.tsv", "clusters.tsv", "encoder.bin", "encoder.yaml",
             "test_vectors.jsonl"]
    info = {"created": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "feature_version": FEATURE_VERSION, "features": FS, "opt_vocab": meta["opt_vocab"],
            "model": a.model, "model_sha256": sha256(os.path.join(a.model, "encoder.pt")),
            "reference": a.reference, "reference_sample": a.reference_sample, "labeled": a.test, "tiers": a.tiers,
            "seed": a.seed, "epsilon": float(space.eps), "purity": a.purity, "scale": a.main_scale,
            "clusters": int(n_cl), "named_clusters": int(named.sum()), "member_tuples": int(len(mk)),
            "search_rows": int(keep.sum()), "fingerprints": len(raw_of), "pruning_check": checks,
            "anchors": len(anchors), "anchors_enabled": a.anchors,
            "files": {fn: {"bytes": os.path.getsize(os.path.join(a.out, fn)),
                           "sha256": sha256(os.path.join(a.out, fn))} for fn in files}}
    with open(os.path.join(a.out, "meta.json"), "w", newline="\n") as f:
        json.dump(info, f, indent=1)
    log(json.dumps({k: info[k] for k in ("clusters", "named_clusters", "member_tuples", "search_rows", "fingerprints",
                                          "anchors")}))
    for fn, v in info["files"].items():
        log(f"  {fn:20} {v['bytes']:>10,} bytes")


if __name__ == "__main__":
    main()
