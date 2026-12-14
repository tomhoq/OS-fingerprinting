#!/usr/bin/env python3
"""
Random per-connection split (post-freeze, 2026-11-13; SPEC 9.4.7): the protocol most of the literature uses
(e.g. 10-fold cross-validation over sessions), next to the host holdout of evaluate.py. Every labeled connection is put
in one of K folds at random, so a held-out connection's host - and usually its exact tuple - is also in training.

Same record selection, reference, clustering, naming and scoring as evaluate.py (functions reused, settings identical):
  * reference clusters are built once from unlabeled traffic (no labels involved);
  * per fold, clusters / keys are named by the training connections only; test connections are scored with
    evaluate.host_record (per host, summed over folds) and evaluate.aggregate;
  * methods: exact (JA4T), coarse K2 (options / TTL bucket / DF), Gower and encoder (A1+A2+B), random forest (A1+A2+B).
Version level also reports "single guess": the chance of being right when picking one version from the answer set.

  python scripts/random_split.py --model models/v4_nomult --test data/test/merged/labeled.jsonl --tiers A C \
      --reference R17 R26 HP --out results/final/random_split
"""
import argparse
import csv
import json
import os
import sys
from collections import Counter, defaultdict

import numpy as np
from sklearn.ensemble import RandomForestClassifier

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from train_encoder import MASK_CONFIGS, embed_records  # noqa: E402

FS = "A1+A2+B"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--reference", nargs="+", required=True)
    ap.add_argument("--tiers", nargs="+", default=["A", "C"])
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--reference-sample", type=int, default=300000)
    ap.add_argument("--max-fit", type=int, default=100000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    # clustering and naming settings identical to evaluate.py's defaults
    a.min_cluster_size, a.min_samples, a.epsilon, a.epsilon_pct, a.epsilon_sample = 15, 5, "auto", 95, 3000
    a.max_repeat, a.max_block, a.purity, a.main_scale = 25, 4000, 0.9, 1.0
    a.ref_min_dst, a.ref_min_sources, a.ref_min_labeled = 100, 3, 0.5

    model, meta, _ = ev.load_model(a.model, a.test)
    rfl = ev.RetransFilter()
    recs = [r for r in ev.load_jsonl(a.test) if r.get("label") and r.get("host") and rfl.keep(r)
            and r.get("tier", "A") in a.tiers]
    host_label = {r["host"]: r["label"] for r in recs}
    host_ds = {r["host"]: ev.dataset_group(r.get("dataset")) for r in recs}
    ref, _ = ev.sample_reference(a.reference, a.reference_sample, a.seed, set(host_label), a.ref_min_dst)
    table = ev.Table(recs + ref, FS)
    lab = np.array([h in host_label for h in table.row_host])
    ref_kc = Counter()
    for k, n in zip(table.row_key[~lab], table.row_count[~lab]):
        ref_kc[int(k)] += int(n)
    ref_keys = np.array(sorted(ref_kc), dtype=np.int64)
    ref_counts = np.array([ref_kc[k] for k in ref_keys], dtype=np.int64)
    lrows = [(int(k), h, int(n)) for k, h, n in zip(table.row_key[lab], table.row_host[lab], table.row_count[lab])]
    all_keys = np.array(sorted({k for k, _, _ in lrows}), dtype=np.int64)

    # random per-connection folds: each (key, host) row's connections are spread over the folds (multinomial)
    rng = np.random.default_rng(a.seed)
    split = [rng.multinomial(n, [1 / a.folds] * a.folds) for _, _, n in lrows]
    fold_rows = [([(k, h, n - s[f]) for (k, h, n), s in zip(lrows, split) if n - s[f] > 0],
                  [(k, h, s[f]) for (k, h, _), s in zip(lrows, split) if s[f] > 0]) for f in range(a.folds)]

    preds = defaultdict(lambda: defaultdict(list))     # (method, level) -> host -> [(pred, n)]

    def train_labels(train, lv):
        return {ev.level_label(host_label[h], lv) for _, h, _ in train if lv == "family" or ev.has_version(host_label[h])}

    # cluster methods: reference clusters once, named per fold
    E = embed_records(model, table.reps, *MASK_CONFIGS[FS])
    for m in ("encoder", "gower"):
        space = ev.EncoderSpace(E, a) if m == "encoder" else ev.GowerSpace(table, a)
        if m == "gower":
            space.set_range(ref_keys)
        space.eps, _ = ev.auto_epsilon(space, model, table, ref_keys, a, meta["augment"])
        ref_cluster, core, n_cl = ev.fit_clusters(space, ref_keys, ref_counts, a, np.random.default_rng(a.seed))
        kcl = ev.assign(space, all_keys, ref_cluster, core, [a.main_scale])[0][a.main_scale]
        members = defaultdict(list)
        for k, c in ref_cluster.items():
            members[c].append(k)
        ref_info = ev.reference_names({c: members.get(c, []) for c in range(n_cl)}, table, a.purity,
                                      a.ref_min_sources, a.ref_min_labeled)
        for train, test in fold_rows:
            names, _ = ev.name_clusters(kcl, n_cl, [(k, host_label[h], n) for k, h, n in train], a.purity)
            names = ev.apply_reference_names(names, ref_info)
            for k, h, n in test:
                for lv in ev.LEVELS:
                    preds[(m, lv)][h].append((names[lv][kcl[k]] if kcl[k] >= 0 else ev.NOVEL, n))
        print(f"{m}: epsilon {space.eps:.4f}, {n_cl} clusters", flush=True)

    # exact JA4T and coarse K2: a key unseen in the reference is novel; named by the training connections
    for m, keyf in (("exact", lambda k: ev.ja4t(table.reps[k])), ("coarse K2", lambda k: ev.k2_key(table.reps[k]))):
        ref_set = {keyf(int(k)) for k in ref_keys}
        for train, test in fold_rows:
            comp = {lv: defaultdict(Counter) for lv in ev.LEVELS}
            for k, h, n in train:
                for lv in ev.LEVELS:
                    if lv == "family" or ev.has_version(host_label[h]):
                        comp[lv][keyf(k)][ev.level_label(host_label[h], lv)] += n
            for k, h, n in test:
                s = keyf(k)
                for lv in ev.LEVELS:
                    p = ev.NOVEL if s not in ref_set else (
                        ev.name_from_counts(comp[lv][s], a.purity, lv) if comp[lv].get(s) else ev.UNNAMED)
                    preds[(m, lv)][h].append((p, n))
        print(f"{m} done", flush=True)

    # random forest (as evaluate.py: A1+A2+B, 200 trees, each training host weighs the same)
    X = np.array([list(f[0]) + [f[1]] + list(f[2]) + list(f[3]) for f in table.feats], dtype=np.float32)
    for train, test in fold_rows:
        for lv in ev.LEVELS:
            tr = [(k, h, n) for k, h, n in train if lv == "family" or ev.has_version(host_label[h])]
            tot = Counter()
            for _, h, n in tr:
                tot[h] += n
            rf = RandomForestClassifier(n_estimators=200, random_state=a.seed, n_jobs=-1)
            rf.fit(X[[k for k, _, _ in tr]], [ev.level_label(host_label[h], lv) for _, h, _ in tr],
                   sample_weight=[n / tot[h] for _, h, n in tr])
            te = [(k, h, n) for k, h, n in test if lv == "family" or ev.has_version(host_label[h])]
            if te:
                for p, (_, h, n) in zip(rf.predict(X[[k for k, _, _ in te]]), te):
                    preds[("rf", lv)][h].append((p, n))
    print("rf done", flush=True)

    # score
    os.makedirs(a.out, exist_ok=True)
    seen_lab = {lv: train_labels(lrows, lv) for lv in ev.LEVELS}
    rows, lines = [], [f"Random per-connection split, {a.folds} folds (seed {a.seed}): {sum(n for *_, n in lrows)} labeled "
                       f"connections, {len(host_label)} hosts, tiers {' '.join(a.tiers)}; reference {len(ref)} connections",
                       "Per connection; version: right = the answer (a set) contains the true version; single = 1/set size "
                       "when right; set = mean versions per answer", ""]
    for (m, lv), per_host in sorted(preds.items(), key=lambda x: (x[0][1], x[0][0])):
        recs_h = []
        for h, pl in per_host.items():
            if lv == "version" and not ev.has_version(host_label[h]):
                continue
            n = sum(c for _, c in pl)
            recs_h.append(ev.host_record(m, FS if m in ("encoder", "gower", "rf") else m, lv, None, h, host_label[h],
                                         ev.level_label(host_label[h], lv) in seen_lab[lv], n, None, pl))
            single = sum(c / len(ev.version_set(p) or [p]) for p, c in pl
                         if p not in (ev.NOVEL, ev.UNNAMED, ev.MIXED) and
                         (p == ev.level_label(host_label[h], lv) or ev.level_label(host_label[h], lv) in (ev.version_set(p) or ())))
            recs_h[-1]["single"] = single
        for sub, f in (("CIC", lambda r: host_ds[r["host"]] == ev.VALIDATION_GROUP),
                       ("test", lambda r: host_ds[r["host"]] != ev.VALIDATION_GROUP), ("all", lambda r: True)):
            rs = [r for r in recs_h if f(r)]
            if not rs:
                continue
            c = ev.aggregate(rs)["conn"]
            n = sum(r["n"] for r in rs)
            asg = sum(r["assigned"] for r in rs)
            row = {"level": lv, "method": m, "hosts": sub, "connections": n, "named": asg / n,
                   "right_among_named": c["accuracy"], "right_of_all": sum(r["correct"] for r in rs) / n,
                   "single_guess_of_named": sum(r["single"] for r in rs) / asg if asg else None,
                   "mean_set_size": c.get("mean_set_size")}
            rows.append(row)
        for r in recs_h:
            r["dataset"] = host_ds[r["host"]]
        with open(os.path.join(a.out, f"hosts_{m.replace(' ', '_')}_{lv}.csv"), "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(recs_h[0]))
            w.writeheader()
            w.writerows(recs_h)
    fmt = lambda x: f"{x:.3f}" if isinstance(x, float) else "  -  "  # noqa: E731
    lines.append(f"{'level':8} {'method':10} {'hosts':5} {'named':>6} {'right/named':>11} {'right/all':>9} {'single':>6} {'set':>5}")
    for r in rows:
        lines.append(f"{r['level']:8} {r['method']:10} {r['hosts']:5} {fmt(r['named']):>6} {fmt(r['right_among_named']):>11} "
                     f"{fmt(r['right_of_all']):>9} {fmt(r['single_guess_of_named']):>6} {fmt(r['mean_set_size']):>5}")
    text = "\n".join(lines)
    open(os.path.join(a.out, "summary.txt"), "w").write(text + "\n")
    json.dump({"args": vars(a), "rows": rows}, open(os.path.join(a.out, "summary.json"), "w"), indent=1, default=str)
    print(text)


if __name__ == "__main__":
    main()
