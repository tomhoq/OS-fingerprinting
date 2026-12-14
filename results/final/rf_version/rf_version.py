"""
Random forest at version level with a reject option (read-only analysis; same features, weights and folds as
evaluate.py's rf: A1+A2+B, 200 trees, per-host weight 1, tiers A C, retransmission filter).

  host holdout    : one host out; scored on hosts whose version has another host (seen version)
  version holdout : every host of the version out (unseen version: any version answer is wrong)
Reject: answer 'unknown' when the top class probability < t. t = 0 is the plain classifier (evaluate.py).
"""
import json
import os
import sys
from collections import Counter, defaultdict

import numpy as np
from sklearn.ensemble import RandomForestClassifier

sys.path.insert(0, os.path.join(os.getcwd(), "scripts"))
import evaluate as ev  # noqa: E402

T = [0.0, 0.5, 0.6, 0.8, 0.95]
rf_filter = ev.RetransFilter()
recs = [r for r in ev.load_jsonl("data/test/merged/labeled.jsonl") if r.get("label") and r.get("host")
        and rf_filter.keep(r) and r.get("tier", "A") in ("A", "C")]
host_label = {r["host"]: r["label"] for r in recs}
host_ds = {r["host"]: ev.dataset_group(r.get("dataset")) for r in recs}
table = ev.Table(recs, "A1+A2+B")
X = np.array([list(f[0]) + [f[1]] + list(f[2]) + list(f[3]) for f in table.feats], dtype=np.float32)
lrows = [(int(k), h, int(n)) for k, h, n in zip(table.row_key, table.row_host, table.row_count)]
vhosts = defaultdict(set)
for h, l in host_label.items():
    if ev.has_version(l):
        vhosts[l].add(h)
out = []
for holdout in ("host", "version"):
    group = {h: (h if holdout == "host" else host_label[h]) for h in host_label}
    for h in sorted(host_label):
        lab = host_label[h]
        if not ev.has_version(lab):
            continue
        seen = len(vhosts[lab]) >= 2
        if holdout == "host" and not seen:
            continue
        if holdout == "version" and group[h] in {o["group"] for o in out if o["holdout"] == "version"}:
            pass
        tr = [(k, hh, n) for k, hh, n in lrows if group[hh] != group[h] and ev.has_version(host_label[hh])]
        tot = Counter()
        for _, hh, n in tr:
            tot[hh] += n
        rf = RandomForestClassifier(n_estimators=200, random_state=0, n_jobs=-1)
        rf.fit(X[[k for k, _, _ in tr]], [host_label[hh] for _, hh, _ in tr], sample_weight=[n / tot[hh] for _, hh, n in tr])
        test = [(k, n) for k, hh, n in lrows if hh == h]
        P = rf.predict_proba(X[[k for k, _ in test]])
        top, pmax = rf.classes_[P.argmax(1)], P.max(1)
        res = {"holdout": holdout, "group": group[h], "host": h, "label": lab, "dataset": host_ds[h],
               "n": sum(n for _, n in test)}
        for t in T:
            ans = [(p, n) for p, q, (_, n) in zip(top, pmax, test) if q >= t]
            res[f"answered@{t}"] = sum(n for _, n in ans)
            res[f"right@{t}"] = sum(n for p, n in ans if p == lab)
        res["top_predictions"] = Counter({p: 0 for p in []})
        c = Counter()
        for p, (_, n) in zip(top, test):
            c[p] += n
        res["top_predictions"] = dict(c.most_common(3))
        res["mean_pmax"] = float(np.average(pmax, weights=[n for _, n in test]))
        out.append(res)
        print(holdout, h, lab, res["top_predictions"], f"pmax {res['mean_pmax']:.2f}", flush=True)
json.dump(out, open(sys.argv[1], "w"), indent=1)
