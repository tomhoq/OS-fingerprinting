#!/usr/bin/env python3
"""
How often the deployed method's Strong and Weak answers are right (post-freeze, 2026-11-20; thesis lessons E33).

Telltale's tcpcluster method answers Strong when the connection's exact A1+A2+B tuple is in the fingerprint set
(seen in reference or labeled traffic) and Weak when the tuple is unseen and the encoder names it (nearest named
cluster member, then anchor). This script replays that rule under a host holdout, the setting of the evaluation:
for each held-out host, the fingerprint set is the reference tuples plus the OTHER labeled hosts' tuples, clusters
are named by the other hosts, and anchors come from the other hosts' tuples in no named cluster (SPEC 9.4.8).

Scenarios: "none" (every real connection of the host) and the path group of distort.py (TTL hops, MSS clamping,
IP ID rewriting; --per-host sampled connections per host and scenario), the changes a real network makes.

Per connection: confidence (strong = fingerprint hit with a name; weak = unseen, named by a cluster or anchor;
none = no name), then family right/wrong and, for hosts with a version label, version right (the label is the name
or in its set; split into exact = a single version equal to the label, in set = a set containing it), no version
(mixed or unnamed at version level) or wrong. set size = mean number of versions in the named version answer.

  python scripts/confidence_eval.py --model models/v4_nomult --test data/test/merged/labeled.jsonl \
      --reference data/reference/mawi-2017/records/mawi_20170703.jsonl data/train/mawi/records/mawi_day1_isn.jsonl \
                  data/test/honeypot/records/hp-20260928-23.jsonl --out results/final/confidence_AC
"""
import argparse
import json
import os
import random
import sys
from collections import Counter, defaultdict

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import distort as dist  # noqa: E402
import evaluate as ev  # noqa: E402
from extract_connections import RetransFilter  # noqa: E402
from train_encoder import MASK_CONFIGS, embed_records, load_jsonl  # noqa: E402

FS = "A1+A2+B"
DPREFIX = "D|"
NAMED_FAMS = ("linux", "windows", "macos", "scanner")


def version_right(name, label):
    if name == label:
        return True
    s = ev.version_set(name)
    return bool(s and label in s)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--reference", nargs="+", required=True)
    ap.add_argument("--reference-sample", type=int, default=300000)
    ap.add_argument("--max-fit", type=int, default=100000)
    ap.add_argument("--tiers", nargs="+", default=["A", "C"])
    ap.add_argument("--per-host", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", required=True)
    ap.add_argument("--in-sample", action="store_true",
                    help="do not hold the host out: name clusters, anchors and the fingerprint set from all labeled "
                         "hosts, as the Telltale export does (SPEC 9.4.8)")
    a = ap.parse_args()
    # settings of the final configuration (evaluate.py defaults, SPEC 9.4.8)
    a.min_cluster_size, a.min_samples, a.epsilon, a.epsilon_pct, a.epsilon_sample = 15, 5, "auto", 95, 3000
    a.max_repeat, a.max_block, a.purity, a.main_scale = 25, 4000, 0.9, 1.0
    a.ref_min_dst, a.ref_min_sources, a.ref_min_labeled = 100, 3, 0.5

    model, meta, _ = ev.load_model(a.model, a.test)
    rfl = RetransFilter()
    recs = [r for r in load_jsonl(a.test) if r.get("label") and r.get("host") and rfl.keep(r)
            and r.get("tier", "A") in a.tiers]
    host_label = {r["host"]: r["label"] for r in recs}
    hosts = sorted(host_label)
    fam_of = {h: l.split("/")[0] for h, l in host_label.items()}
    ref, _ = ev.sample_reference(a.reference, a.reference_sample, a.seed, set(host_label), a.ref_min_dst)

    rng = random.Random(a.seed)
    by_host = defaultdict(list)
    for r in recs:
        by_host[r["host"]].append(r)
    sample = {h: rng.sample(v, min(a.per_host, len(v))) for h, v in by_host.items()}
    scen = [s for s in dist.scenarios() if s[1] == "path"]
    drecs, dmeta = [], {}
    ctx = {"templates": dist.templates(recs)}
    for name, group, strength, fams, fn in scen:
        for h in hosts:
            if fams is not None and fam_of[h] not in fams:
                continue
            g = f"{DPREFIX}{name}|{h}"
            for r in sample[h]:
                d = dist.apply(r, fn, rng, ctx)
                if d is not None:
                    d["host"] = g
                    drecs.append(d)
            dmeta[g] = (name, h)
    print(f"{len(drecs):,} path-changed connections", flush=True)

    table = ev.Table(recs + ref + drecs, FS)
    E = embed_records(model, table.reps, *MASK_CONFIGS[FS])
    lab = np.array([h in host_label for h in table.row_host])
    isd = np.array([h.startswith(DPREFIX) for h in table.row_host])
    ref_kc = Counter()
    for k, n in zip(table.row_key[~lab & ~isd], table.row_count[~lab & ~isd]):
        ref_kc[int(k)] += int(n)
    ref_keys = np.array(sorted(ref_kc), dtype=np.int64)
    ref_counts = np.array([ref_kc[k] for k in ref_keys], dtype=np.int64)
    lrows = [(int(k), h, int(n)) for k, h, n in zip(table.row_key[lab], table.row_host[lab], table.row_count[lab])]
    groups = defaultdict(list)                                   # (scenario, host) -> [(key, n)]
    for k, h, n in lrows:
        groups[("none", h)].append((k, n))
    for k, h, n in zip(table.row_key[isd], table.row_host[isd], table.row_count[isd]):
        groups[dmeta[h]].append((int(k), int(n)))
    all_keys = np.array(sorted({k for v in groups.values() for k, _ in v}), dtype=np.int64)

    space = ev.EncoderSpace(E, a)
    space.eps, _ = ev.auto_epsilon(space, model, table, ref_keys, a, meta["augment"])
    ref_cluster, core, n_cl = ev.fit_clusters(space, ref_keys, ref_counts, a, np.random.default_rng(a.seed))
    kcl = ev.assign(space, all_keys, ref_cluster, core, [a.main_scale])[0][a.main_scale]
    members = defaultdict(list)
    for k, c in ref_cluster.items():
        members[c].append(k)
    ref_info = ev.reference_names({c: members.get(c, []) for c in range(n_cl)}, table, a.purity,
                                  a.ref_min_sources, a.ref_min_labeled)
    print(f"epsilon {space.eps:.4f}, {n_cl} clusters", flush=True)
    ref_seen = {int(k) for k in ref_keys}

    rows = Counter()            # (scenario kind, confidence, via, family outcome, version outcome) -> connections
    vsize, vnamed = Counter(), Counter()   # (kind, confidence) -> connection-weighted set size, named connections
    vfam = Counter()                       # (kind, confidence, true family, version outcome) -> connections
    per_host = []
    for h in hosts:
        out_ = (lambda hh: True) if a.in_sample else (lambda hh: hh != h)
        train = [(k, host_label[hh], n) for k, hh, n in lrows if out_(hh)]
        names, _ = ev.name_clusters(kcl, n_cl, train, a.purity)
        names = ev.apply_reference_names(names, ref_info)
        seen = set(ref_seen) | {k for k, hh, _ in lrows if out_(hh)}

        def cname(k, lv):
            c = kcl.get(k, -1) if isinstance(kcl, dict) else kcl[k]
            return names[lv][c] if c >= 0 else ev.NOVEL

        def named(n):
            return n not in (ev.NOVEL, ev.UNNAMED, ev.MIXED)
        # anchors from the other hosts' tuples in no named cluster
        alab = {lv: defaultdict(Counter) for lv in ev.LEVELS}
        for k, hh, n in lrows:
            if out_(hh) and not named(cname(k, "family")):
                alab["family"][k][fam_of[hh]] += n
                if ev.has_version(host_label[hh]):
                    alab["version"][k][host_label[hh]] += n
        afam = {k: ev.name_from_counts(c, a.purity, "family") for k, c in alab["family"].items()}
        aver = {k: ev.name_from_counts(c, a.purity, "version") for k, c in alab["version"].items()}
        akeys = np.array([k for k, f in afam.items() if named(f)], dtype=np.int64)
        hkeys = sorted({k for (s, hh), v in groups.items() if hh == h for k, _ in v if not named(cname(k, "family"))})
        anchor = {}
        if len(akeys) and hkeys:
            idx, d = space.nearest(np.array(hkeys, dtype=np.int64), akeys)
            anchor = {k: int(akeys[i]) for k, i, dd in zip(hkeys, idx, d) if dd <= space.eps}

        lab_h, fam_h, hv = host_label[h], fam_of[h], ev.has_version(host_label[h])
        hc = Counter()
        for (s, hh), v in groups.items():
            if hh != h:
                continue
            kind = "real" if s == "none" else "path"
            for k, n in v:
                f, ver, via = cname(k, "family"), cname(k, "version"), "cluster"
                if not named(f) and k in anchor:
                    f, ver, via = afam[anchor[k]], aver.get(anchor[k], ev.UNNAMED), "anchor"
                if not named(f):
                    conf, via = "none", "-"
                else:
                    conf = "strong" if k in seen else "weak"
                fo = "-" if conf == "none" else "right" if f == fam_h else "wrong"
                vo = "-" if conf == "none" or not hv else \
                    ("exact" if ver == lab_h else "in set") if version_right(ver, lab_h) else \
                    "no version" if not named(ver) else "wrong"
                if vo != "-":
                    vfam[(kind, conf, fam_h, vo)] += n
                if vo != "-" and named(ver):
                    vsize[(kind, conf)] += n * len(ev.version_set(ver) or [ver])
                    vnamed[(kind, conf)] += n
                rows[(kind, conf, via, fo, vo)] += n
                hc[(kind, conf, fo)] += n
        per_host.append({"host": h, "label": lab_h, **{"|".join(k): v for k, v in hc.items()}})

    # ---- summary
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "outcomes.json"), "w") as f:
        json.dump({"rows": [{"scenarios": k[0], "confidence": k[1], "via": k[2], "family": k[3], "version": k[4],
                             "connections": n} for k, n in sorted(rows.items())],
                   "per_host": per_host, "epsilon": space.eps, "clusters": n_cl, "args": vars(a)}, f, indent=1)
    L = [f"Strong vs Weak, {'IN-SAMPLE (no holdout)' if a.in_sample else 'host holdout'}, encoder {FS} (epsilon {space.eps:.4f}, {n_cl} clusters), tiers {' '.join(a.tiers)}",
         "strong = exact tuple seen (reference or other labeled hosts) and named; weak = unseen, named by encoder",
         "(cluster or anchor); none = no name. Family share right among answered; version among hosts with versions.", ""]
    for kind in ("real", "path"):
        tot = sum(n for k, n in rows.items() if k[0] == kind)
        L.append(f"{'real connections' if kind == 'real' else 'path-changed copies (distort.py path group)'}: "
                 f"{tot:,} connections")
        L.append(f"  {'confidence':16} {'share':>6} {'family right':>12} {'ver exact':>9} {'ver in set':>10} "
                 f"{'ver right':>9} {'no version':>10} {'ver wrong':>9} {'set size':>8}")
        for conf, vias in (("strong", None), ("weak", None), ("weak", "cluster"), ("weak", "anchor"), ("none", None)):
            sel = {k: n for k, n in rows.items() if k[0] == kind and k[1] == conf and (vias is None or k[2] == vias)}
            n = sum(sel.values())
            lab_ = conf if vias is None else f"  weak via {vias}"
            if not n:
                L.append(f"  {lab_:16} {0:6.3f}")
                continue
            fr = sum(v for k, v in sel.items() if k[3] == "right") / n
            nv = sum(v for k, v in sel.items() if k[4] != "-")
            vr = [sum(v for k, v in sel.items() if k[4] == o) / nv if nv else float("nan")
                  for o in ("exact", "in set", "no version", "wrong")]
            vn = sum(vnamed[(kind, c)] for c in [conf])
            ss = sum(vsize[(kind, c)] for c in [conf]) / vn if vn and vias is None else float("nan")
            if conf == "none":
                L.append(f"  {lab_:16} {n / tot:6.3f}")
            else:
                L.append(f"  {lab_:16} {n / tot:6.3f} {fr:12.4f} {vr[0]:9.3f} {vr[1]:10.3f} {vr[0] + vr[1]:9.3f} "
                         f"{vr[2]:10.3f} {vr[3]:9.3f} {ss:8.2f}")
        L.append(f"  version by true family (strong + weak):  {'conns':>8} {'exact':>6} {'in set':>7} {'right':>6} "
                 f"{'none':>6} {'wrong':>6}")
        for fam in sorted({k[2] for k in vfam if k[0] == kind}):
            cnt = Counter()
            for k, v in vfam.items():
                if k[0] == kind and k[2] == fam:
                    cnt[k[3]] += v
            nf = sum(cnt.values())
            L.append(f"    {fam:38} {nf:8,} {cnt['exact'] / nf:6.3f} {cnt['in set'] / nf:7.3f} "
                     f"{(cnt['exact'] + cnt['in set']) / nf:6.3f} {cnt['no version'] / nf:6.3f} "
                     f"{cnt['wrong'] / nf:6.3f}")
        L.append("")
    text = "\n".join(L)
    open(os.path.join(a.out, "summary.txt"), "w").write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
