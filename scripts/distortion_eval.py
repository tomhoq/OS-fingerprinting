#!/usr/bin/env python3
"""
Distortion and spoofing experiment (SPEC 9.5 #3, #5). Same protocol as evaluate.py:
reference clusters built once from unlabeled traffic, named per fold by the 11
training hosts with their ORIGINAL traffic; only the held-out host's connections
are distorted (scenarios in distort.py). Every method sees the same distorted
records; p0f gets them as rebuilt SYN packets through Telltale's f0p (p0f.fp).

  python scripts/distortion_eval.py --model models/v2_nosport \
        --test data/test/cic-ids2017/records/cic_monday.jsonl \
        --reference data/reference/mawi-2017/records/mawi_20170703.jsonl \
                    data/test/honeypot/records/hp-20260928-23.jsonl \
        --reference-sample 300000 --max-fit 100000 --out results/distortion_v2_ref2017

Outcome of a distorted connection, family level:
  correct   the host's true family (for the unseen Mac: novel or unnamed)
  fooled    another label (target = the imitated family in spoof scenarios)
  flagged   novel or unnamed (for seen hosts)
  mixed     a mixed cluster
Outputs: outcomes.csv (per scenario, method, feature set, host), summary.txt, run.json.

Post-freeze additions (2026-11-06; SPEC 9.4.6), all on the A1+A2+B table so every method sees the same tuple:
  --groups none     an undistorted scenario: the flag rate on normal traffic (the cost of each check)
  --tiers / --retrans-filter   the same record selection as evaluate.py's final runs
  methods coarse    family from the coarse key K2 (options, TTL bucket, DF; SPEC 9.4.4), no consistency check
          rules     rule_ttl: K2 family, flagged when the handshake ACK's TTL differs from the SYN's (B ttl_change);
                    rule_lookup: K2 family, flagged when the exact A1+A2+B tuple was never seen (training hosts or
                    reference): an embedding-free consistency check on the same features
          k2enc     k2+encoder: K2 family, flagged when the encoder (A1+A2+B) does not name the same family
                    (+ k2+enc_strict: only when it names another family; k2+enc_lookup: only if the tuple is also unseen)
                    (+ k2+enc_anchor: k2+enc_lookup, with training hosts' unclustered tuples as anchors within epsilon)
"""
import argparse
import csv
import datetime
import json
import os
import random
import subprocess
import sys
from collections import Counter, defaultdict

import dpkt
import numpy as np
from sklearn.ensemble import RandomForestClassifier

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import distort as dist  # noqa: E402
import evaluate as ev  # noqa: E402
from baseline_p0f import p0f_family, parse_telltale  # noqa: E402
from extract_connections import RetransFilter  # noqa: E402
from train_encoder import MASK_CONFIGS, NUM_INDEX, embed_records, load_jsonl  # noqa: E402

DPREFIX = "D|"


def outcome(pred, true_fam, seen, target):
    fam = ev.level_label(pred, "family") if pred not in (ev.NOVEL, ev.UNNAMED, ev.MIXED) else pred
    if pred in (ev.NOVEL, ev.UNNAMED):
        return "correct" if not seen else "flagged"
    if pred == ev.MIXED:
        return "mixed"
    if fam == true_fam:
        return "correct"
    return "target" if target and fam == target else "fooled"


def run_p0f(drecs, args):
    """Rebuild every distorted record as a SYN from a unique address, run Telltale's f0p, return verdicts."""
    os.makedirs(args.out, exist_ok=True)
    pcap = os.path.join(args.out, "p0f_distorted_syns.pcap")
    addr, where, count = {}, {}, Counter()
    with open(pcap, "wb") as f:
        w = dpkt.pcap.Writer(f, snaplen=262144, linktype=dpkt.pcap.DLT_EN10MB)
        for i, r in enumerate(drecs):
            if ":" in (r.get("dst") or ""):                    # syn_packet writes IPv4 only: IPv6 SYNs get no verdict
                continue
            g = r["host"]
            if g not in addr:
                n = len(addr) + 1
                addr[g] = f"10.{n // 65536 % 256}.{n // 256 % 256}.{n % 256}"
            sport = 1024 + count[g] % 60000                    # unique port per copy (as baseline_p0f --rebuild)
            count[g] += 1
            w.writepkt(dist.syn_packet(r, addr[g], sport), ts=1_000_000 + i * 0.001)
            where[id(r)] = (addr[g], sport)
    out = os.path.join(args.out, "p0f_distorted.txt")
    with open(out, "w") as fo, open(out + ".log", "w") as fe:
        subprocess.run([args.telltale, "--config", "config/pipeline.yaml", "replay", "--path", os.path.abspath(pcap),
                        "--format", "text", "--output", "per-session"], cwd=args.telltale_dir, stdout=fo, stderr=fe,
                       check=True)
    verdict = parse_telltale(out)
    return {id(r): verdict.get(where[id(r)]) if id(r) in where else None for r in drecs}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--reference", nargs="+", required=True)
    ap.add_argument("--reference-sample", type=int, default=100000)
    ap.add_argument("--max-fit", type=int, default=60000)
    ap.add_argument("--out", required=True)
    ap.add_argument("--per-host", type=int, default=2000, help="held-out connections sampled per host and scenario")
    ap.add_argument("--groups", nargs="+", default=["path", "tuning", "spoof"])
    ap.add_argument("--features", nargs="+", choices=list(MASK_CONFIGS))
    ap.add_argument("--methods", nargs="+", default=["exact", "gower", "encoder", "rf", "p0f"])
    ap.add_argument("--telltale", default=os.path.expanduser("~/Documents/telltale/target/debug/telltale-pf.exe"))
    ap.add_argument("--telltale-dir", default=os.path.expanduser("~/Documents/telltale"))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--tiers", nargs="+", help="keep only these label tiers, e.g. A C (as evaluate.py)")
    ap.add_argument("--retrans-filter", action="store_true", help="drop late retransmissions (as evaluate.py)")
    a = ap.parse_args()
    # clustering settings identical to evaluate.py defaults
    a.min_cluster_size, a.min_samples, a.epsilon, a.epsilon_pct, a.epsilon_sample = 15, 5, "auto", 95, 3000
    a.max_repeat, a.max_block, a.purity, a.main_scale = 25, 4000, 0.9, 1.0
    a.ref_min_dst, a.ref_min_sources, a.ref_min_labeled, a.hint_max = 100, 3, 0.5, 0.9

    model, meta, allowed = ev.load_model(a.model, a.test)
    fsets = a.features or allowed
    rfl = RetransFilter() if a.retrans_filter else None
    recs = [r for r in load_jsonl(a.test) if r.get("label") and r.get("host")
            and (rfl is None or rfl.keep(r)) and (not a.tiers or r.get("tier", "A") in a.tiers)]
    host_label = {r["host"]: r["label"] for r in recs}
    hosts = sorted(host_label)
    fam_of = {h: l.split("/")[0] for h, l in host_label.items()}
    ref, ref_stats = ev.sample_reference(a.reference, a.reference_sample, a.seed, set(host_label), a.ref_min_dst)

    rng = random.Random(a.seed)
    by_host = defaultdict(list)
    for r in recs:
        by_host[r["host"]].append(r)
    sample = {h: rng.sample(v, min(a.per_host, len(v))) for h, v in by_host.items()}
    tmpl = dist.templates(recs)
    ctx = {"templates": tmpl}
    scen = ([("none", "none", None, None, lambda rec, rng, ctx: rec)] if "none" in a.groups else []) + \
        [s for s in dist.scenarios() if s[1] in a.groups]
    drecs, dmeta = [], {}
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
            dmeta[g] = (name, group, strength, h)
    print(f"{len(drecs):,} distorted connections in {len(dmeta)} (scenario, host) groups; "
          f"templates: { {f: t['from_host'] for f, t in tmpl.items()} }", flush=True)

    rows = []                                                   # one per (scenario, method, fs, host)

    def record(method, fs, g, preds, hints=None):
        name, group, strength, h = dmeta[g]
        target = strength if group == "spoof" else None
        seen = any(fam_of[x] == fam_of[h] for x in hosts if x != h)
        c = Counter()
        for p, n in preds:
            c[outcome(p, fam_of[h], seen, target)] += n
        hc = Counter()
        for hf, n in (hints or []):                          # closest-known-OS hints for flagged connections
            hc["hint_true" if hf == fam_of[h] else "hint_target" if target and hf == target
               else "hint_other" if hf else "hint_none"] += n
        rows.append({"scenario": name, "group": group, "strength": strength, "method": method, "features": fs,
                     "host": h, "family": fam_of[h], "seen": seen, "n": sum(c.values()),
                     **{k: c.get(k, 0) for k in ("correct", "fooled", "target", "flagged", "mixed")},
                     **{k: hc.get(k, 0) for k in ("hint_true", "hint_target", "hint_other", "hint_none")}})

    groups_of = defaultdict(list)                               # held-out host -> its distorted groups
    for g, (_, _, _, h) in dmeta.items():
        groups_of[h].append(g)

    if "p0f" in a.methods:
        v = run_p0f(drecs, a)
        per = defaultdict(Counter)
        for r in drecs:
            o = v[id(r)]
            per[r["host"]][p0f_family(o) if o else ev.NOVEL] += 1
        for g, c in per.items():
            record("p0f", "p0f.fp", g, list(c.items()))
        print("p0f done", flush=True)

    host_label_all = dict(host_label)
    enc_names, enc_kcl, enc_anchor = {}, None, {}
    for fs in fsets:
        table = ev.Table(recs + ref + drecs, fs)
        E = embed_records(model, table.reps, *MASK_CONFIGS[fs])
        lab = np.array([h in host_label for h in table.row_host])
        isd = np.array([h.startswith(DPREFIX) for h in table.row_host])
        ref_kc = Counter()
        for k, n in zip(table.row_key[~lab & ~isd], table.row_count[~lab & ~isd]):
            ref_kc[int(k)] += int(n)
        ref_keys = np.array(sorted(ref_kc), dtype=np.int64)
        ref_counts = np.array([ref_kc[k] for k in ref_keys], dtype=np.int64)
        lrows = [(int(k), h, int(n)) for k, h, n in zip(table.row_key[lab], table.row_host[lab], table.row_count[lab])]
        drows = defaultdict(list)
        for k, h, n in zip(table.row_key[isd], table.row_host[isd], table.row_count[isd]):
            drows[h].append((int(k), int(n)))
        all_keys = np.array(sorted({k for k, _, _ in lrows} | {k for v in drows.values() for k, _ in v}), dtype=np.int64)
        np_rng = np.random.default_rng(a.seed)
        for m in ("encoder", "gower"):
            if m not in a.methods:
                continue
            space = ev.EncoderSpace(E, a) if m == "encoder" else ev.GowerSpace(table, a)
            if m == "gower":
                space.set_range(ref_keys)
            space.eps, _ = ev.auto_epsilon(space, model, table, ref_keys, a, meta["augment"])
            ref_cluster, core, n_cl = ev.fit_clusters(space, ref_keys, ref_counts, a, np_rng)
            kcl = ev.assign(space, all_keys, ref_cluster, core, [a.main_scale])[0][a.main_scale]
            members = defaultdict(list)
            for k, c in ref_cluster.items():
                members[c].append(k)
            ref_info = ev.reference_names({c: members.get(c, []) for c in range(n_cl)}, table, a.purity,
                                          a.ref_min_sources, a.ref_min_labeled)
            for h in hosts:
                train = [(k, host_label_all[hh], n) for k, hh, n in lrows if hh != h]
                names, _ = ev.name_clusters(kcl, n_cl, train, a.purity)
                names = ev.apply_reference_names(names, ref_info)
                if m == "encoder" and fs == "A1+A2+B":
                    enc_names[h] = names["family"]
                    # anchors (post-freeze, 2026-11-18): training hosts' tuples in no named cluster, each named by its
                    # own labels; consulted only when the reference clusters give no name, within epsilon
                    unnamed = lambda k: kcl[k] < 0 or names["family"][kcl[k]] in (ev.UNNAMED, ev.MIXED)  # noqa: E731
                    alab = defaultdict(Counter)
                    for k, hh, n in lrows:
                        if hh != h and unnamed(k):
                            alab[k][fam_of[hh]] += n
                    afam = {k: ev.name_from_counts(c, a.purity, "family") for k, c in alab.items()}
                    akeys = np.array([k for k, f in afam.items() if f in FAMS], dtype=np.int64)
                    qkeys = sorted({k for g in groups_of[h] for k, _ in drows[g] if unnamed(k)})
                    enc_anchor[h] = {}
                    if len(akeys) and qkeys:
                        idx, d = space.nearest(np.array(qkeys, dtype=np.int64), akeys)
                        enc_anchor[h] = {k: afam[int(akeys[i])] for k, i, dd in zip(qkeys, idx, d) if dd <= space.eps}
                for g in groups_of[h]:
                    flagged = [(k, n) for k, n in drows[g] if kcl[k] < 0 or names["family"][kcl[k]] == ev.UNNAMED]
                    near = ev.closest_known(space, [k for k, _ in flagged], ref_cluster, names, a.hint_max)
                    record(m, fs, g, [(names["family"][kcl[k]] if kcl[k] >= 0 else ev.NOVEL, n) for k, n in drows[g]],
                           [(near[k][0] if near[k] else None, n) for k, n in flagged])
            if m == "encoder" and fs == "A1+A2+B":
                enc_kcl = kcl
            print(f"[{fs}] {m}: epsilon {space.eps:.4f}, {n_cl} clusters", flush=True)
        if fs == "A1+A2+B" and {"coarse", "rules", "k2enc"} & set(a.methods):
            coarse_methods(a, table, ref_keys, lrows, drows, hosts, host_label_all, fam_of, groups_of, record,
                           enc_names, enc_kcl, enc_anchor)
        if "exact" in a.methods and fs == "A1":
            ref_strings = {ev.ja4t(table.reps[k]) for k in ref_keys}
            for h in hosts:
                comp = defaultdict(Counter)
                for k, hh, n in lrows:
                    if hh != h and ev.ja4t(table.reps[k]) in ref_strings:
                        comp[ev.ja4t(table.reps[k])][fam_of[hh]] += n
                for g in groups_of[h]:
                    preds = []
                    for k, n in drows[g]:
                        s = ev.ja4t(table.reps[k])
                        preds.append((ev.NOVEL if s not in ref_strings else
                                      ev.name_from_counts(comp[s], a.purity, "family") if comp.get(s) else ev.UNNAMED, n))
                    record("exact", fs, g, preds)
        if "rf" in a.methods and fs == "A1+A2+B":
            X = np.array([list(f[0]) + [f[1]] + list(f[2]) + list(f[3]) for f in table.feats], dtype=np.float32)
            for h in hosts:
                tr = [(k, hh, n) for k, hh, n in lrows if hh != h]
                tot = Counter()
                for _, hh, n in tr:
                    tot[hh] += n
                rf = RandomForestClassifier(n_estimators=200, random_state=a.seed, n_jobs=-1)
                rf.fit(X[[k for k, _, _ in tr]], [fam_of[hh] for _, hh, _ in tr],
                       sample_weight=[n / tot[hh] for _, hh, n in tr])
                for g in groups_of[h]:
                    ks = [k for k, _ in drows[g]]
                    if not ks:          # a scenario that changed none of this host's connections
                        continue
                    record("rf", fs, g, list(zip(rf.predict(X[ks]), [n for _, n in drows[g]])))
        print(f"[{fs}] done", flush=True)

    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "outcomes.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(a.out, "run.json"), "w") as f:
        json.dump({"date": datetime.datetime.now().isoformat(timespec="seconds"), "args": vars(a),
                   "reference_files": ref_stats, "templates": {k: {"from_host": v["from_host"], "syn": v["syn"]}
                                                               for k, v in tmpl.items()},
                   "sources": dist.SOURCES, "scenarios": [s[:4] for s in scen]}, f, indent=1, default=str)
    write_summary(rows, a)


FAMS = ("linux", "windows", "macos")


def coarse_methods(a, table, ref_keys, lrows, drows, hosts, host_label, fam_of, groups_of, record, enc_names, enc_kcl,
                   enc_anchor=None):
    """K2 family (coarse_key.py, exact match on options / TTL bucket / DF) and the consistency checks on top of it."""
    k2 = {}

    def key2(k):
        if k not in k2:
            k2[k] = ev.k2_key(table.reps[k])
        return k2[k]
    groups = defaultdict(list)
    for k in ref_keys:
        groups[key2(int(k))].append(int(k))
    ref_info = ev.reference_names(groups, table, a.purity, a.ref_min_sources, a.ref_min_labeled)
    ref_full = {int(k) for k in ref_keys}
    i_ttl, i_b = NUM_INDEX["ttl_change"], NUM_INDEX["present_b"]
    for h in hosts:
        comp = defaultdict(Counter)
        seen_full = set(ref_full)
        for k, hh, n in lrows:
            if hh != h:
                comp[key2(k)][fam_of[hh]] += n
                seen_full.add(k)

        def fam(k):
            s = key2(k)
            if s not in groups:
                return ev.NOVEL
            if comp.get(s):
                return ev.name_from_counts(comp[s], a.purity, "family")
            rn = ref_info[s]["name"]
            return ev.level_label(rn, "family") if rn else ev.UNNAMED
        for g in groups_of[h]:
            base = [(k, fam(k), n) for k, n in drows[g]]
            if "coarse" in a.methods:
                record("coarse", "K2", g, [(f, n) for _, f, n in base])
            if "rules" in a.methods:
                ttl_bad = lambda k: table.feats[k][3][i_b] > 0 and table.feats[k][3][i_ttl] != 0  # noqa: E731
                record("rule_ttl", "K2+B", g, [(ev.NOVEL if f in FAMS and ttl_bad(k) else f, n) for k, f, n in base])
                record("rule_lookup", "A1+A2+B", g, [(ev.NOVEL if f in FAMS and k not in seen_full else f, n)
                                                     for k, f, n in base])
            if "k2enc" in a.methods and h in enc_names:
                en = enc_names[h]
                ef = lambda k: en[enc_kcl[k]] if enc_kcl[k] >= 0 else ev.NOVEL  # noqa: E731
                record("k2+encoder", "A1+A2+B", g, [(ev.NOVEL if f in FAMS and ef(k) != f else f, n) for k, f, n in base])
                # variants (post-freeze, 2026-11-13): fewer false flags from unnamed clusters
                record("k2+enc_strict", "A1+A2+B", g,          # flag only when the encoder names another family
                       [(ev.NOVEL if f in FAMS and ef(k) in FAMS and ef(k) != f else f, n) for k, f, n in base])
                record("k2+enc_lookup", "A1+A2+B", g,          # flag only when the tuple is unseen AND the encoder disagrees
                       [(ev.NOVEL if f in FAMS and k not in seen_full and ef(k) != f else f, n) for k, f, n in base])
                anc = (enc_anchor or {}).get(h, {})
                efa = lambda k: ef(k) if ef(k) in FAMS else anc.get(k, ef(k))  # noqa: E731  (anchors only as fallback)
                record("k2+enc_anchor", "A1+A2+B", g,          # as k2+enc_lookup, plus training-host anchors
                       [(ev.NOVEL if f in FAMS and k not in seen_full and efa(k) != f else f, n) for k, f, n in base])
    print("coarse / rules / k2+encoder done", flush=True)


def write_summary(rows, a):
    """Per scenario x method x feature set: shares of correct / fooled (target) / flagged, pooled over hosts."""
    agg = defaultdict(Counter)
    for r in rows:
        key = (r["group"], r["scenario"], r["method"], r["features"])
        for k in ("n", "correct", "fooled", "target", "flagged", "mixed"):
            agg[key][k] += r[k]
    methods = [("p0f", "p0f.fp"), ("exact", "A1"), ("gower", "A1"), ("gower", "A1+A2+B"), ("encoder", "A1"),
               ("encoder", "A1+A2"), ("encoder", "A1+B"), ("encoder", "A1+A2+B"), ("rf", "A1+A2+B"),
               ("coarse", "K2"), ("rule_ttl", "K2+B"), ("rule_lookup", "A1+A2+B"), ("k2+encoder", "A1+A2+B"),
               ("k2+enc_strict", "A1+A2+B"), ("k2+enc_lookup", "A1+A2+B"), ("k2+enc_anchor", "A1+A2+B")]
    methods = [m for m in methods if any(r["method"] == m[0] and r["features"] == m[1] for r in rows)]
    order = ["none"] + [s[0] for s in dist.scenarios()]
    lines = ["Distortion experiment (family level, pooled over held-out hosts). Cells: correct / fooled / flagged",
             "(spoof: fooled = labeled as the imitated OS; correct for the unseen Mac = novel or unnamed)", ""]
    for group in ("none", "path", "tuning", "spoof"):
        scs = [s for s in order if any(k[0] == group and k[1] == s for k in agg)]
        if not scs:
            continue
        lines.append(f"== {group}")
        lines.append(f"{'scenario':<20}" + "".join(f"{m[:7] + ' ' + f.replace('A1+', '+'):>17}" for m, f in methods))
        for s in scs:
            cells = []
            for m, f in methods:
                c = agg.get((group, s, m, f))
                if not c or not c["n"]:
                    cells.append(f"{'-':>17}")
                    continue
                fooled = c["target"] if group == "spoof" else c["fooled"] + c["target"]
                cells.append(f"{c['correct'] / c['n']:>6.2f}/{fooled / c['n']:.2f}/{c['flagged'] / c['n']:.2f}")
            lines.append(f"{s:<20}" + "".join(cells))
        lines.append("")
    text = "\n".join(lines)
    with open(os.path.join(a.out, "summary.txt"), "w") as f:
        f.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
