#!/usr/bin/env python3
"""
Coarse-key experiment (post-freeze, 2026-11-04; SPEC 9.4.4): exact matching on keys coarser than JA4T, the way p0f's
wildcards group the versions of one OS. Family level only; no embedding is used for the family.

Candidate keys, fixed before any result (fine to coarse; all from SYN fields p0f does not wildcard):
  K0  JA4T: window, option layout, MSS, scale           (the exact-match baseline, as a check)
  K1  option layout, initial TTL bucket, DF, scale
  K2  option layout, initial TTL bucket, DF
  K3  option layout, initial TTL bucket

Procedure (identical to evaluate.py's exact baseline except for the key):
  * reference = the same unlabeled sample (sample_reference, same files, size and seed); a labeled key absent from the
    reference is novel; a key is named by the labeled hosts outside the fold (purity 0.9), else by the reference
    signature labels (scanner/...), else unnamed;
  * --select: CIC-IDS2017 hosts only, leave-one-host-out. The chosen key is the finest key with no wrong family on CIC
    and at most --max-scanner-named of the scanner-signature reference connections (zmap, masscan, Mirai: crafted
    packets, not an OS) inside keys that CIC hosts name as an OS; among those, the one naming most CIC connections.
  * --evaluate: all labeled hosts, holdout host | dataset | family, every key (the chosen one marked), scored with
    evaluate.host_record / aggregate. Also reported per key: share of the reference that would be named as an OS.

  python scripts/coarse_key.py --select   --reference R17 R26 HP --test data/test/merged/labeled.jsonl --out results/final/coarse_select
  python scripts/coarse_key.py --evaluate --reference R17 R26 HP --test data/test/merged/labeled.jsonl --holdout host \
        --choice results/final/coarse_select/choice.json --out results/final/coarse_AC_host
"""
import argparse
import json
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from train_encoder import CAT_INDEX, NUM_INDEX  # noqa: E402

KEYS = ["K0", "K1", "K2", "K3"]
KEY_TEXT = {"K0": "JA4T (window, options, MSS, scale)", "K1": "options + TTL bucket + DF + scale",
            "K2": "options + TTL bucket + DF", "K3": "options + TTL bucket"}


def coarse(table, k, which):
    """Key of table entry k. The table is built on A1+A2, so options, TTL bucket, DF and scale are fixed per entry."""
    opt_ids, opt_len, cats, nums = table.feats[k]
    opts = tuple(opt_ids[:opt_len])
    ttl, df, ws = cats[CAT_INDEX["ttl_bucket"]], nums[NUM_INDEX["df"]], cats[0]
    if which == "K0":
        return ev.ja4t(table.reps[k])
    return {"K1": (opts, ttl, df, ws), "K2": (opts, ttl, df), "K3": (opts, ttl)}[which]


def load(args):
    retrans = ev.RetransFilter()
    recs = [r for r in ev.load_jsonl(args.test) if r.get("label") and r.get("host") and retrans.keep(r)
            and r.get("tier", "A") in args.tiers]
    if args.select:
        recs = [r for r in recs if ev.dataset_group(r.get("dataset")) == ev.VALIDATION_GROUP]
    host_label = {r["host"]: r["label"] for r in recs}
    host_ds = {r["host"]: ev.dataset_group(r.get("dataset")) for r in recs}
    ref, _ = ev.sample_reference(args.reference, args.reference_sample, args.seed, set(host_label), args.ref_min_dst)
    table = ev.Table(ref + recs, "A1+A2")
    return recs, ref, table, host_label, host_ds


def run_key(table, which, host_label, host_ds, holdout, args):
    """Exact matching on one key: per-host records (evaluate.host_record) and reference statistics."""
    is_ref = [str(h).startswith(ev.REF_PREFIX) for h in table.row_host]
    key_of = {}
    groups = defaultdict(list)
    for k in range(table.n_keys):
        key_of[k] = coarse(table, k, which)
    ref_keys = sorted({int(k) for k, r in zip(table.row_key, is_ref) if r})
    for k in ref_keys:
        groups[key_of[k]].append(k)
    ref_info = ev.reference_names(groups, table, args.purity, args.ref_min_sources, args.ref_min_labeled)
    lrows = [(int(k), h, int(n)) for k, h, n, r in zip(table.row_key, table.row_host, table.row_count, is_ref) if not r]
    group = {h: {"host": h, "dataset": host_ds[h], "family": host_label[h].split("/")[0]}[holdout] for h in host_label}
    hosts = sorted(host_label)
    recs_out = []
    for h in hosts:
        g = group[h]
        comp = defaultdict(Counter)
        train_fams = set()
        for k, hh, n in lrows:
            if group[hh] != g:
                train_fams.add(host_label[hh].split("/")[0])
                if key_of[k] in groups:
                    comp[key_of[k]][host_label[hh].split("/")[0]] += n
        test = [(k, n) for k, hh, n in lrows if hh == h]
        preds = []
        for k, n in test:
            s = key_of[k]
            if s not in groups:
                preds.append((ev.NOVEL, n))
            elif comp.get(s):
                preds.append((ev.name_from_counts(comp[s], args.purity, "family"), n))
            else:
                rn = ref_info[s]["name"]
                preds.append((ev.level_label(rn, "family") if rn else ev.UNNAMED, n))
        fam = host_label[h].split("/")[0]
        rec = ev.host_record("coarse", which, "family", None, h, host_label[h], fam in train_fams,
                             sum(n for _, n in test), len(test), preds)
        rec["dataset"] = host_ds[h]
        recs_out.append(rec)
    # reference: what would be named as an OS by ALL labeled hosts (no fold)
    allc = defaultdict(Counter)
    for k, hh, n in lrows:
        allc[key_of[k]][host_label[hh].split("/")[0]] += n
    named_os = {s for s, c in allc.items() if ev.name_from_counts(c, args.purity, "family") not in (ev.MIXED, ev.UNNAMED)}
    ref_tot = ref_os = sig_tot = sig_os = 0
    for k in ref_keys:
        n_all = sum(table.ref_lab[k].values())
        n_sig = sum(v for l, v in table.ref_lab[k].items() if l in ev.SIGNATURE_LABELS)
        ref_tot += n_all
        sig_tot += n_sig
        if key_of[k] in named_os:
            ref_os += n_all
            sig_os += n_sig
    stats = {"keys": len(groups), "reference_named_os": ref_os / ref_tot if ref_tot else None,
             "scanner_signature_named_os": sig_os / sig_tot if sig_tot else None,
             "scanner_signature_connections": sig_tot}
    return recs_out, stats


def summarise(recs, subset):
    rs = [r for r in recs if subset(r)]
    a = ev.aggregate(rs)
    c = a["conn"]
    return {"coverage": c["coverage"], "accuracy": c["accuracy"], "unnamed": c["unnamed"], "novel": c["false_novel"],
            "not_mislabeled": c["not_mislabeled"], "ref_labeled": c["ref_labeled"],
            "hosts_seen": a["hosts_seen"], "hosts_unseen": a["hosts_unseen"],
            "machines": f"{a['machines_correct']}/{a['machines']}"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reference", nargs="+", required=True)
    ap.add_argument("--test", required=True)
    ap.add_argument("--tiers", nargs="+", default=["A", "C"])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--select", action="store_true", help="choose the key on CIC hosts only")
    mode.add_argument("--evaluate", action="store_true", help="score every key on all labeled hosts")
    ap.add_argument("--holdout", choices=["host", "dataset", "family"], default="host")
    ap.add_argument("--choice", help="choice.json from --select (marks the chosen key)")
    ap.add_argument("--max-scanner-named", type=float, default=0.01)
    ap.add_argument("--reference-sample", type=int, default=300000)
    ap.add_argument("--ref-min-dst", type=int, default=100)
    ap.add_argument("--ref-min-sources", type=int, default=3)
    ap.add_argument("--ref-min-labeled", type=float, default=0.5)
    ap.add_argument("--purity", type=float, default=0.9)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    recs, ref, table, host_label, host_ds = load(args)
    holdout = "host" if args.select else args.holdout
    chosen = json.load(open(args.choice))["chosen"] if args.choice else None
    rows, hosts_out, lines = [], [], []
    title = ("Key selection on CIC-IDS2017 (validation) only, leave-one-host-out" if args.select else
             f"Coarse keys, holdout {holdout}, all labeled hosts") + f": {len(recs)} connections, {len(host_label)} hosts"
    lines += [title, f"reference: {len(ref)} connections from {', '.join(os.path.basename(p) for p in args.reference)}", ""]
    hdr = f"{'key':<4} {'subset':<16} {'cov/c':>6} {'acc/c':>6} {'unn/c':>6} {'nov/c':>6} {'nml/c':>6} machines  keys  ref->OS  scanner sig->OS"
    lines.append(hdr)
    for which in KEYS:
        recs_k, st = run_key(table, which, host_label, host_ds, holdout, args)
        hosts_out += recs_k
        subsets = [("all", lambda r: True)]
        if not args.select:
            subsets.append((ev.TEST_ROW, lambda r: r["dataset"] != ev.VALIDATION_GROUP))
            subsets += [(d, (lambda d: lambda r: r["dataset"] == d)(d)) for d in sorted(set(host_ds.values()))]
        for name, f in subsets:
            s = summarise(recs_k, f)
            row = {"key": which, "key_text": KEY_TEXT[which], "subset": name, **s, **st}
            rows.append(row)
            mark = "*" if which == chosen else " "
            fmt = lambda x: f"{x:.3f}" if isinstance(x, float) else "  -  "  # noqa: E731
            lines.append(f"{which + mark:<4} {name:<16} {fmt(s['coverage']):>6} {fmt(s['accuracy']):>6} {fmt(s['unnamed']):>6} "
                         f"{fmt(s['novel']):>6} {fmt(s['not_mislabeled']):>6} {s['machines']:>8} {st['keys']:>5}  "
                         f"{fmt(st['reference_named_os']):>7}  {fmt(st['scanner_signature_named_os']):>7}")
    lines += ["", "cov/acc/unn/nov = seen-family hosts (named, right among named, unnamed, novel); nml = unseen-family hosts not "
              "mislabeled; ref->OS = share of reference connections in keys the labeled hosts name as an OS (no fold); "
              "scanner sig->OS = the same for scanner-signature (zmap/masscan/Mirai) connections"]
    if args.select:
        cic = {r["key"]: r for r in rows if r["subset"] == "all"}
        ok = [k for k in KEYS if (cic[k]["accuracy"] in (None, 1.0) or cic[k]["accuracy"] >= 0.99995)
              and (cic[k]["scanner_signature_named_os"] or 0) <= args.max_scanner_named]
        best = max(ok, key=lambda k: (round(cic[k]["coverage"] or 0, 4), -KEYS.index(k))) if ok else "K0"
        rule = (f"finest key with no wrong family on CIC and <= {args.max_scanner_named:.0%} of scanner-signature reference "
                f"connections named as an OS; among those, the most CIC connections named")
        lines += ["", f"rule: {rule}", f"eligible: {ok}", f"chosen: {best} ({KEY_TEXT[best]})"]
        json.dump({"chosen": best, "key_text": KEY_TEXT[best], "rule": rule, "eligible": ok, "date": "2026-11-04",
                   "cic": cic}, open(os.path.join(args.out, "choice.json"), "w"), indent=1)
    with open(os.path.join(args.out, "summary.json"), "w") as f:
        json.dump({"args": vars(args), "rows": rows}, f, indent=1)
    import csv
    with open(os.path.join(args.out, "hosts.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(hosts_out[0]))
        w.writeheader()
        w.writerows(hosts_out)
    text = "\n".join(lines)
    open(os.path.join(args.out, "summary.txt"), "w").write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
