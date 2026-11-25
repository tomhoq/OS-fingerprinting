#!/usr/bin/env python3
"""
Hint distance calibrated on scanner traffic as well (post-freeze, 2026-11-20; thesis lessons E34).

The "closest known OS" hint (SPEC 9.2) names the family of the nearest named-cluster member (scanner clusters left
out) for a tuple nothing named, within a distance chosen on CIC (results/final/hint_thresholds.json: the largest
distance with <= 1% of the connections of a held-out family hinted; 0.2805 for encoder A1+A2+B). That rule only
measured real OS stacks. A crafted scanner SYN (e.g. MSS-only, TTL 255) is no OS at all, yet gets an OS hint when a
Linux/Windows/macOS member happens to lie within 0.2805.

This script replays Telltale's tcpcluster answer on the reference connections, from the exported files (float32,
as Telltale): fingerprint set first, else nearest search member within its threshold, else nearest anchor; a tuple
still unnamed gets the hint distance (nearest non-scanner named member). Scored on connections whose source carries
a scanner signature label (reference_labels.py: ZMap, Masscan, Mirai), the same class the K2 choice used
(<= 1% of scanner-signature reference connections named as an OS, SPEC 9.4.3).

New limit = min(CIC limit, largest distance with <= 1% of scanner-signature connections hinted). Chosen on the
export's own reference sample (seed 0, what Telltale ships), checked on a fresh sample (seed 1).

  python scripts/hint_scanner_threshold.py --model models/v4_nomult --export models/v4_nomult/telltale_anchors \
      --reference <the export's reference files> --out results/final/hint_scanner
"""
import argparse
import json
import os
import sys
from collections import Counter, defaultdict

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from export_telltale import raw_key  # noqa: E402
from train_encoder import MASK_CONFIGS, embed_records  # noqa: E402

FS = "A1+A2+B"
SHARE = 0.01


def load_export(d):
    fam = {}
    for line in open(os.path.join(d, "clusters.tsv")):
        if not line.startswith("#"):
            f = line.rstrip("\n").split("\t")
            fam[int(f[0])] = f[1]
    S, St, Sc = [], [], []
    for line in open(os.path.join(d, "search.tsv")):
        if not line.startswith("#"):
            f = line.rstrip("\n").split("\t")
            Sc.append(int(f[0]))
            St.append(float(f[1]))
            S.append([float(x) for x in f[2:]])
    A, At, Af = [], [], []
    for line in open(os.path.join(d, "anchors.tsv")):
        if not line.startswith("#"):
            f = line.rstrip("\n").split("\t")
            Af.append(f[1])
            At.append(float(f[3]))
            A.append([float(x) for x in f[4:]])
    fp = {}
    for line in open(os.path.join(d, "fingerprints.tsv")):
        if not line.startswith("#"):
            f = line.rstrip("\n").split("\t")
            fp[f[0]] = f[3]                                   # family, "-" if unnamed
    return (fam, np.array(S, np.float32), np.array(St, np.float32), np.array(Sc), np.array(A, np.float32),
            np.array(At, np.float32), Af, fp)


def dists(Q, M):
    """Euclidean distances, float32 by direct differences (as Telltale)."""
    out = np.empty((len(Q), len(M)), np.float32)
    for i in range(0, len(Q), 512):
        q = Q[i:i + 512]
        out[i:i + 512] = np.sqrt(((q[:, None, :] - M[None, :, :]) ** 2).sum(-1))
    return out


def replay(recs, model, export):
    """Per connection: (signature label, scan behaviour, named family or None, hint distance or None)."""
    fam, S, St, Sc, A, At, Af, fp = export
    named_member = np.array([c >= 0 and c in fam for c in Sc])
    hint_member = named_member & np.array([fam.get(c) != "scanner" for c in Sc])
    by_key = {}
    for r in recs:
        by_key.setdefault(raw_key(r), r)
    keys = sorted(by_key)
    E = embed_records(model, [by_key[k] for k in keys], *MASK_CONFIGS[FS]).astype(np.float32)
    name, hint = {}, {}
    for i in range(0, len(keys), 4096):
        ks, e = keys[i:i + 4096], E[i:i + 4096]
        D = dists(e, S)
        j = D.argmin(1)
        dj = D[np.arange(len(ks)), j]
        DA = dists(e, A) if len(A) else None
        Dh = np.where(hint_member[None, :], D, np.inf).min(1)
        for t, k in enumerate(ks):
            if k in fp:
                f = fp[k] if fp[k] != "-" else None
            elif dj[t] <= St[j[t]] and named_member[j[t]]:
                f = fam[Sc[j[t]]]
            elif DA is not None and DA[t].min() <= At[DA[t].argmin()]:
                f = Af[DA[t].argmin()]
            else:
                f = None
            name[k] = f
            hint[k] = None if f is not None else float(Dh[t])
    return [(r.get("ref_label"), bool(r.get("ref_scan")), name[raw_key(r)], hint[raw_key(r)]) for r in recs]


def limit(dist_list, n_total, share):
    """Largest distance with at most share * n_total connections hinted (hinted = hint distance <= limit)."""
    d = np.sort(np.array([x for x in dist_list if x is not None]))
    k = int(np.floor(share * n_total))                         # at most k connections may be hinted
    if k >= len(d):
        return float("inf")
    return float(np.nextafter(d[k], -np.inf)) if k == 0 else float((d[k - 1] + d[k]) / 2)


def report(rows, lim, cic):
    L = []
    groups = defaultdict(list)
    for lab, scan, f, h in rows:
        groups["signature (all)" if lab else "behaviour only" if scan else "other reference"].append((f, h))
        if lab:
            groups[lab].append((f, h))
    L.append(f"  {'class':22} {'conns':>8} {'named':>7} {'OS-named':>8} {'hint@CIC':>8} {'hint@new':>8}")
    for g in sorted(groups, key=lambda x: (x != "signature (all)", x)):
        v = groups[g]
        n = len(v)
        named = sum(f is not None for f, _ in v) / n
        osn = sum(f in ("linux", "windows", "macos") for f, _ in v) / n
        hc = sum(h is not None and h <= cic for _, h in v) / n
        hn = sum(h is not None and h <= lim for _, h in v) / n
        L.append(f"  {g:22} {n:8,} {named:7.3f} {osn:8.3f} {hc:8.3f} {hn:8.3f}")
    return L


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True)
    ap.add_argument("--export", required=True)
    ap.add_argument("--reference", nargs="+", required=True)
    ap.add_argument("--reference-sample", type=int, default=300000)
    ap.add_argument("--labeled-hosts", default="data/test/merged/labeled.jsonl",
                    help="labeled records whose hosts are dropped from the reference (as the export)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    cic = json.load(open("results/final/hint_thresholds.json"))["thresholds"][f"encoder {FS}"]
    model, _, _ = ev.load_model(a.model, a.labeled_hosts)
    export = load_export(a.export)
    hosts = {r["host"] for r in ev.load_jsonl(a.labeled_hosts) if r.get("host")}

    res = {}
    for seed in (0, 1):
        ref, _ = ev.sample_reference(a.reference, a.reference_sample, seed, hosts)
        res[seed] = replay(ref, model, export)
        print(f"seed {seed}: {len(ref):,} reference connections replayed", flush=True)
    sig0 = [h for lab, _, _, h in res[0] if lab]
    scan_lim = limit(sig0, len(sig0), SHARE)
    new = min(cic, scan_lim)

    L = [f"Hint distance vs scanner traffic (encoder {FS}, export {a.export})",
         f"CIC limit (<= 1% of a held-out family hinted): {cic:.4f}",
         f"scanner limit (<= {SHARE:.0%} of scanner-signature reference connections hinted, seed 0): {scan_lim:.4f}",
         f"new limit = min: {new:.4f}", "",
         "named = any name (OS, scanner); OS-named = linux/windows/macos; hint@ = share given an OS hint"]
    for seed in (0, 1):
        L += ["", f"reference sample seed {seed}" + (" (the export's sample; limit chosen here)" if seed == 0 else
                                                     " (fresh sample; check)")]
        L += report(res[seed], new, cic)
    hd = sorted(h for lab, _, _, h in res[0] if lab and h is not None)
    L += ["", "hint distances of scanner-signature connections (seed 0), percentiles 1/5/25/50: " +
          " / ".join(f"{np.percentile(hd, p):.3f}" for p in (1, 5, 25, 50))]
    text = "\n".join(L)
    open(os.path.join(a.out, "summary.txt"), "w").write(text + "\n")
    json.dump({"cic_limit": cic, "scanner_limit": scan_lim, "limit": new, "share": SHARE, "features": FS,
               "rule": "min(CIC limit, largest distance with <= 1% of scanner-signature reference connections "
                       "given an OS hint); chosen on the export's reference sample (seed 0)",
               "export": a.export, "reference": a.reference, "reference_sample": a.reference_sample},
              open(os.path.join(a.out, "limit.json"), "w"), indent=1)
    print(text)


if __name__ == "__main__":
    main()
