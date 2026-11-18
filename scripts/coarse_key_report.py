#!/usr/bin/env python3
"""
Report on the coarse family key K2 (option layout + initial TTL bucket + DF; SPEC 9.4.4), for the stability argument:

  keys.csv          every K2 key the labeled hosts name (all labeled hosts, purity 0.9): family, connections, hosts,
                    datasets, versions, release year range, connections of the reference sample in the key
  base_by_year.csv  per family and labeled version: release (or capture) year and the share of its connections in the
                    family's base key (the key with most labeled connections)
  mawi_share.json   per MAWI trace (whole file, non-scanning sources only: no scanner behaviour, no tool signature):
                    family shares among connections and among sources whose key is named; all SYNs, SYNs to 80/443,
                    and 80/443 with keys named by >= 2 hosts; plus the base keys' share per trace
  marketshare.json  StatCounter all-platform OS shares (October 2026, retrieved 2026-11-06) mapped to the families

  python scripts/coarse_key_report.py --out results/final/coarse_keys
"""
import argparse
import csv
import json
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from train_encoder import TTL_BUCKETS, ttl_bucket  # noqa: E402

FAMS = ("linux", "windows", "macos")
# release year of each labeled version (vendor release dates); versions without one use the capture year ("capture")
RELEASE = {"linux/ubuntu12": 2012, "linux/ubuntu14": 2014, "linux/ubuntu16": 2016, "linux/debian12": 2023,
           "linux/ubuntu26.04": 2026, "linux/fedora44": 2026, "windows/vista": 2007, "windows/7": 2009,
           "windows/8.1": 2013, "windows/10": 2015, "windows/server2019": 2018, "windows/server2022": 2021,
           "windows/server2025": 2024, "macos/macos15": 2024, "macos/macos26": 2025}
CAPTURE = {"cic-ids2017": 2017, "unsw": 2016, "iot-23": 2018, "lab": 2026}
# StatCounter, all platforms, October 2026 (gs.statcounter.com/os-market-share, .../all/japan; retrieved 2026-11-06).
# Families: linux = Android + Linux, windows = Windows, macos = iOS + OS X + macOS.
STATCOUNTER = {"worldwide": {"Android": 44.56, "Windows": 29.08, "iOS": 17.45, "OS X": 3.74, "macOS": 2.2, "Linux": 2.15},
               "japan": {"Windows": 36.25, "iOS": 28.98, "Android": 24.21, "OS X": 4.73, "macOS": 2.73, "Linux": 2.59}}
SC_FAMILY = {"Android": "linux", "Linux": "linux", "Windows": "windows", "iOS": "macos", "OS X": "macos", "macOS": "macos"}
SHORT = {"MSS": "M", "NOP": "N", "WS": "W", "SOK": "S", "TS": "T"}


def key(s):
    return (tuple(x for x in (s.get("options") or []) if x != "EOL"), ttl_bucket(s.get("ttl")), bool(s.get("df")))


def key_text(k):
    o, b, df = k
    return (",".join(SHORT.get(x, x) for x in o) or "none", f"<={TTL_BUCKETS[b]}" if b < len(TTL_BUCKETS) else "?",
            "DF" if df else "no DF")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--test", default="data/test/merged/labeled.jsonl")
    ap.add_argument("--tiers", nargs="+", default=["A", "C"])
    ap.add_argument("--reference", nargs="+", default=["data/reference/mawi-2017/records/mawi_20170703.jsonl",
                                                       "data/train/mawi/records/mawi_day1_isn.jsonl",
                                                       "data/test/honeypot/records/hp-20260928-23.jsonl"])
    ap.add_argument("--mawi", nargs="+", default=["MAWI 2017=data/reference/mawi-2017/records/mawi_20170703.jsonl",
                                                  "MAWI 2026=data/train/mawi/records/mawi_day1_isn.jsonl"])
    ap.add_argument("--out", default="results/final/coarse_keys")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rf = ev.RetransFilter()
    recs = [r for r in ev.load_jsonl(a.test) if r.get("label") and r.get("host") and rf.keep(r)
            and r.get("tier", "A") in a.tiers]

    lab, hosts, dss = defaultdict(Counter), defaultdict(set), defaultdict(set)
    ds_of = {}
    for r in recs:
        k = key(r["syn"])
        lab[k][r["label"]] += 1
        hosts[k].add(r["host"])
        ds_of[r["host"]] = ev.dataset_group(r.get("dataset"))
        dss[k].add(ds_of[r["host"]])
    name = {}
    for k, c in lab.items():
        fam = Counter()
        for l, n in c.items():
            fam[l.split("/")[0]] += n
        f, n = fam.most_common(1)[0]
        name[k] = f if n / sum(fam.values()) >= 0.9 else "mixed"

    ref, _ = ev.sample_reference(a.reference, 300000, 0, set(ds_of))
    refc = Counter(key(r["syn"]) for r in ref)
    rows = []
    for k, c in lab.items():
        years = [RELEASE[l] for l in c if l in RELEASE]
        o, t, d = key_text(k)
        rows.append({"family": name[k], "options": o, "ttl": t, "df": d, "labeled_connections": sum(c.values()),
                     "hosts": len(hosts[k]), "datasets": "+".join(sorted(dss[k])),
                     "release_years": f"{min(years)}-{max(years)}" if years else "",
                     "reference_connections": refc[k],
                     "versions": "; ".join(f"{l.split('/')[1]}:{n}" for l, n in c.most_common())})
    rows.sort(key=lambda r: (r["family"], -r["labeled_connections"]))
    with open(os.path.join(a.out, "keys.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    base = {}
    for fam in FAMS:
        ks = [k for k in lab if name[k] == fam]
        base[fam] = max(ks, key=lambda k: sum(lab[k].values()))
    by = []
    per_label = defaultdict(Counter)
    label_ds = {}
    for r in recs:
        per_label[r["label"]][key(r["syn"]) == base[r["label"].split("/")[0]]] += 1
        label_ds.setdefault(r["label"], set()).add(ds_of[r["host"]])
    for l, c in per_label.items():
        yr = RELEASE.get(l)
        by.append({"family": l.split("/")[0], "label": l,
                   "year": yr or min(CAPTURE[d] for d in label_ds[l]), "year_kind": "release" if yr else "capture",
                   "connections": sum(c.values()), "share_in_base_key": c[True] / sum(c.values()),
                   "base_key": " / ".join(key_text(base[l.split("/")[0]]))})
    by.sort(key=lambda r: (r["family"], r["year"], r["label"]))
    with open(os.path.join(a.out, "base_by_year.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(by[0]))
        w.writeheader()
        w.writerows(by)

    # MAWI: whole traces, non-scanning sources only
    hosts_n = {k: len(v) for k, v in hosts.items()}
    mawi = {}
    for spec in a.mawi:
        lbl, path = spec.split("=", 1)
        st = ev.source_stats(path, 100)
        conn = {v: Counter() for v in ("all", "web", "web_min2")}
        src = {v: defaultdict(Counter) for v in conn}
        base_n, total = Counter(), 0
        with open(path) as f:
            for line in f:
                r = json.loads(line)
                if not rf.keep(r):
                    continue
                info = st.get(r.get("host"), {})
                if info.get("scanner_behaviour") or info.get("label"):
                    continue
                k = key(r["syn"])
                total += 1
                for fam in FAMS:
                    base_n[fam] += k == base[fam]
                nm = name.get(k)
                web = r.get("dport") in (80, 443)
                for v in conn:
                    if v != "all" and not web:
                        continue
                    fam = nm if nm in FAMS and (v != "web_min2" or hosts_n[k] >= 2) else "not named"
                    conn[v][fam] += 1
                    src[v][r["host"]][fam] += 1
        res = {"non_scanning_connections": total, "base_key_share": {f: base_n[f] / total for f in FAMS}}
        for v in conn:
            c = conn[v]
            tot, named = sum(c.values()), sum(c[f] for f in FAMS)
            sv = Counter(max(cc, key=cc.get) for cc in src[v].values())
            sn = sum(sv[f] for f in FAMS)
            res[v] = {"connections": tot, "named": named / tot if tot else None,
                      "by_connection": {f: c[f] / named for f in FAMS} if named else None,
                      "named_sources": sn, "by_source": {f: sv[f] / sn for f in FAMS} if sn else None,
                      "sources": sum(sv.values())}      # all sources, incl. those whose most frequent key is not named
        mawi[lbl] = res
        print(lbl, json.dumps(res["web"]))
    json.dump(mawi, open(os.path.join(a.out, "mawi_share.json"), "w"), indent=1)

    ms = {}
    for region, sh in STATCOUNTER.items():
        fam = Counter()
        for os_name, p in sh.items():
            fam[SC_FAMILY[os_name]] += p
        tot = sum(fam.values())
        ms[region] = {f: fam[f] / tot for f in FAMS}
    json.dump({"source": "StatCounter Global Stats, all platforms, October 2026, retrieved 2026-11-06",
               "urls": ["https://gs.statcounter.com/os-market-share", "https://gs.statcounter.com/os-market-share/all/japan"],
               "raw": STATCOUNTER, "mapping": SC_FAMILY, "families_normalised": ms},
              open(os.path.join(a.out, "marketshare.json"), "w"), indent=1)
    print("written", a.out)


if __name__ == "__main__":
    main()
