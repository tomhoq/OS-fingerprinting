# Lessons learned: for writing the thesis

Running record of findings that are general enough to state in the thesis, each with the evidence (numbers),
where it comes from, and which model version produced it. Cite the **result files**, not this file.

**Model versions** (all trained on MAWI day 1, 3000 steps, family cap 3200, masked mode, seed 0):

| Version | Change | Directory |
|---|---|---|
| v1 | original feature set (with source-port bucket); centroid + radius assignment | `models/v1_sport` |
| v2 | source port removed (FEATURE_VERSION 2); nearest-member assignment | `models/v2_nosport` |
| v3 | v2 + middlebox MSS clamping augmentation (**retired**: no measurable effect once B2 was fixed) | `models/v3_mssmbox` |
| v4 | v2 without `win_is_mss_mult` (FEATURE_VERSION 3), tunnel-only augmentation (**current base**) | `models/v4_nomult` |
| v5 | v4 + p0f-style middlebox augmentations: DF cleared, IP ID zeroed, ECN set/cleared (**not adopted**) | `models/v5_mbquirks` |

**Datasets.** Test: CIC-IDS2017 Monday, 132,691 labeled connections from 12 hosts. Reference (unlabeled, for
clustering): MAWI 2026 day 1 (100k sample) or MAWI 2017-07-03 (300k sample), plus honeypot hour
`http-hp-20260928-23` in both. Unless stated, numbers are family level, per connection, known-OS hosts.

Note: `results/distortion*` is excluded from git (`.gitignore`); keep local copies of those result files.

---

## A. Clustering design

**A1. Cluster unlabeled traffic and attach labels afterwards; clustering only the labeled hosts degenerates.**
Clustering the 11 labeled hosts directly (8 to 203 distinct tuples) made every tuple its own cluster; the method
then behaved exactly like exact matching (encoder = JA4T = 0.914). With unlabeled reference traffic clustered first
and the training hosts only naming clusters, the method follows the deployment design (SPEC 9.1).
Evidence: `results/eval_monday` (superseded design), `results/eval_monday_ref*`.

**A2. Identical copies of a tuple form perfectly dense clusters with radius 0, so a merge distance is needed, and
it can be derived without labels.** Copies of one tuple are at distance 0, so HDBSCAN keeps each frequent tuple
apart (two MAWI clusters with the same JA4T, TTL range and handshake status differed only in source-port range,
0.1 apart). epsilon = 95th percentile of the embedding shift caused by one training augmentation (label-free,
test-free); with it, clusters 386 -> 101 and coverage 0.887 -> 0.904 (v1, 2026 ref).
Evidence: `results/eval_monday_ref` vs `results/eval_monday_ref_eps`; SPEC 9.1 step 3.

**A3. HDBSCAN's graph view should also govern assignment: nearest cluster member within its core distance, not
centroid + radius.** Scanners sweeping the TCP window form one curved cluster (v2, 2017 ref: 24,601 tuples,
202,622 connections; earlier measurement: neighbours 0.040 apart vs epsilon 0.079, end-to-end extent 1.78 on a
sphere where 2 is the maximum). A centroid of such a cluster lies in empty space and its radius is huge.
Evidence: distortion/explore notebooks (panel of the 8 largest clusters); SPEC 9.2.

**A4. The merge threshold inherits the reference's composition.** epsilon is a percentile over all reference
tuples; the reference is dominated by scanners, so the large shift that MSS clamping causes for the few
Linux-like tuples sits beyond the 95th percentile (epsilon 0.079 -> 0.091 only, after adding the middlebox
augmentation). Tolerance for rare stack types is understated. Evidence: v3 distortion run log; this file D3.

**A5. Implementation detail worth one sentence: compute distances in float64 by direct differences.** The
expanded form |x|^2 - 2x.c + |c|^2 in float32 left ~3e-4 of rounding noise, enough to make every exact match novel
against a radius-0 cluster (Windows hosts dropped to ~0 coverage until fixed). SPEC 9.4.1.

## B. Features

**B1. Features that identify hosts rather than stacks hurt under leave-one-host-out; the source port did.**
Every CIC Windows version uses Windows' default dynamic range (49152 to 65535) and every Ubuntu Linux's; one
Windows 7 host was configured to 1024 to 32767 (68% of its connections) and the bucket boundary at 61000 split
Windows' range at random (Windows 8.1: 22% above). Removing the feature: A1+A2 0.846 -> 0.914, Windows 7
0.388 -> 0.998 (2017 ref, v1 -> v2). Evidence: `results/eval_monday_ref2017` vs `results/eval_monday_v2_ref2017`;
SPEC 4.4.

**B2. Binary features of exact relations are brittle under small path changes.** `win_is_mss_mult` ("window is
an exact multiple of the MSS") flips for any MSS change, even 1 byte. A Linux SYN clamped from MSS 1460 to 1459 by
a middlebox moves 0.133 in the embedding (threshold ~0.09: flagged); with only that feature held at 1 it moves
0.000 (1459) to 0.016 (1200). The continuous window/MSS ratio carries the same information smoothly.
Evidence: analysis on `models/v3_mssmbox` (distances printed in session; to be reproduced in the v4 run).
Status: **confirmed in v4** (feature removed, FEATURE_VERSION 3): middlebox MSS clamping, share identified 0.45 -> 0.91 for encoder A1+A2, A1+B, A1+A2+B (A1 0.83: fails only at MSS 1200, its threshold is tight); Linux connections correct down to MSS 1200; Gower recovers the same way; undistorted unchanged (0.912-0.914, 11/12); side effect: A1+B under IP ID rewriting 0.56 -> 0.91; small cost: tunnel clamping A1+A2 0.76 -> 0.68. Evidence: `results/distortion_v2_ref2017` vs `results/distortion_v4_ref2017`, `results/eval_monday_v4_ref2017`.

**B3. Feature sets tie on CIC (about 0.91 each); this does not show that A1 suffices.** CIC Monday contains none
of the conditions A2/B target (TTL-64 imitators of the Windows layout, tools, distortion, forged SYNs). B decides
the spoofing result (D1). Evidence: `results/eval_monday_v2_ref2017` vs distortion results.

**B4. Tolerance is exactly what the augmentations encode.** Host-tunnel MSS clamping (window recomputed) was
tolerated (A1+A2+B correct for Linux down to MSS 1300); middlebox clamping (window unchanged) was not, because
it was never augmented. Adding it (v3) halved the embedding shift (0.32 -> 0.13) without bringing it under the
threshold, because of B2. Evidence: `results/distortion_v2_ref2017`, `results/distortion_v3_ref2017`.

**B5. TTL range (A2) is double-edged: it protects against imitators and reacts to a changed default TTL.** Under OS
tuning, A1 and A1+B kept more connections identified (correct 0.52 / 0.50) than A1+A2 / A1+A2+B (0.13 / 0.11),
because 4 of the 10 tuning scenarios change only A2 features (TTL range, ECN flag); B's TTL feature is the SYN->ACK
*difference*, which a changed default TTL leaves at 0. No feature set gave a wrong label; A2 sets flag instead of
identifying. The same TTL range is what separates real Windows from TTL-64 tools copying the Windows layout
(SPEC 5.2). Evidence: `results/distortion_v3_ref2017`, tuning group.

**B6. Fix brittleness in the features, not by training around it.** Teaching tolerance through augmentation (v3)
halved the shift caused by the yes/no feature (0.32 -> 0.13) but could not remove it: a jump from 1 to 0 cannot be
learned into a small change. With the feature neutralized, the model *without* the extra augmentation (v2) already
moved a clamped Linux SYN by only 0.001 to 0.019, the same as v3; the augmentation was then retired.

**B7. Do not teach tolerance to a signal that exposes forgeries.** v5 added the header changes p0f forgives as
middlebox effects (DF cleared, IP ID zeroed in SYN and ACK, ECN set/cleared). Linux with ECN switched on was then
identified by the A2 sets (0 -> 1.00) and tuning identification rose (A1+A2 0.13 -> 0.24), but SYN-only spoofing got
through more often (A1+B wrong labels 0.02 -> 0.24) and IP ID rewriting broke A1+A2+B (0.91 -> 0.12): zeroing the IP
ID taught the encoder that a step of 0 is "the same stack", weakening the SYN->ACK IP ID signal (E7). An augmentation
must only cover variation that never distinguishes a forged handshake from a real one. Evidence:
`results/distortion_v4_ref2017` vs `results/distortion_v5_ref2017`.

## C. Labels, ground truth and circularity

**C1. Labels derived from the traffic's own fields are circular.** JA4T databases and p0f use the same SYN fields
as the method's A1/A2 features; using them as ground truth grades the method against its own input.
Labels must come from documented testbed IPs (CIC) or from evidence outside the features.

**C2. Tool signatures from the literature, and which ones are circular.** ZMap: IP ID = 54321; Masscan:
ip_id = dst_addr XOR dst_port XOR seq (Durumeric, Bailey, Halderman, USENIX Security 2014, sec. 3); Mirai:
seq = destination IPv4 (Antonakakis et al., USENIX Security 2017, sec. 3); Nmap: no easily identifiable
characteristics (Durumeric et al. 2014). ZMap and Mirai use fields that are features (A2); Masscan's relation
uses only metadata (ISN, raw addresses, ports) and is therefore an independent label. SPEC 9.4.2.

**C3. Address anonymization disables address-based fingerprints, and 16-bit rules need two matches.** Masscan
and Mirai compare against the real destination address, so they cannot fire on MAWI (anonymized): 22
single-connection "Masscan" sources in 3.15 M connections, consistent with chance (~48 expected for a 16-bit
field). Requiring all packets of a source to match and at least 2 connections removed them; on the
non-anonymized honeypot 32 sources match Masscan on every packet. Evidence: `reference_labels.py` output.

**C4. Activity is not a stack: scanning behaviour must not name clusters.** A scan through an ordinary OS socket
carries that OS's stack. When behaviour named clusters, a 2017 macOS cluster became "scanner" and 5.7% of the
CIC Mac's connections (1,806) got a wrong label; with behaviour demoted to an attribute: 0%, conflicts 2-10 -> 0.
Behaviour still serves as an independent check: 54% (2026) / 61% (2017) of ZMap sources also behave like
scanners. Evidence: `results/eval_monday_v2_ref2017` before/after; SPEC 9.4.2.

## D. Results against baselines

**D1. SYN-only spoofing fools every SYN-based method; the encoder with handshake features exposes it.**
Attack success (labeled as the imitated OS): p0f, exact match, encoder A1 and A1+A2, random forest 100%; encoder
A1+B / A1+A2+B 2-3% (81-98% flagged); Gower with the same features 41% pooled over the three targets (68-84% for Windows/Linux targets, flagged for macOS).
The kernel's real ACK betrays the forgery: TTL change between SYN and ACK (Linux <-> Windows) and an implausible
ACK window read with the spoofed scale (Linux -> macOS). Full spoofing (SYN and ACK) fools every method: the limit
of passive fingerprinting. Supports the learned-combination argument (SPEC 7.2).
Evidence: `results/distortion_v2_ref2017`, `results/distortion_v3_ref2017` (identical for spoofing).
Caveat: best case for the attacker (template = most frequent real SYN of the target OS in CIC); assumes the
server offered window scaling.

**D2. Open-set clustering never gave a wrong label under OS tuning; the closed-set classifier did.** Fooled =
0.00 for exact match, Gower and the encoder in all ten tuning scenarios (changes to identity features are
flagged). Random forest: 81% of Linux connections with timestamps or SACK off labeled Windows; the Mac always
wrong. Evidence: distortion results, tuning group.
- Final setup (2026-12-13, all 32 hosts held out, same setup as path_AC; `results/final/tuning_AC`): Gower and
  the encoder still never fooled. The forest's errors move: Windows with timestamps on 0.89 fooled, Windows
  window scaling off 0.15, Linux TTL 128 and ECN on 0.01; Linux timestamps or SACK off and macOS TTL 128 now
  right. p0f is fooled too, rarely: Windows timestamps on 0.12, Linux window scaling off 0.01. Encoder A1+A2+B
  flags nearly every tuned connection (only Windows timestamps on 0.10 named); A1 names 0.77-0.88 of TTL/ECN
  changes (undistorted 0.84). The validation-era numbers above (CIC hosts, 2017 reference) are superseded.
  The run needed a guard in `distortion_eval.py` for a scenario that changed none of a host's connections.

**D3. A closed-set supervised model reaches full coverage by always guessing.** Random forest: coverage 1.000 on
known OSes, but the unseen Mac is 100% mislabeled (31,801 connections -> Windows, 75% of trees voting Windows on
its most frequent tuple, because its option layout starts like Windows'). Coverage counts any label given.

**D4. p0f is very strong on CIC, for two documentable reasons.** Family correct for all 12 hosts including the Mac
and Vista (its curated database covers that era; CIC has no path distortion); versions 0.64 (coarse labels such as
"Windows 7 or 8"). Under MSS/window distortion its family stays correct through **generic wildcard signatures**
(e.g. `g:unix:Linux:2.2.x-3.x`, window `*`), at reduced confidence (68,498 "Likely", 41,263 "Weak" verdicts) and
lost version precision. Report confidence/version, not only family. Evidence: `results/eval_monday_p0f`,
distortion p0f outputs.

**D5. Exact match collapses under any MSS change.** 0.09 correct (only the unseen Mac, counted as correct when
unnamed) for every MSS clamping scenario. Rename: "exact match (A1)", an ablation; no JA4T database is used.

**D6. Report SYN-only and full spoofing separately.** Pooled, the encoder with B shows ~0.51 attack success, the
average of 0.02 (SYN-only) and 1.00 (full); the meaningful numbers are the separate ones. Definitions used:
attack success = labeled as the imitated OS; any wrong label = attack success + other wrong labels;
flagged = novel or unnamed (detection signal). Gower with the same features: 0.41 SYN-only.

**D7. Disadvantage of p0f: some generic signatures are too easy to match, so scanner SYNs come out as Linux.**
- The ZMap SYN is MSS-only, window 65535, TTL 255, no DF, IP ID 54321.
- It matches `g:unix:Linux:2.2.x-3.x (barebone)`, sig `*:64:0:*:*,0:mss:df,id+:0`.
  - The wildcard MSS and window leave only the one-option layout to agree.
  - The missing DF (read as a middlebox) and TTL 255 above 64 are forgiven as a fuzzy match.
  - The result is Weak, but still a named OS.
- p0f.fp has an NMap SYN-scan signature, but none for ZMap or Masscan.
- Numbers:
  - MAWI 2017-07-03: all 16,432 connections the encoder names `scanner` get this label.
  - MAWI 2026 day 1: 1,985,672 f0p-linux vs encoder-scanner disagreements (label not broken down).
- It's the flip side of D4: the wildcards that keep the family right under distortion also accept crafted packets.
- The encoder separates scanners because the SYN bits (IP ID 54321) and TTL bucket are features.
- Caveat: both MAWI captures are in the encoder's reference set.
- Evidence: Telltale `docs/findings/os-coverage-2026-11.md` (`cli/examples/os_stats.rs`, f0p + tcpcluster from
  `models/v4_nomult`).

**D8. Fusion: full coverage, family always right, versions as honest sets.**
- Data: all labelled data, 1,100,351 connections in 56 captures (lab, CIC Monday, UNSW daily + IoT, IoT-23).
- Results:

  | method | OS given | family right | version set has truth | single version, right |
  |---|---|---|---|---|
  | f0p | 100% | 100% | 4% | 0% |
  | tcpcluster | 81% | 100% | 99.3% | 30.8% |
  | fusion | 100% | 100% | 99.3% | 29.2% |

- Version sets are short: mean size 1.5-2.7.
- The methods never contradicted each other on labelled data, so fusion's value there is:
  - f0p's coverage combined with tcpcluster's versions;
  - narrowing sets with the User-Agent: Windows 7 single-right 31%, Vista 90%.
- ja4t's single-example OS labels widen fusion's sets (lab single 20.8% vs tcpcluster 50.4%).
- Distribution names are versions: after fixing fusion to keep `android`/`ios` below the family, its single-right rate on Android rose from 15% to 95% (pooled 21.5% to 29.2%).
- Caveat: in-sample for the encoder (held-out hosts: D12).
- Evidence: Telltale `docs/findings/fusion-evaluation-2026-11.md`.

**D9. Checking the User-Agent's OS against the TCP stack catches real spoofing, with no false alarm on labelled data.**
- Fusion flags `os-inconsistent` when the application layer names another family than the stack.
  - It's judged on confidence alone: a self-reported claim is flagged but never believed.
- Labelled data: it fired 74 times in 1.1M connections, all genuine.
  - The UNSW Samsung Galaxy Tab (Android, Linux stack) sent an iPhone iOS 7.1.1 Safari User-Agent on 65 connections over 13 days.
  - An Android phone did the same on 9.
- Limits:
  - Blind on MAWI: the 96-byte snaplen keeps no User-Agent.
  - On CIC Friday, the attacks run on real hosts, so User-Agent and stack agree (0 flags).
  - The honeypot hour has too little HTTP (6 User-Agents, 1 flag: a Linux stack claiming Windows 10).
- More honeypot HTTP is needed to measure an attacker lie rate.

**D10. Which versions each method gets wrong.**
- **f0p (p0f.fp, 2012):**
  - every modern Linux is "2.2.x-3.x" and IoT Linux "2.4.x";
  - Ubuntu 12-16 are "3.11 and newer";
  - Windows 8.1/10/Vista are "7 or 8" (right only for 7);
  - Server 2025 is "NT kernel 5.x".
- **ja4t:** names single database examples: Debian 12 as "WSL Ubuntu 22.04", Server 2019/2022 as "Windows 10".
- **tcpcluster:** almost never names a wrong version. It merges look-alikes into sets:
  - Ubuntu 12/14/16; Windows 7/8.1/10; Fedora 44 + Ubuntu 26.04; Server 2019 + 2022;
  - macOS 15 + 26 (macOS 26 single 3%);
  - one miss: `{10|8.1}` lacks 7 for 8% of Windows 7;
  - single and right: Vista, Server 2025, Debian 12, Android, iOS.
- **The User-Agent**, when present, has the right version 99-100% of the time.
- Evidence: Telltale `docs/findings/fusion-evaluation-2026-11-per-version.md`.

**D11. Fusion against a plain majority vote (MAWI 2017, 2.44M connections).**
- **The scanner rule:** where a vote would call a ZMap/Nmap SYN Linux, fusion withholds the OS.
  - 24,468 connections (1.0%) in MAWI 2017; 11% of the first 5M packets of MAWI 2026.
- **Weights decide one-to-one ties:**
  - 68 decided (strong encoder vs weak p0f);
  - 93 left ambiguous (strong vs strong, 62.5% < 70%).
- Real conflicts are rare (161 of 180,045 multi-method connections): weighting is a safeguard. The scanner rule is the big effect.
- Same pattern verified on the lab: Server 2025's 40 f0p-FreeBSD vs encoder-Windows ties went to Windows, right every time.
- Evidence: Telltale `docs/findings/fusion-evaluation-2026-11.md`.

**D12. tcpcluster versions on seen vs unseen hosts: about 99% right in-sample, about half right on a held-out host.**
- The Telltale numbers (D8, D10) are in-sample: the export names clusters, anchors and the fingerprint set with every
  labeled host (SPEC 9.4.8), so each host is partly named by its own connections.
- Held out, the host's own tuples name nothing, and a version seen on only one machine can't be named (macOS 15,
  Vista, Server 2025, Debian 12).
- Same rule, same data (247,717 real connections, tiers A C, encoder A1+A2+B, epsilon 0.0554, 258 clusters). Version
  shares are among answered connections from hosts with a version label:

  | setting | OS given | family right | version set has truth | single version, right | wrong | set size |
  |---|---|---|---|---|---|---|
  | in-sample (seen host, = Telltale) | 1.000 | 1.000 | 0.995 | 0.298 | 0.005 | 2.18 |
  | host holdout (unseen host), Strong | 0.702 | 1.000 | 0.524 | 0.138 | 0.476 | 2.05 |
  | host holdout, Weak | 0.001 | 1.000 | 0.283 | 0.087 | 0.717 | 1.59 |
  | Telltale (D8, 1.1M connections, 55 captures) | 0.81 | 1.000 | 0.993 | 0.308 | - | - |

- By family (version set has truth / single right): in-sample linux 1.000 / 0.317, macos 1.000 / 0.520,
  windows 0.989 / 0.249; holdout linux 0.734 / 0.258, macos 0.000 / 0.000, windows 0.306 / 0.000.
- Path-changed copies (distort.py path group, 1.02M connections) behave the same: in-sample set 0.991, single 0.358
  (Strong); holdout set 0.569, single 0.167 (Strong), set 0.452, single 0.109 (Weak).
- The family never depends on the holdout (always 1.000 when answered); only coverage and the version do.
- For the thesis: quote D8 as the deployed model on traffic it was built from. For a new machine, quote the holdout
  numbers: a set containing the version half the time, a single right version about one time in seven.
- Evidence: `results/final/confidence_AC_vsplit/` (holdout), `results/final/confidence_AC_insample/`
  (`scripts/confidence_eval.py --in-sample`).

## E. Data and protocol

**E1. Reference era matters.** The CIC Mac's stack (window scale 1 / 3) is nearly absent from 2026 traffic (9 / 32
of 8,683 macOS-layout SYNs in the full day) but present in 2017 (325 / 375); CIC connections falling into some
reference cluster: 69% (2026) -> 99.8% (2017); Gower A1+A2 0.44 -> 0.91 (its hard TTL blocking found no TTL-128
Windows block in 2026 traffic, where the Windows layout appears mostly with TTL 64).
Evidence: `results/eval_monday_ref2026` vs `results/eval_monday_ref2017`.

**E2. With one host per OS, novel or unnamed is the correct answer, not a failure.** The Mac (and Vista at version
level) is always unseen under leave-one-host-out; with the 2017 reference its connections fall into macOS clusters
that would be named as soon as a second labeled Mac contributes labels. Identifying an OS requires >= 2 labeled hosts.

**E3. Versions are not separable on these features; set-valued names make that explicit.** Ubuntu 12/14/16 and
Windows 7/8.1/10 send identical tuples; version ceiling (each tuple -> its most frequent version, all labels
known): Linux 0.47, Windows 0.51 (A1) / 0.54 (A1+A2+B). Encoder with set-valued names: 0.999 correct with mean set
size 3.0 ("one of three versions"); random forest 0.387 picking a single version (forced guess).
Evidence: `results/eval_monday_v2_ref2017` version table.

**E4. Finer reference clusters trade naming coverage for precision.** The denser 2017 reference gave finer
clusters (264 vs 104, v1); Windows 7's tuples landed in a cluster only Windows 7 names, so coverage fell when it
was held out (before B1 removed the cause).

**E5. The TTL hop scenario is a control, not a test.** Features keep only the TTL range; LAN hosts send their
initial TTL, so 30 hops fewer never leaves the range and 0% of feature tuples change. It confirms hop count is
ignored but cannot separate methods.

**E6. Rebuilding SYNs from records is faithful.** p0f gives the same verdict on rebuilt SYN packets as on the real
packets for 1,799 of 1,800 connections; this is what makes p0f comparable on simulated distortions.

**E7. The SYN->ACK IP ID step is stack-specific, and it drifts across eras.** Linux: +1 in 98-100% (per-connection
counter; same in CIC, MAWI 2017 and 2026). Windows: small positive jumps from a host-wide counter (Windows 8.1/10
mostly +2..10, Windows 7/Vista mostly +11..100; MAWI 2017 Windows-layout TTL-128: 30% +1, 42% +2..10, 22% +11..100).
macOS: random per packet in 2017 (step > 1024 in 98%, CIC Mac and MAWI 2017) but **IP ID 0 in 98%** of macOS-layout
SYNs in MAWI 2026: a behaviour change inside the handshake features. Windows-layout traffic with TTL <= 64 behaves
like Linux in 2026 (85% +1 vs 47% for TTL-128 Windows-layout traffic), supporting SPEC 5.2 (not Windows); in 2017
it still looked Windows-like. Explains part of B's value (the kernel ACK keeps the real IP ID behaviour under SYN-only
spoofing) and the A1+B drop under IP ID rewriting (Windows' small step becomes a random, macOS-2017-like step).
Evidence: computed from `cic_monday.jsonl`, `mawi_20170703.jsonl`, `mawi_day1_isn.jsonl` (connections with a
completed handshake).

**E9. The hint can be fooled like a SYN-only method; read it with its difference list.** For SYN-only spoofs the
nearest lab-named member is the imitated OS in every flagged case (the SYN dominates the nearest-member search); the
listed differences (handshake: SYN->ACK TTL change, ACK window) are what reveal the forgery.
Evidence: `results/distortion_v5_ref2017` (hint columns).

**E10. "IoT device = Linux" is often false; device-to-OS labels need documentation, and signature agreement is not
evidence.** UNSW daily traces 2016 (30 hosts): the 5 hosts with an OS implied by the product all match it (MacBook and
iPhone `65535, scale 5, MSS,NOP,WS,NOP,NOP,TS,SOK`; 3 Android devices `65535, scale 6, MSS,SOK,TS,NOP,WS`). Of 23 IoT
devices, 15 show the Linux option order but 8 do not (e.g. Netatmo weather and LiFX `MSS,NOP,NOP,NOP`, Nest Protect, iHome,
Withings scale, Blipcare and SmartThings MSS only with TTL above 64 and no DF, HP printer its own layout). A device's
signature also isn't fixed by brand: Echo 2016 window 4380 scale 4, Echo Dot 2018 window 65535 scale 6. p0f calls some
MSS-only devices "Linux (barebone)" through a wildcard entry despite the TTL and DF, so it isn't a reliable check.
Evidence: `results/device_signatures_unsw/`, `results/device_signatures_iot23/`.

**E11. iOS and macOS, and Android variants, share one signature, so they behave like versions.** iPhone and MacBook send the
same SYN in the UNSW data; all three Android devices are identical to each other and share Linux's option order. The
same limit as E3 applies: the SYN identifies a stack family, not the product.

**E12. Check labeled hosts for scans before counting connections.** 94% of the UNSW MacBook's connections (69,622 of 74,020)
are one port scan of a LAN address on 2016-09-28 (65,532 destination ports, 6% handshakes overall); the SYN is the kernel's,
but per-connection metrics would be dominated by it. Evidence: `data/test/unsw-daily/records/unsw.jsonl`.

**E13. Window scale follows the machine's largest receive buffer, so it may not mark the OS version.** Debian 12 (kernel
6.1, `tcp_rmem` max 6291456) sends 64240, MSS 1460, scale 7; Ubuntu 26.04 (kernel 7.0, max 14493056) sends the same but
scale 8. Both scales are the smallest that fit that buffer in the 16-bit window field. Fedora 44 (kernel 7.1, 1.9 GB of
memory, max 14577344) also sends scale 8, so Ubuntu 26.04 and Fedora 44 send the same SYN. The near-equal buffers suggest
that on recent kernels the buffer follows memory (roughly memory/128) up to a cap, so scale would mark the VM's size more
than its OS: a hypothesis, to test by capturing one OS at two memory sizes. Scale 10 is the most common of scales 8 to 10
for this signature in MAWI (822, against 85 and 73 in the first 1.5 M records), which would fit a 32 MB cap.
Evidence: `data/test/lab/raw/*/manifest.json`, `data/test/lab/records/lab.jsonl`.

**E14. On IPv6 the same stack shows a different MSS and window.** Ubuntu 26.04: 64240/1460 on IPv4, 64800/1440 on IPv6, both
a whole multiple of the MSS, same options and scale. Labeled captures are therefore IPv4 only: that machine was captured
again with IPv6 off, and the first run's 5,071 IPv6 connections are not used or converted. The IPv4 signature was identical
in both runs. Evidence: `data/test/lab/ipv6_first_run/ubuntu2604-a/` (first run), `data/test/lab/raw/ubuntu2604-a/` (IPv4 run).

**E15. Window, MSS, scale and options alone don't identify Windows Server 2025; ECN and the IP fields do much of the work.** Its
SYN is 65535, 1460, scale 8, `MSS,NOP,WS,NOP,NOP,SOK`, TTL 128, DF, with ECE and CWR set on every SYN (ECN enabled by default in
its settings). In the first 1.5 M records of the training MAWI file, 522,619 share those four TCP values but have TTL <= 64, no
DF and no ECN, so they aren't this stack; only 121 match with ECN, TTL above 64 and DF. Evidence:
`data/test/lab/raw/server2025-a/`, `data/train/mawi/records/mawi_day1.jsonl`.

**E16. Window size separates the two Windows Server versions but not Windows from Linux, and CIC doesn't contain the newer signature.**
Server 2019 (build 17763) uses 64240, 1460, scale 8 on 6,784 of 6,792 connections, and Server 2022 (build 20348) on 5,418 of 5,431, with
every other SYN field the same apart from 3 connections without ECN, against 65535 on Server 2025. So the SYN can't separate 2019 from 2022, though the handshake ACK window can in these two captures (median 2,100,992 against 262,400 bytes; cause unknown, one VM each). Debian, Ubuntu and
Fedora use the same window of 64240 and differ in options and TTL. With the Windows options, TTL above 64 and DF, the first 1.5 M records of the
training MAWI file hold 501 with ECN and 233 without; the 2017 MAWI file holds 0 and 4,796, and CIC Monday and the UNSW daily
traces hold none. Both servers set ECN on every SYN, and both are OVH images, so whether that comes from the OS default or the
image isn't known yet. Evidence: `data/test/lab/raw/server2019-a/`, `data/test/lab/raw/server2022-a/`, `data/train/mawi/records/mawi_day1.jsonl`,
`data/reference/mawi-2017/records/mawi_20170703.jsonl`, `data/test/cic-ids2017/records/cic_monday.jsonl`.

**E17. Late SYN retransmissions were counted as new connections, with options macOS had dropped.** The extractor waited 10 s
for a reply and then emitted the connection; a retry with the same 4-tuple and ISN after that started a new record, and a
retry after a SYN-ACK the client never got did too. macOS keeps retrying for over a minute and drops WS and TS from later
retries, so the macOS lab captures showed 353 and 506 `MSS,SOK` records that are not a real first SYN (every first SYN had
the full options). Repeat records were 0.8% of the first 1.5 M records of the training MAWI file (86% without WS), 1.3% of
MAWI 2017, 0.8% of CIC Monday and of the UNSW daily traces. Fixed in `extract_connections.py` (`--retrans-window`, 130 s);
records extracted before the fix need re-extraction or the same de-duplication before final results. Evidence:
`data/test/lab/raw/macos15-a/`, `data/test/lab/raw/macos26-a/`, `data/train/mawi/records/mawi_day1_isn.jsonl`.

**E18. macOS from the CIC data doesn't describe current macOS: window scale changed, and ECN differs between versions.**
macOS 15 and 26 on GitHub runners (Apple-silicon VMs) send 65535, 1460, scale 6, `MSS,NOP,WS,NOP,NOP,TS,SOK,EOL`, TTL 64,
DF, IP ID 0. CIC's Mac uses scale 1 or 3, and MAWI 2017 mostly scale 5; in the first 1.5 M records of the training MAWI file the
lab signature appears 1,739 times. ECN is set on 9% of macOS 15 SYNs and 99% of macOS 26 SYNs (`ecn_initiate_out` 2
against 1), so ECN can't be a family feature for macOS. 1% of SYNs advertise window 0 (also seen 16 times in MAWI); 69 of
73 go to Apple's 17.0.0.0/8, so they come from Apple's services, not from the tools. `ingest_lab.py` drops traffic a
honeypot never receives: the runner's host gateway (DNS over TCP to 192.168.64.1, never answered), the OS's own vendor
network (macOS to 17.0.0.0/8: 212 and 151 connections), and the update-check step, since removed from the scripts. Evidence: `data/test/lab/raw/macos15-a/`, `data/test/lab/raw/macos26-a/`.

**E19. A backbone reference is mostly scanning, and an old year is needed for old stacks.** In the label-free reference clusters
(v4, 300,000 connections per MAWI file plus the honeypot hour), 70-87% of reference connections sit in clusters whose traffic
comes mostly from scanner-like sources; the largest cluster (36-48%) is option-less SYNs. A Windows-style signature (65535,
scale 8) forms a cluster of 19% (2017+2026) or 36% (2026 only) of the reference with 96% scanner share: Windows-stack bots or
tools copying the stack. With A1 alone it absorbs the ordinary Windows signatures; with A1+A2+B ordinary Windows clients form
separate small clusters (scanner share 0-12%), so A2/B separate "Windows scanning" from "Windows client". Windows 7/Vista
(window 8192) is 2.1% of the 2017+2026 reference and 0.05% of the 2026-only one, which is why the main reference keeps 2017.
MAWI 2017 brings scanners that randomize the window: 47,000 distinct JA4T strings against 14,600 for 2026, and Gower leaves
16-18% as noise against 4% (the encoder 3-4% in both). Richer feature sets split one OS into more small clusters (current
macOS: 1 cluster with A1, 8-11 with A1+A2+B, mostly by MSS). Evidence: `results/clusters_ref2017_2026/`, `results/clusters_ref2026/`.

**E20. On the merged test data the clustering methods never name the wrong family; coverage is limited by naming data,
not by accuracy.** First runs with frozen settings (v4, tiers A+C, 32 hosts, 2017+2026+honeypot reference). Family accuracy on
assigned connections is 1.00 for exact match, Gower and the encoder in every run and feature set; what is missing is unnamed
or novel. Leave-one-host-out, non-CIC hosts: coverage 0.80 (exact A1 = encoder A1), 0.66 (encoder A1+A2+B); random forest
1.00 coverage, 0.95 per-host accuracy (closed set, wrong on the IoT-23 hub). Hosts left unnamed are the only ones with their
stack: Vista, the CIC Mac, Debian 12 (the only scale 7 + window 64240 host), Hue. Learned tolerance adds nothing over exact
JA4T matching here, because hosts with the same OS send identical A1 strings. Leave-one-dataset-out: names hardly transfer
between datasets (non-CIC coverage 0.03 exact, 0.14 encoder A1), since each dataset holds its own stack generation (2017
Ubuntu/Windows, 2026 VMs, IoT firmware); the rest is unnamed, never mislabeled. This is the one place the encoder's tolerance
beats exact matching (Server 2019/2022 join the Windows cluster). Richer feature sets lower coverage by fragmenting stacks
and making rare tuples novel: Server 2025 (ECN) 100% novel and Server 2019 86% novel with A1+A2+B; with a 2026-only reference
A1+A2+B drops to 0.28, A1 is unchanged. The encoder's distinctive value is the closest-known-OS hint: a hint for 100% of
flagged connections, right for 86-99% (host holdout) and 60% (dataset holdout), where Gower gives a hint for 13-44% (always
right). No family is unseen in these runs, so family-level novelty is not tested by them. Evidence: `results/eval_merged_*`.

**E21. A hint without a distance limit turns the open-set method into a closed-set one; the encoder's distances cannot
fully separate "new version" from "new family".** With the frozen hint limit (0.9) the encoder gives a hint for 100% of
flagged connections, including 100% of a held-out family, all wrong: counted as answers, hints make the encoder behave
like the random forest (perfect on seen stacks, 0.62-0.69 right across datasets, always wrong on an unseen family). A limit
chosen on CIC only (`scripts/hint_thresholds.py`: largest distance with at most 1% of CIC unseen-family connections
hinted) gives 0.27-0.28 for the encoder's richer sets and 0 for A1. Right and wrong hint distances overlap (right
0.05-0.55, unseen family 0.23-0.68 for A1+A2+B; for A1 both start at 0.23), because training positives are distorted
copies of one tuple, never two versions of one family: the distance between Ubuntu versions is about the distance between
Linux and Windows. Gower never hints an unseen family at 0.9 and its hints are right on the host holdout, so for Gower the
limit is not binding. Report strict and +hints scores side by side; the hint limit is a post-freeze change (2026-11-04),
chosen on validation only. Evidence: `results/final/*/hints_*.csv`, `results/final/hint_thresholds.json`, notebook
section 9.

**E22. Family coverage comes from dropping the fields that vary between versions, not from an embedding.** Exact matching
on option layout + initial TTL + DF (K2, chosen on CIC only before scoring the test sets; post-freeze, SPEC 9.4.4) names
0.998 of the test connections with accuracy 1.000 (host holdout) and keeps 0.997 when a whole dataset is held out, where
JA4T keeps 0.031 and the encoder 0.14 (0.44 hinted). It matches p0f and the random forest on known families and, unlike
the random forest, names no held-out family. Window and MSS are what fragment a family across versions and networks.
Adding TTL and DF also protects the reference: JA4T would name 23% of the reference as an OS (scanner SYNs with
Windows-like window and options), K2 14%, K3 (no DF) 33%; no key names zmap / masscan / Mirai traffic. The one host left
unnamed is the IoT-23 Linux without timestamps (a layout no other labeled host has; p0f has a signature for it). Weakness:
three labeled families that already differ in TTL and layout make the unseen-family test easy; an OS sharing a known
layout would be named. Implication: a two-level design, coarse key for the family and encoder clusters for the version
and for new stacks within a family. Evidence: `results/final/coarse_select`, `results/final/coarse_AC_*`, notebook
section 11.

**E23. The family base key has been stable for about two decades; what changes between versions is window, scale and MSS.**
Every labeled version sends its family's base key (options / initial TTL / DF) in 97.4-100% of connections: Linux
`MSS,SACK,TS,NOP,WS / 64 / DF` from Ubuntu 12.04 (2012) to Ubuntu 26.04 and Fedora 44 (2026), Android included; Windows
`MSS,NOP,WS,NOP,NOP,SACK / 128 / DF` from Vista (2007) to Server 2025 (98.9%); Apple `MSS,NOP,WS,NOP,NOP,TS,SACK / 64 / DF`
from the 2016-17 captures (iOS, macOS) to macOS 26 (2025). p0f.fp (2012) already holds the same three layouts with
wildcarded window and scale (its generic "Linux 2.2.x-3.x" signature is the Linux base key), so a 2012 database still
matches 2025-26 stacks on these fields. Variants come from an added or removed option (timestamps on Server 2025: 1.1%;
TCP Fast Open; timestamps off on an IoT Linux) or a cleared DF: 2-6 small keys per family. Android and iOS share the
Linux and Apple keys (their kernels); telling them from desktops needs window and scale, i.e. the second level.
Argument: the family database needs updating only for variants; versions need new data. Gaps: no Windows 11 desktop
and no recent Android phone captured; lab hosts are default installs.
MAWI does not reproduce client OS market share, nor should it: among non-scanning SYNs to ports 80/443 that get a family,
MAWI 2026 is 77% Linux / 10% Windows / 14% Apple (82 / 8 / 10% of sources) against StatCounter October 2026 page views of
27 / 36 / 37% (Japan) and 47 / 29 / 24% (worldwide; Android counted as Linux, iOS as Apple). MAWI 2017 was 34 / 27 / 39%.
A transit link carries servers, bots, cloud hosts and NATed clients, and browsers increasingly use QUIC (UDP), which a TCP
SYN method does not see (consistent with 80/443 SYNs halving from 2017 to 2026; not measured). Only 57% of the 2026 80/443
SYNs get a family; the largest unnamed key is the Windows layout with TTL 64 and no DF (42% of the unnamed, 1,320
sources): Windows behind a box that rewrites TTL and DF, or crafted tools. That is the one place where the TTL / DF part of
the key is not stable. Evidence: `results/final/coarse_keys/`, notebook section 12; StatCounter
(gs.statcounter.com/os-market-share, .../all/japan, retrieved 2026-11-06).

**E24. Clustering within the family key changes nothing: the clusters already respect it, and versions are limited by
the data, not the clustering.** With `--partition k2` (HDBSCAN inside each options / TTL / DF group), version results
on CIC equal the unpartitioned run to about 45 of 51,000 connections (encoder A1+A2+B: set size 2.884 -> 2.882,
accuracy 0.9996 both); Gower is identical. Without partitioning, no A1+A2 or A1+A2+B cluster spans two K2 groups (A1,
which has no TTL / DF, has 2; A1+B has 1), so the partition is close to a no-op. The pre-registered rule (SPEC 9.4.5)
is met only by this rounding-level change for encoder A1+B / A1+A2+B; read as "no material effect", the partition is
not adopted. Leave-one-version-out separates the two cases: a held-out version whose tuple differs from every other
version's is not mislabeled in 98-100% of CIC connections (unnamed, sometimes novel) and 72-100% of test connections
(encoder A1+A2+B: 0.1% named wrong; Gower A1+A2+B: 19%); a held-out version with a tuple identical to another's (91%
of CIC, 34-59% of test connections) gets that version's name in 98-100%, which no method on these fields can avoid.
Device class works when seen: Android phones get `linux/android` (89-95% encoder, 100% exact), and once Android is held
out they come out unnamed, never as desktop Linux; the one iPhone is unnamed (97%), never "macOS". macOS 15 and 26
send identical A1 tuples and are named as each other. Evidence: `results/final/AC_{host,version}{,_k2}/`, notebook
section 13.

**E25. In CIC-IDS2017 the application layer carries OS version mostly through self-declared strings and installed
software, not through the stack.** Monday, the 12 labeled hosts, full payload (read-only check, nothing in the tool uses
it). SSH: all 11 client hosts send `SSH-2.0-JSCH-0.1.51` (the Java library of CIC's traffic generator), so there is no
OS signal; the one real stack is the server 192.168.10.50 (`OpenSSH_7.2p2 Ubuntu-4ubuntu2.2`, i.e. Ubuntu 16.04
exactly). TLS: the largest ClientHello fingerprint (25,615 connections) is Firefox 54, sent by Ubuntu 16 and Windows 7,
8.1 and 10 alike (Firefox carries its own TLS library); Ubuntu 12 and 14 share Firefox 31; only Windows' own TLS
(8.1, a little 10) is version-specific. Leave-one-host-out, a single forced answer per fingerprint, on seen versions
(Ubuntu 14 / 16, Windows 10): TCP SYN tuple right 0.01, TLS 0.11, TCP + TLS 0.63. The 0.63 comes from which browser
each lab image had installed, not from the OS. HTTP User-Agents state the Windows version outright (`Windows NT
10.0 / 6.3 / 6.1 / 6.0`, `Microsoft-WNS/10.0`), which is a label rather than a fingerprint. Consistent with the
literature: Anderson and McGrew (2017) reach 97.5% on minor versions only with TLS + HTTP over many sessions per host
(TCP/IP alone: about 55-62%); Fan et al. (2019): 84.7% with TLS + flow statistics against 54.7% with TCP only, under
session-level cross-validation (the same hosts in training and test), on mostly mobile versions, with Linux as a single
class. Evidence: `results/final/l7_check/` (`summary.txt`, `cic_l7.py`, `report.py`).

**E26. A supervised classifier's confidence goes the wrong way at version level, so a reject option cannot make it
open-set.** Random forest (A1+A2+B, as in evaluate.py) with "unknown" below a top-class probability t. Seen versions
(one host held out): CIC right 0.39 at t = 0 (Ubuntu 14 hosts all called Ubuntu 16, Windows 10 mostly 7 or 8.1),
because identical tuples split the vote; the top probability is only 0.4-0.6 even when right, so at t = 0.6 the
answered 24% are all wrong and at t = 0.8 nothing is answered. Unseen versions (whole version held out): the
look-alike version has no competitor, so random forest is confident when wrong (Fedora 44 -> Ubuntu 26.04 at 1.00,
macOS 26 -> macOS 15 at 0.93, Server 2022 -> 2019 at 0.93); at t = 0.8, 43% of test connections still get a wrong
version. The clustering methods leave 66% of those connections unnamed (encoder A1+A2+B). Evidence:
`results/final/rf_version/` (`rf_version.py`, `rf_version.json`).

**E27. SYN-only spoofing is detected by the handshake features, not by the embedding; an exact lookup does the same at
lower cost.** Final setup, one host held out, 2,000 connections per host and scenario. SYN-only spoof (SYN rewritten,
kernel ACK kept) flagged, CIC / test: K2 + encoder 0.99 / 0.98, K2 + exact lookup of the A1+A2+B tuple 0.99 / 0.97,
Gower A1+A2+B 0.59 / 0.64, K2 + TTL rule 0.72 / 0.59. p0f, exact JA4T, random forest and K2 alone are fooled 100%.
Real (undistorted) traffic flagged: lookup 0.016 / 0.157 against K2 + encoder 0.176 / 0.36 (the encoder flags known
tuples that sit in unnamed clusters); TTL rule 0.000 / 0.007. The TTL rule catches only spoofs that change the initial
TTL (Windows against Linux or macOS: 0.97-0.99; Linux against macOS: 0.00). Full spoof (SYN and ACK rewritten): every
method fooled (0.85-1.00). Shares are per host, then pooled. Not tested yet: whether the lookup's flags on path
changes (MSS clamping, TTL hops) cost more than the encoder's tolerance, which is the one place the embedding could
still help. Evidence: `results/final/spoof_AC/`, notebook section 14.

**E28. A random per-connection split measures recognising known devices: it removes the family coverage gap and
inflates version scores where the device carries its own tuple, but cannot beat the version ceiling.** Five random
folds over connections, same reference, naming and scoring as the host holdout. Family named (CIC / test): exact
0.71 / 0.80 -> 1.00 / 1.00, encoder A1+A2+B 0.69 / 0.66 -> 0.99 / 0.90, Gower 0.69 / 0.73 -> 1.00 / 0.99; K2 and
random forest already about 1.00 under the host holdout. Accuracy among named stays 1.000. So the unnamed share under
the host holdout is entirely devices whose tuple no other device sends. Version, single answer (random forest, or
one version picked from a cluster's set): CIC 0.46 (encoder 0.41, exact 0.39), the same as with the host holdout,
because Ubuntu 12/14/16 and Windows 7/8.1/10 send identical tuples; test 0.86 (encoder 0.79, exact 0.74), up from
about 0 for unseen versions, because each lab VM's version is its only host and partly its own tuple. Over all hosts
random forest reaches 0.61, the version ceiling (0.61-0.67). High version accuracy under random splits in the
literature (Fan et al. 2019: 10-fold over sessions) is therefore partly device recognition. Evidence:
`results/final/random_split/`, notebook section 15.

**E29. The encoder's value is tolerance to path changes: the exact lookup flags clamped real traffic, the encoder does
not.** Same setup as E27, real traffic distorted on its path (no spoof), share of connections flagged, CIC / test.
MSS clamping (middlebox or tunnel, 1200-1440): lookup 0.90 / 0.91 against undistorted 0.016 / 0.157; K2 + encoder
0.21 / 0.36 against 0.18 / 0.36 (unchanged on test; the only rise is tunnel 1200, where 0.48 of all hosts are
flagged). IP ID rewriting: lookup 0.08 / 0.74, K2 + encoder 0.18 / 0.44. TTL hops (5-30): no method changes, since the key
holds the initial-TTL bucket and the SYN-to-ACK TTL change. K2 alone, the TTL rule and p0f are unaffected by every
path change (flags 0-0.7%), but K2 alone and p0f cannot see a SYN-only spoof. So the choice is a trade-off on
the same features: the lookup has fewer false flags on unchanged traffic (0.016 / 0.157 against 0.18 / 0.36) but
mistakes most clamped connections for spoofs; K2 + encoder keeps a constant, higher false-flag rate that path changes
barely move, and detects SYN-only spoofs equally well (0.99 / 0.98). Its constant cost comes from known tuples in
unnamed clusters, not from the distortions. Evidence: `results/final/path_AC/`, notebook section 14.

**E30. The encoder detects spoofs as "not in a named cluster of this family", never as "looks like another family";
combining it with the lookup keeps its tolerance and the lookup's low false-flag rate.** Same setup as E27/E29
(`results/final/flag_variants_AC/`), CIC / test. Flagging only when the encoder names a *different* family
(k2+enc_strict) catches 0.00 / 0.00 of SYN-only spoofs: a spoofed tuple (one OS's SYN, another kernel's handshake)
never lands in a cluster named for the true family; it falls in noise or unnamed clusters. Flagging only when the tuple
is unseen AND the encoder disagrees (k2+enc_lookup, chosen on CIC): SYN-only spoofs 0.99 / 0.97, normal traffic
0.016 / 0.155 (encoder alone 0.18 / 0.36), MSS clamping 0.21 / 0.34 (lookup alone 0.90 / 0.91), IP ID rewriting
0.04 / 0.26 (0.18 / 0.44 and 0.08 / 0.74). It is at least as good as both on every scenario. The remaining 15.5% on
test hosts are lab tuples seen nowhere and in no named cluster: a genuinely new stack and a spoof look the same to
any check built on what has been seen.

**E31. The handshake ACK window is semi-stable: fixed for Linux, a narrow band for Windows and macOS, and different
between Windows Server builds whose SYNs are identical. It causes false flags, not missed spoofs.** The window in the
client's handshake ACK (scaled) is the connection's first receive-buffer advertisement: OS default, buffer settings and
application, not a fixed constant like the SYN window. Per host (labeled data, tiers A C): Linux, Android and IoT
send 1-5 values, one at 90-100% (the SYN window rounded to the scale step: 64240 -> 64,256, 29200 -> 29,312);
Windows 7-10 / Vista 12-22 values within 64-66 KB; macOS 12-20 values around 131 KB. Server 2019 (about 2.1 MB) and
Server 2022 (about 262 KB) differ by a factor of 8 with byte-identical SYNs and identical recorded settings (OpenStack,
Chrome, auto-tuning Normal); one VM per version, so a VM difference (virtual NIC) cannot be ruled out. Consequence:
Server 2019 lands at encoder distance 0.121 from its nearest named cluster (threshold 0.073) and Server 2025 at
0.066-0.072 (threshold 0.055), so 13% and 0.1% of their connections are in a named cluster (95.2% over all labeled
connections). Their real traffic is never flagged (the exact tuples are seen), but their path-changed traffic would be.
Spoofs are still caught, since the real kernel's TTL, ACK window and IP ID do not match the forged SYN; an attacker
who also forges the ACK is a full-stack spoof, which nothing catches. As a version signal it adds little: the best
possible single-version accuracy (each tuple names its majority version, in-sample upper bound) is 0.630 with the SYN
alone and 0.668 with SYN + handshake; all of the gain is Windows (0.545 -> 0.628): Server 2022 0.002 -> 0.990 and
Server 2019 0.999 -> 0.872 (separated by the ACK window), Windows 10 0 -> 0.28 and 8.1 1.00 -> 0.83 (same 64-66 KB
band, different value shares per CIC machine: likely application mix, not OS). Linux (0.671) and macOS (0.947)
unchanged. Confirming Server 2019 vs 2022 needs a second VM of each. Under a host holdout (exact key -> majority
version from the other hosts) the handshake adds nothing: right 0.116 (SYN key) vs 0.117 (SYN + handshake);
versions with 2+ hosts 0.266 vs 0.267, and the in-sample Windows 8.1 / 10 split vanishes (Windows 10 hosts 0.00 ->
0.01). For versions with a single host (never right under a holdout) the longer key turns wrong answers into no
match (wrong 0.78 -> 0.68, no match 0.22 -> 0.33): it names an unseen version less often. Per version, the ACK/SYN
window ratio is a crisp group signature (Linux 1.00, Android 1.34, macOS 2.01, Windows 7-10 / Vista 8.0, Server 2022
4.1, Server 2019 32.7, Server 2025 1.00), but within the groups that share a SYN the ACK distributions are
identical (Windows 7 / 8.1 / 10: p5 64,240, median 65,536, p95 66,048; Ubuntu 12 / 14 / 16; Debian 12 / Fedora 44 /
Ubuntu 26.04; macOS 15 / 26). Evidence: `results/final/ack_window/`, `models/v4_nomult/telltale/` (export), lab
manifests.

**E32. Anchors (labeled tuples in no named cluster, used only when the clusters give no name, within epsilon) cut
false flags on path-changed traffic without losing any SYN-only spoof.** Same setup as E30, anchors from the training
hosts only (`results/final/anchors_AC/`, variant `k2+enc_anchor`), CIC / test. SYN-only spoofs flagged: 0.990 /
0.971, identical to the check without anchors. False flags: normal 0.016 / 0.154 (was 0.016 / 0.155), MSS clamping
0.211 / 0.262 (was 0.212 / 0.335), IP ID rewriting 0.040 / 0.181 (was 0.040 / 0.258). The gain is on test hosts with
a neighbour among the training hosts: Server 2025 (MSS clamping -0.76, IP ID -0.98, covered by another Windows
Server's anchor), the UNSW Dropcams (-0.75 to -1.00), the Android devices (-0.05 to -0.11). Full-stack spoofs on
test hosts are flagged less (0.153 -> 0.085; macOS VMs imitating Windows 1.00 -> 0.03): the replayed Windows tuple
now matches a real Windows machine's anchor. That is the same effect as the fewer false flags, since a full-stack
spoof is a real stack; catching it before was the same mechanism as false-flagging an unusual real connection.

**E33. Strong (fingerprint hit) and Weak (encoder) answers are equally right on family; Weak is rare on real traffic
and mostly carries path-changed connections; the difference shows only at version level.** Deployed lookup order
(fingerprint, cluster, anchor) under a host holdout: the fingerprint set is the reference plus the other hosts' tuples,
names and anchors from the other hosts (`scripts/confidence_eval.py`, `results/final/confidence_AC/`, tiers A+C).
Real connections (247,717): Strong 0.702, Weak 0.001, no name 0.297; family right 1.000 for both. Version set contains
the true version: Strong 0.52, Weak 0.28. Path-changed copies (distort.py path group, 1.02 M): Strong 0.335, Weak
0.416 (cluster 0.388, anchor 0.028), no name 0.249; family right 1.000 for both; version right Strong 0.57, Weak 0.45
(anchor 0.17). The version numbers include versions with a single host, which a holdout can never name right (E28).
So the confidence level separates version reliability and how much the answer depended on the encoder's tolerance,
not family correctness; all held-out families here are known families, so an unseen family sharing a known layout
is not covered by this measurement.

**E34. Signature-labeled scanners never get an OS hint; the OS hints on scanning traffic go to sources labeled only by
behaviour, which a stack-level limit cannot separate.** Telltale's answer replayed from the exported files on the
export's reference sample (seed 0) and a fresh one (seed 1), 600,682 connections each
(`scripts/hint_scanner_threshold.py`, `results/final/hint_scanner/`). Scanner-signature connections (52,201: ZMap
52,012, Masscan 189): OS-named 0.000, OS hint at 0.2805 0.000; every hint distance is 0.417 (ZMap's IP ID 54321 puts
it far from every OS member), so the scanner-calibrated limit (<= 1% hinted) is 0.4166 and min(0.2805, 0.4166) leaves
the CIC limit unchanged. Sources that only behave like scanners (>= 100 destinations, 323,332): OS hint 0.42; other
reference 0.13. Behaviour cannot calibrate the limit (C4: a scan through an OS socket carries that OS's stack, so many
of those hints may be right). Tightening the limit instead would cost real hosts: flagged held-out lab connections
(AC_host) hinted 0.575 at 0.2805 (99.8% naming the true family) but 0.198 at 0.25. Crafted SYNs that resemble no
signature tool (e.g. MSS-only, TTL 255) are therefore not separable by a distance limit.

**E35. OS coverage on backbone traffic is inflated by one crafted SYN that copies Windows' option layout at TTL 64;
a check of the layout against the initial TTL removes it and flags no labeled host.** Telltale (v4_nomult export with
anchors, f0p, ja4t, scanner, fusion) on the 5M-packet MAWI 2026 slice, 750,480 SYN-started sessions: 292,452 are IPv4
SYNs with Windows' layout (mss,nop,ws,nop,nop,sok) received at TTL <= 64, from 3,624 sources (92% with scanner
behaviour), almost none completing a handshake. Windows sends at 128 and TTL only falls, so these left at 64. f0p
called them Windows NT 5.x, the tcpcluster hint Windows (encoder cluster 95, unnamed), and fusion Windows: 41.2% of
all sessions. In the labeled data (785,219 connections) each layout came from one family at one initial TTL (Windows
layout: 8 hosts, 128; the two Linux layouts: 23 and 2 hosts, 64; macOS: 6 hosts, 64). Rule (Telltale `scanner` method, `layout-ttl`, IPv4
only, `client` scanner only when no handshake completed), same binary with the rule on and off
(`D:\Documents\telltale-stats\layout-ttl-eval\`, `compare.txt`, `fusion_shares.txt`): MAWI 2026 fusion Windows
0.412 -> 0.022, scanner verdict 0.913 -> 0.934; MAWI 2017 432 sessions flagged, 393 claimed; honeypot 64 / 64
(Windows 0.105 -> 0.010); flagged on the 8 lab VMs, CIC Monday, CIC Friday (attacker and victim), IoT-23 and 20 UNSW
days: 0. IPv6 is excluded because its hop limit follows the router's advertisement (RFC 4861): before that, a UNSW
laptop's Windows SYNs over IPv6 at 64 were flagged (136 sessions, all completing the handshake, so never claimed).
p0f.fp lists Solaris 10 with the Windows layout at 64 (window 34 x MSS, scale 0); no such SYN is in either MAWI slice.

## F. Visualisation

**F1. A 2-D projection of the reference shows scanners, not stacks.** PC1 carries 88% of the variance (essentially
the window value of window-sweeping scanners; the two largest clusters hold 77% of reference tuples), so OS stacks
look mixed into grey clusters. In 32-D a CIC tuple sits at 0.000 from a member of its own cluster and 0.107
(Windows), 0.101 (Linux), 0.291 (macOS) from the nearest member of any other cluster. A local PCA on the
lab-named clusters (90% of their spread) separates the families cleanly.

**F2. The embedding is smooth in continuous fields.** A tool sweeping one field (the window) traces a
one-dimensional curve across the sphere (correlation of PC1 with the window -0.98 / -0.99).

## G. Training health (for the method chapter)

**G1.** NT-Xent loss ~1.8 (v2) / 1.75 (v3) at step 3000 against 6.93 for a collapsed model (log(2N-1), N = 512);
embedding spread stable (0.104 / 0.108): no collapse. Unique training tuples 68,557 -> 12,626 after the family cap.

**G2. One shared (masked) model vs one dedicated model per feature set: same conclusions, B sets more robust when
dedicated.** Undistorted results identical (0.912-0.914); feature-set ranking and spoofing result unchanged (SYN-only
wrong labels 0.01 dedicated vs 0.02 shared for the B sets); tunnel MSS clamping: A1+B 0.76 -> 0.91, A1+A2+B
0.84 -> 0.91 dedicated; A1 0.68 -> 0.60. Evidence: `results/*_v4ded_*_ref2017` vs `results/*_v4_ref2017`.

**G3. Contrastive loss values are only comparable within one feature set.** Dedicated models on the same data and
settings end at loss 1.96 (A1), 1.72 (A1+B), 1.47 (A1+A2), 1.26 (A1+A2+B): more distinguishing input features make
the "find your partner" task easier. A lower loss is not a better model for the task (the source-port feature
lowered the loss and hurt leave-one-host-out, B1). Evidence: `models/v4_dedicated_*.train.log`.

**E8. A "closest known OS" hint makes flagged connections useful without changing the verdict.** For flagged
connections of known-OS hosts, the nearest lab-named cluster member names the true family in 100% of cases (encoder
A1+A2+B, 2026 reference), with the differing fields listed (e.g. Vista: "closest Windows; differs in scale 2 vs 8,
ACK window"). For an unseen OS the hint is far and its difference list long (Mac -> "Windows" at 0.45 with options,
window, scale, TTL range and ACK window differing). Evidence: `hints_*.csv` in the evaluation results.

## H. Threats to validity collected so far

- CIC Monday: 12 hosts, one LAN, one day, 2017 operating systems; one Mac, one Vista.
- Distortion and spoofing are simulated (no real captures); grounded in the kernel source, p0f.fp, RFC 3168.
- Single runs; seeds and sensitivity not yet repeated. All settings were chosen on CIC Monday (validation) and frozen on
  2026-11-02, before any test dataset was scored; HDBSCAN parameters were kept at their starting values, not searched.
- The 100-address scan threshold was designed for a /8 darknet; a backbone link sees part of each scan.
- p0f results come from Telltale's f0p (matches p0f.fp with p0f's rules), not the original binary.
