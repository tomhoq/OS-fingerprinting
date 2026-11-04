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
