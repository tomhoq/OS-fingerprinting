# Data collection plan

Supervisor's guidance (2026-10-30): (1) add as many labeled TCP connections as possible from other datasets and
testbeds, looking in Zenodo; a documented device can stand in for an OS; (2) capture Linux, Windows and macOS on VMs,
at least 3 versions or instances each; (3) classify MAWI 2026 and compare the OS shares with published estimates.

## Principle: count hosts and stacks, not connections

CIC Monday has 132,691 labeled connections but only 203 distinct feature tuples from 12 hosts. More connections from
the same stacks add almost nothing. What helps: **more distinct machines per OS, newer OS versions, new families.**
Report results per dataset as well, and add a **leave-one-dataset-out** test to leave-one-host-out: it is a far stronger
test of generalization than holding out one machine of a testbed.

## Label quality tiers [record per host, report results per tier]

| Tier | Meaning | Example |
|---|---|---|
| A | OS documented for that machine | our VMs; CIC-IDS2017 IP table |
| B | OS documented for a group, machine mapped by address range or role | CSE-CIC-IDS2018 departments |
| C | Device model documented, OS looked up in vendor documentation | a NAS whose firmware is documented as Linux |
| D | Device model only; OS unknown | smart plug, PLC: label as `iot/<device>` or `ics/<device>`, **no OS assumed** |

Device-to-OS assumptions are the risk in this step. Many IoT and ICS devices don't run a general-purpose OS stack (lwIP,
vendor RTOS), so "camera = Linux" may be false, and a wrong label directly damages naming and accuracy. Tier D devices
still add value: a richer set of named clusters, and open-set tests. Never infer a label from TTL or options (circular,
SPEC 5).

**Emulated testbeds:** devices emulated in containers or VMs (e.g. Gotham, ICSSIM) expose the **host's** Linux stack, not
the device's. A label such as "PLC" would then be wrong for the SYN. Use only with the host OS as the label, or skip.

## Screen for any new dataset

In this order; a dataset failing one is out, or kept only for side analyses:

1. **Raw packets,** not only flows (flows lack option order).
2. **TCP SYNs sent by the labeled device.** The method's unit is a TCP connection: no TCP means no records (e.g. 6LoWPAN
   captures), and a device that only receives connections gives nothing.
3. **Real stacks,** not emulated.
4. **A host identity** that maps to a device or OS (IP or MAC table, per-device files).

## Candidate datasets (checked 2026-10-30)

### Usable: packets with identifiable hosts

| Priority | Dataset | What it adds | Host labels | Access | To verify before use |
|---|---|---|---|---|---|
| 1 | [UNSW 20 daily traces](https://iotanalytics.unsw.edu.au/iottraces.html) | **2 Android phones, iPhone, MacBook, MacBook/iPhone, Galaxy Tab, HP printer, laptop**, plus about 20 IoT devices; older devices | Tier C (family from device; versions unknown) or D, by MAC in [List_Of_Devices.txt](https://iotanalytics.unsw.edu.au/resources/List_Of_Devices.txt) | direct download | needs MAC-based labeling in the extractor; TCP volume per device; the "MacBook/iPhone" entry is ambiguous; "Laptop" has no OS |
| 2 | [UNSW-IoTraffic](https://datadryad.org/dataset/doi:10.5061/dryad.w0vt4b94b) | 27 real IoT devices, 203 days, per-device pcaps `<DeviceName>_<MAC>.pcap`, 95.5 M packets | Tier C/D: device name and MAC in `device_pcap_summary.csv`; no OS stated | Dryad, about 28 GB (separate pcaps archive) | whether devices initiate enough TCP |
| 3 | [CICIoT2023](https://www.unb.ca/cic/datasets/iotdataset-2023.html) | 105 devices, PCAP folder; idle traffic captured per device by MAC | **mapping not found**: check the Supplementary folder and the paper's device table by hand | form (server error when tried) | device list, benign per-device traffic |
| 4 | [CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html) | Windows 7, Vista, 8.1, 10; Ubuntu 16 server, with a host table | Tier A | CIC form | **same lab family as CIC-IDS: not independent hosts or stacks** |
| 5 | [5G-NIDD](https://arxiv.org/pdf/2212.01298) | real Android phone (Motorola Moto g50) benign traffic | Tier A | check paper | **rare source of a labeled phone**; 5G path may alter MSS |
| 6 | [IoT-23](https://zenodo.org/records/4743746) (Zenodo) | benign real devices: Hue Bridge 192.168.1.132, Echo Dot 192.168.2.3, Somfy lock and gateway 192.168.1.158 ([v2 table](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/), work in progress) | Tier D: no OS stated; label `iot/<device>` | 21.5 GB for the whole archive | whether single captures can be downloaded; 3 vs 8 benign captures |
| 7 | [IEC 104 IDS](https://zenodo.org/records/7108614) (Zenodo) | 7 industrial entities, 1 HMI | Tier D | Zenodo | real or emulated devices |

Other ICS candidates: [ICS Dataset](https://zenodo.org/records/17165850) (Zenodo; ICSSIM **emulator**: see warning),
[HyGrid-ICS](https://github.com/Furkanyolcu/HyGrid-ICS), [Cyber4OT](https://www.sciencedirect.com/science/article/pii/S2352711025001633)
(96 pcapng traces, PLCs, SCADA, HMI). [Gotham](https://zenodo.org/records/14502760) (Zenodo) is **emulated**.

Deprioritized: [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html). It has raw pcaps (486 GB in total; `pcap.zip` per
day 38.5 to 59 GB, `logs.zip` about 0.2 GB) and many machines, but it comes from the same lab and OS generation as CIC-IDS2017, so it
adds machines rather than new stacks. Sources disagree on its exact OS list; check the logs if it's ever used.

### Not usable directly: flow records, not packets

| Dataset | Size | Labels | Why not directly |
|---|---|---|---|
| [Hulák, Bartoš, Čejka: Transferability of TCP/IP-based OS fingerprinting models](https://zenodo.org/records/14703490) (Zenodo, CESNET, Sept 2024; IFIP Networking 2025) | 42.7 M flows, 25,231 devices; 281 MB zip; CC BY 4.0 | Android, iOS, Linux, macOS, Windows (user agent, SNI, reverse DNS, Shodan; local set from DHCP logs) | has window, MSS, options **as a bitfield**, rounded TTL, SYN size; no option order, no window scale listed, so it doesn't fit A1 |
| [Laštovička et al.: Passive OS Fingerprinting Revisited](https://zenodo.org/records/7635138) (Zenodo) | 109,663 flows; 22.9 MB; CC BY 4.0 | Windows, Android, iOS, Mac OS X, Linux (user agent) | has window, window scale, MSS, TTL; no option order |

Still valuable: (a) **closely related work to cite and compare with**; (b) independent per-OS distributions of window, MSS
and TTL from recent real networks, a sanity check on our named clusters, including Android and iOS; (c) **worth emailing
the CESNET authors** to ask whether SYN option order and scale can be exported from their raw data.

## VM captures

Protocol and scripts in [`capture/`](../capture/README.md). Limits: macOS VMs are only licensed on Apple hardware; clones
repeat one stack, so different hypervisors or physical machines are better second instances.

**Gap: phones.** StatCounter's largest category is Android, and iOS is third, and neither is covered by the three
desktop families. The UNSW daily traces contain a few (older) phones, but current ones still need capturing. Android's stack may differ from desktop Linux (p0f lists it separately), and iOS's from macOS. An iOS
simulator uses the Mac's own stack, so it can't stand in. Options: capture a few real phones on a Linux hotspot, and
5G-NIDD for Android. Without phones, step 3 below can't be interpreted.

## MAWI 2026 proportions check

**What it can and cannot show.** It's a plausibility check of the whole pipeline on real traffic, **not an accuracy
measure**. Published shares and MAWI measure different things:

| | StatCounter | MAWI link |
|---|---|---|
| Unit | web page views on sites using its tracker | TCP connections or source hosts |
| Population | people browsing | scanners, servers, bots, crawlers, CDNs, and people |
| Geography | selectable (worldwide, Japan) | a single WIDE transit link |
| Devices behind NAT | counted per view | merged into one source address |

Most raw MAWI traffic is scanning: about 70% of connections in the 2026 trace come from sources meeting the behaviour
rule. So the raw share would say little about OS popularity.

**Mapping to TCP-stack families.** The September 2026 snapshot gives roughly: Android 42.5%, Windows 29.0%, iOS 19.5%,
OS X + macOS 6.4%, Linux 1.7% ([StatCounter](https://gs.statcounter.com/os-market-share); re-check the live page when
quoting). Grouped by stack: **Linux-like (Android + Linux) about 44%, Windows about 29%, Apple (iOS + macOS) about 26%.**

**Procedure, to fix before looking at results:**
1. Name clusters with all labeled data (needs modern stacks; see the pilot below).
2. Use the A1+A2 model: only about 2% of MAWI connections have a handshake, so B would be missing almost everywhere.
3. Restrict to likely web clients: destination ports 80 and 443, excluding sources with scanning behaviour or a tool
   signature.
4. Count **per source host and per connection**; report the unnamed share next to the family shares (it's part of the result).
5. Compare with StatCounter (worldwide and Japan, same month: the trace timestamps are September 2026), with bootstrap
   intervals over source hosts.
6. Run **p0f on the same SYNs** as a second opinion.

Expected bias, stated in advance: Linux over-represented (servers, cloud, crawlers), phones under-represented if NAT or
missing labels hide them. A sensible outcome is the same order of magnitude and an explainable direction of error.

**Pilot (v2 encoder, A1+A2, CIC naming only, all reference traffic, no filtering):** unnamed 93.1%, scanner 6.5%,
Windows 0.2%, Linux 0.1%. With only 2017 stacks naming clusters, almost nothing in 2026 traffic gets an OS. The check
is meaningless until current stacks are labeled. Evidence: `results/eval_monday_v2_ref2026/clusters_encoder_A1_A2.csv`.

## Order of work

1. 10-minute pilot of the capture scripts on one machine per family, then full captures.
2. Ingest; evaluate old CIC + lab (leave-one-host-out, leave-one-dataset-out).
3. UNSW daily traces (phones, laptops, IoT; add MAC labeling), then UNSW-IoTraffic, IoT-23 and CICIoT2023 (labels by tier).
4. Phones.
5. MAWI proportions check.

The encoder stays trained on unlabeled data: labeled datasets only name clusters and test (SPEC 5).
