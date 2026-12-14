# SPEC: Clustering embedded TCP handshake features

Specification of the novel fingerprinting method in the thesis *An Extensible Passive Fingerprinting Framework for Honeypots*. It serves two readers:

1. **Claude Code (or any developer)** implementing or changing the method. Sections marked **[MUST]** are hard rules; **[TODO]** marks parts not yet built.
2. **The thesis author**, as the record of implementation choices and their rationale (method chapter, evaluation chapter, threats to validity, future work).

When code and this spec disagree, fix one of them in the same change. Never let them drift.

---

## 1. Purpose and scope

**Problem.** Industry passive fingerprinting (p0f, JA4T, Satori, huginn-net) matches exact signatures. One changed field (MSS clamped by a VPN, a different hop count, a tuned window) produces a miss, and SYN-only methods cannot notice a SYN that contradicts the rest of the handshake.

**Method.** Each client TCP connection is turned into a feature vector from its SYN and handshake reply. A small encoder, trained with self-supervised contrastive learning on unlabeled traffic, maps it to a 32-dimensional embedding in which connections from the same stack lie close together regardless of path effects. HDBSCAN clusters the embeddings; clusters are named by the labeled connections they contain; connections far from every cluster are reported as novel instead of being forced into a label.

**Output per connection:** cluster id, cluster label (OS family, optionally version or tool), confidence, novelty flag.

**Scope decisions [MUST]:**

- **Purely passive.** No probes, no manipulation of the honeypot's own responses. (The SYN-drop RTO mode was considered and rejected; see section 13.)
- **Unit = one client-initiated TCP connection**, not a packet and not a flow.
- **Client side only.** Server SYN-ACKs are not fingerprinted by this method.
- **Network-layer and transport-layer features only** (OSI L3 and L4). Link-layer features are unavailable because attackers are remote.

---

## 2. Components

| Component | File | Status |
|---|---|---|
| Reference extractor: pcap/pcapng to connection records | `scripts/extract_connections.py` | done |
| Coverage summary of records | `scripts/summarize_jsonl.py` | done |
| Encoder training and embedding | `scripts/train_encoder.py` | done |
| Synthetic data for smoke tests only | `scripts/make_synthetic.py` | done |
| Reference labels for unnamed clusters (cited scanner signatures, behaviour) | `scripts/reference_labels.py` | done |
| p0f baseline (scoring), pcapng to filtered pcap | `scripts/baseline_p0f.py`, `scripts/filter_pcap.py` | done |
| Lab capture kit; ingest with sanity checks | `capture/`, `scripts/ingest_lab.py` | done, not yet run on real captures |
| Distortion and spoofing scenarios; experiment runner | `scripts/distort.py`, `scripts/distortion_eval.py` | done (simulation) |
| Clustering, labeling, open-set evaluation, baselines | `scripts/evaluate.py` | done for 9.5 #1–2; #3–6 **[TODO]** |
| Rust extractor and featurizer | framework | **[TODO]** |
| Rust adapter (ONNX inference, cluster assignment) | framework | **[TODO]** |

Pipeline:

```
pcaps ─> extractor ─> records.jsonl ─> train_encoder.py ─> models/<name>/ (encoder.onnx, meta.json, test_vectors.json)
                                    └> evaluate.py: embed ─> HDBSCAN ─> label clusters ─> metrics
```

### 2.1 Project layout

Scripts are run from the project root (`python scripts/<name>.py ...`). Default paths assume this.

```
SPEC.md                  this file
requirements.txt         pinned dependencies (section 11)
scripts/                 all code; evaluate.py imports featurize() from train_encoder.py
docs/                    thesis_lessons.md: general findings with evidence and result paths, for writing the thesis
capture/                 scripts and protocol for labeled lab captures (Linux, Windows, macOS)
notebooks/               explore_evaluation.ipynb: visual walk-through of data, embeddings, one fold and results (reuses evaluate.py)
data/                    not versioned
  train/<dataset>/       unlabeled training data (MAWI, honeypot captures)
    pcap/                raw captures
    records/             extractor output (JSONL)
  validation/<dataset>/  tuning and stopping only (ToN_IoT or held-out CIC hosts)
  test/<dataset>/        evaluation only (CIC-IDS2017, cross-network ToN_IoT), plus labels.csv
  reference/<dataset>/   unlabeled traffic used only as clustering reference (e.g. MAWI 2017-07-03, same week as CIC)
  synthetic/             make_synthetic.py output, smoke tests only
models/<name>/           one directory per trained model (encoder.pt, encoder.onnx, meta.json, test_vectors.json)
results/                 reported outputs: summaries/, evaluation runs
```

The split of `data/` by role (section 5) is the guard against leakage: nothing under `data/test/` or `data/validation/` is ever passed to `train_encoder.py train --train` [MUST].

---

## 3. Connection records

### 3.1 Extraction rules [MUST]

1. A TCP packet with SYN set and ACK clear starts a record, keyed by the 5-tuple (client IP, client port, server IP, server port).
2. Retransmitted SYNs (same key, same ISN, no SYN-ACK yet) are ignored: the **first** SYN is kept.
3. A new SYN with a different ISN on an open key closes the old record (port reuse).
4. The server's SYN-ACK (ACK number = ISN + 1) sets `synack = true` and records whether the server offered window scaling.
5. A server RST before any SYN-ACK (closed port) ends the record with `hs = null`.
6. The client's first packet after the SYN-ACK: RST gives `outcome = "RST"`; ACK gives `outcome = "ACK"` with its window, TTL and IP ID.
7. `ack_window_bytes = window << client_wscale` **only if both** the client and the server sent window scaling; otherwise the raw window.
8. After `timeout` seconds (default 10) without a reply: `outcome = "NONE"` if a SYN-ACK was seen, else `hs = null` (server never answered, handshake unknown).
9. `--syn-only` mode (input pre-filtered to SYN/RST packets) always emits `hs = null`, because the handshake ACK cannot be kept by a stateless filter.
10. IP fragments are skipped. Compressed captures (gzip, bz2, xz) are read transparently.

### 3.2 Schema

One JSON object per line. Only `syn` is required by training.

```json
{
  "conn_id": "client:port->server:port@ts",
  "host": "client IP",        "label": "optional, eval data only",
  "ts": 1789966800.25,        "dst": "server IP",  "dport": 443,  "isn": 2864551234,
  "syn": {
    "window": 64240, "mss": 1460, "wscale": 7,
    "options": ["MSS","SOK","TS","NOP","WS"], "eol_pad": 0,
    "ttl": 52, "df": true, "ipid": 1000, "ece": false, "cwr": false,
    "ts_val": 123456, "ts_ecr": 0,
    "urg_ptr_no_flag": false, "ack_nonzero": false, "reserved_bits": false,
    "payload_len": 0, "isn_eq_dst": false, "sport": 40000
  },
  "hs": {"outcome": "ACK", "ack_window_bytes": 64256, "ack_ttl": 52, "ack_ipid": 1001}
}
```

- Option tokens: `MSS NOP WS SOK TS SACK TFO MPTCP OTHER`, in wire order. EOL is excluded; the number of bytes after EOL goes to `eol_pad`.
- IPv6: `df` and `ipid` are `null`; `ttl` holds the hop limit.
- `host`, `label`, `ts`, `dst`, `dport`, `isn`, `mac`, `conn_id` are **metadata, never features [MUST]**. `mac` appears only with `--labels-mac`, which sets label and host from the SYN's source MAC. `isn` (client initial sequence number) is kept only for scanner fingerprints that need it (Masscan, 9.4.2).

---

## 4. Features

Three groups. All numeric transforms are **fixed formulas with no learned statistics [MUST]**, so the Rust featurizer can reproduce them bit for bit. Any change to a formula, vocabulary or group bumps `FEATURE_VERSION` in `train_encoder.py` and invalidates trained models.

### 4.1 A1: core SYN features (always present)

Equivalent to the information in JA4T (`window_options_mss_wscale`), so A1 results compare directly with JA4T.

| Feature | Encoding |
|---|---|
| Option layout | token ids, max 12, padded with PAD; empty layout = single EMPTY token |
| `win_norm` | window / 65535 |
| `win_per_mss_log` | log2(1 + window / mss) / 7 (0 if MSS absent) |
| `mss_log` | ln(mss) / ln(65535) (0 if absent) |
| `mss_absent` | 1 if no MSS option |
| `shift` | categorical 0 to 14, 15 = window scale option absent |

Rationale: the window is encoded both absolutely and relative to the MSS because several stacks derive the window from the MSS; the relation survives MSS clamping while the absolute value does not.

### 4.2 A2: extended SYN features (optional, presence bit)

| Feature | Encoding | Note |
|---|---|---|
| `ttl_bucket` | categorical: ≤32, ≤64, ≤128, ≤255, missing | initial TTL; hop count discarded |
| `df` | binary | weak among modern OSes |
| `ipid_zero` | binary | weak among modern OSes |
| `ecn_setup` | ECE and CWR both set on SYN | mostly an Apple hint |
| `ts_val_zero`, `ts_ecr_nonzero` | binary | anomalies, tool indicators |
| `urg_ptr_no_flag`, `ack_nonzero`, `reserved_bits`, `payload_in_syn` | binary | p0f-style quirks |
| `eol_pad` | min(bytes, 8) / 8 | |
| `isn_eq_dst` | ISN equals destination IPv4 | crafted-packet tell (Mirai) |
| `ipid_54321` | IP ID = 54321 | crafted-packet tell (ZMap) |
| `present_a2` | 1 if A2 is used | |

Expectation to state in the thesis: A2 adds little for separating modern Linux, Windows and macOS (DF and IP ID behave alike), and more for separating real stacks from tools and legacy devices. TTL is the exception and is strongly discriminative; JA4T deliberately omits it.

### 4.3 B: handshake features (optional, presence bit)

| Feature | Encoding |
|---|---|
| `hs_outcome` | categorical: ACK, RST, NONE, missing |
| `ack_bytes_log` | log2(1 + ack_window_bytes) / 30 (outcome ACK only) |
| `ack_ratio_log` | clamp(log2(ack_bytes / syn_window), −4, 8) / 8 |
| `ack_win_absent` | 1 if no ACK window |
| `ttl_change` | clamp(ack_ttl − syn_ttl, −8, 8) / 8 |
| `ipid_change` | categorical: 0, +1, ≤1024, larger, missing |
| `present_b` | 1 if B is used |

Purpose by feature: `hs_outcome` separates real stacks from stateless scanners; the ACK window and its ratio to the SYN window identify stack behavior; `ttl_change` and the window ratio expose a forged SYN followed by a kernel-generated ACK (consistency features, see section 9.4).

### 4.4 Excluded features [MUST NOT]

**Window is an exact multiple of the MSS (`win_is_mss_mult`, removed in FEATURE_VERSION 3).** A yes/no feature flips for any MSS change, even 1 byte: a Linux SYN (window 20 x MSS) clamped by a middlebox moved 0.133 in the embedding (above the assignment threshold, so flagged) whatever the new MSS; with only this feature held constant it moved 0.001 to 0.019. The continuous `win_per_mss_log` carries the same information smoothly. Binary features of exact relations are brittle under small path changes.

**Source port (removed in FEATURE_VERSION 2).** The bucketed source port was in A2 until version 1. On CIC Monday it separated *hosts*, not versions: every CIC Windows version uses Windows' default dynamic range (49152 to 65535) and every Ubuntu Linux's (32768 to 60999), while one Windows 7 host was configured to 1024 to 32767 and the bucket boundary at 61000 split Windows' default range at random (Windows 8.1: 78% / 22%). Under leave-one-host-out such host-specific values create clusters only that host names, so A1+A2 lost exactly those shares of coverage (Windows 7: 0.68, Windows 8.1: 0.22). NAT also rewrites ports. Recorded as an ablation (v1 vs v2 results).


IP addresses, raw ports, **source port ranges** (removed in `FEATURE_VERSION` 2, see below), raw sequence and ACK numbers, checksums, raw timestamp values, hop count, payload content, IP-header ECN bits (rewritten by the path), and retransmission timing (RTO; unavailable in public datasets and needs active intervention).

---

## 5. Data and roles [MUST]

| Role | Data | Rule |
|---|---|---|
| Training (unlabeled) | honeypot captures (own OVH honeypot, supervisor's traffic) + MAWI backbone traces | any unlabeled data not used in evaluation |
| Validation (tuning, stopping) | ToN_IoT or a few CIC-IDS2017 hosts set aside | never used for final numbers |
| Test | CIC-IDS2017, leave-one-host-out | untouched until final evaluation |
| Cross-network test | ToN_IoT (if not used for validation) | |
| Labeled, naming and test (being extended) | CIC-IDS2017 plus lab VMs and further testbeds; labels by quality tier, see `docs/data_collection_plan.md` | never train the encoder on them; report per dataset and tier |
| Reference (clustering, unlabeled) | MAWI sample + honeypot captures set aside for evaluation (`data/test/honeypot/`, currently `http-hp-20260928-23`) | honeypot captures used here are never used to train the encoder |

- **Never train the encoder on evaluation data**, labeled or not. Leakage would make leave-one-host-out results optimistic.
- Labels come from documented testbed IPs, never from the traffic itself (that would be circular).
- Only client SYNs from labeled hosts are labeled. Exclude: the CIC domain controller (OS undocumented), the ToN_IoT web targets (DVWA, OWASP Shepherd, Metasploitable 3), and the compromised CIC Vista host during its Thursday afternoon scan (nmap packets, not Vista's stack). Attacker traffic inside attack windows is labeled as tool traffic or excluded.
- Check every dataset for configuration shortcuts that leak labels (example from the literature: Kali identifiable in nPrint data only because of a TTL of 126). Sanity check per labeled host: TTL bucket and option layout distribution must match its documented OS.

### 5.1 CIC-IDS2017 label table (victim network, from the dataset page)

| IP | OS | | IP | OS |
|---|---|---|---|---|
| 192.168.10.50 | Ubuntu 16 (web server) | | 192.168.10.9 | Windows 7 Pro 64-bit |
| 192.168.10.51 | Ubuntu 12 (server) | | 192.168.10.5 | Windows 8.1 64-bit |
| 192.168.10.19 | Ubuntu 14.4 32-bit | | 192.168.10.8 | Windows Vista 64-bit |
| 192.168.10.17 | Ubuntu 14.4 64-bit | | 192.168.10.14 | Windows 10 Pro 32-bit |
| 192.168.10.16 | Ubuntu 16.4 32-bit | | 192.168.10.15 | Windows 10 64-bit |
| 192.168.10.12 | Ubuntu 16.4 64-bit | | 192.168.10.25 | macOS (version unknown) |

Attackers: Kali 205.174.165.73; Windows 8.1 at 205.174.165.69 to 71. External attacks are NATed through the firewall (205.174.165.80 / 172.16.0.1); label those only inside documented attack windows.

### 5.2 Observed data properties (MAWI, one day, 3.15 M records)

Recorded because they drive implementation choices and belong in the thesis (source: `results/summaries/mawi_day1_summary.txt`):

- 71,563 unique feature tuples; 48,100 hosts; handshake known for only 2.2% (backbone asymmetry and scans to silent addresses), so group B comes mainly from honeypot data.
- The MSS-only layout alone produced 58,662 unique tuples: scanners randomizing header fields defeat deduplication. Motivates the family cap (6.2).
- The Windows option layout appeared in 1.26 M records, 95.6% with initial TTL 64, i.e. mostly not Windows. A layout-only method (JA4T) cannot distinguish this traffic from real Windows; TTL (A2) can.

---

## 6. Preprocessing [MUST]

### 6.1 Deduplication

Training records are deduplicated on the exact featurized tuple **of the active feature set**. Under A1 only, records differing only in A2 or B features are merged. Rationale: identical inputs in one batch would act as false negatives in the contrastive loss.

### 6.2 Family cap (implementation choice, not evaluated)

After deduplication, unique tuples are grouped by family = (option layout, TTL bucket). Families larger than `--cap-per-family` (default 3200) are randomly subsampled to the cap. Rationale: tools that randomize header fields create thousands of unique tuples from one source, which would dominate batches, fragment the tool's own cluster (each variant pushed away from the others) and starve real stacks of training signal. The cap is reported as an implementation choice; the effective training set size is the post-cap count printed by the trainer.

---

## 7. Encoder

### 7.1 Architecture

```
option tokens [12] ─ Embedding(12×16) ─ GRU(16→32), state after last real token ─┐
categoricals [4]   ─ lookups: shift 16×4, ttl 5×4, hs 4×3, ipid 5×3 ─────────────┼─ concat (68)
numerics [22]      ───────────────────────────────────────────────────────────────┘
concat ─ Linear 68→128 ─ ReLU ─ Linear 128→128 ─ ReLU ─ Linear 128→32 ─ L2 normalize = embedding
training only: embedding ─ Linear 32→64 ─ ReLU ─ Linear 64→32 ─ L2 normalize ─ NT-Xent
```

34,575 encoder parameters (FEATURE_VERSION 3).

Choices and rationale:

- **GRU over the option layout:** keeps order (highly discriminative), handles variable length, layouts differing by one inserted token get similar representations, and unseen layouts get a sensible representation. A whole-layout category loses all of this; a bag of options loses order; one-hot per position breaks on one inserted NOP. A tiny transformer would also work.
- **Lookup tables for categoricals:** rows = possible values including a "missing" row; small widths (3 or 4) because cardinalities are small. One-hot would work equally well.
- **L2 normalization:** embeddings on the unit sphere, so dot product = cosine similarity, used by the loss, kNN and clustering.
- **Projection head discarded after training** (SimCLR practice: the layer below the head keeps more general information).

### 7.2 Why an encoder (thesis argument)

A hand-designed distance (Gower, the baseline) needs manual weights and tolerances per feature and compares features independently. The encoder learns them: augmentations state which variations to tolerate, the trunk learns feature interactions (window relative to MSS, ACK window relative to SYN window), and missing groups are handled in one space. Whether this beats the hand-designed distance is the hypothesis tested in section 9.

### 7.3 Why contrastive and not an autoencoder (thesis argument)

A reconstruction objective keeps whatever helps rebuild the input: it invests capacity in high-variance nuisance fields (MSS behind VPNs, ports behind NAT) and may drop rare but decisive tells (IP ID 54321) because predicting 0 costs little. Contrastive training keeps only what distinguishes connections after the augmentations removed path effects. A denoising autoencoder fixes the first problem but not the second.

---

## 8. Training

### 8.1 Objective and optimizer

| Setting | Value |
|---|---|
| Loss | NT-Xent (SimCLR), temperature 0.1 |
| Batch | 512 unique tuples, two augmented views each |
| Optimizer | AdamW, lr 1e-3, weight decay 1e-4, cosine schedule |
| Steps | 3000 (raise if the loss is still clearly falling) |
| Seed | 0 (recorded in `meta.json`) |

Labels are never used in training [MUST]. Training cost measured: about 2.5 minutes per model on a 2-core cloud VM.

### 8.2 Augmentations (domain knowledge enters here)

Applied independently to each view. Only properties set by the path, NAT or tuning change.

| # | Augmentation | Prob. | What and why |
|---|---|---|---|
| 1 | TTL | 0.8 | new TTL 0 to 30 hops below the bucket top, staying in the same bucket; ACK TTL shifted by the same amount. Hop count is path, initial TTL is stack; equal shift keeps `ttl_change` = 0 for honest stacks |
| 2a | MSS clamp, host tunnel | 0.4 | smaller MSS from common tunnel values; window recomputed if it follows "largest MSS multiple ≤ 65535" or "N × MSS"; ACK window scaled by the same factor (the host itself has a smaller MTU) |
| 2b | MSS clamp, middlebox (**retired**) | 0 | smaller MSS only; window and ACK window unchanged (a router rewrites the MSS option of passing SYNs, e.g. iptables TCPMSS). Tried in model v3 (2a and 2b at 0.2 each): it only halved the shift caused by `win_is_mss_mult`; once that feature was removed it made no measurable difference, so the current models use 2a alone at 0.4 |
| 3 | IP ID rewrite | 0.1 | some NATs and scrubbers rewrite IP IDs |
| 5 | Strip unusual option | 0.02 | some middleboxes strip TFO, MPTCP or unknown options |
| 6 | ECN bleach | 0.02 (0.1 with `--middlebox-quirks`) | some middleboxes clear ECE/CWR |
| 7 | middlebox quirks (`--middlebox-quirks`, model v5, **not adopted**) | DF cleared 0.05, IP ID zeroed 0.05, ECN set 0.1 | the header changes p0f treats as middlebox effects (only a fuzzy match, not a different stack: p0f fp_tcp.c, mirrored in Telltale's f0p `quirks_fit`) |

**Never augmented [MUST]:** option layout (except #5), shift count, TTL bucket, DF, timestamp quirks, crafted-packet tells, handshake outcome. Augmenting these would teach the model to ignore them.

### 8.3 Feature-set models

One dedicated model per feature set: `--features A1`, `A1+A2`, `A1+B`, `A1+A2+B` (implemented; deduplication on the active groups). Side experiment on v4: same conclusions as the shared masked model, dedicated B models more tolerant of tunnel MSS clamping (0.91 vs 0.76-0.84). Unused groups are always hidden, deduplication follows the active set, `meta.json` records the set, and `embed` refuses a mismatched set. (`--features masked` trains one model with random group hiding; not used in the main experiments.)

### 8.4 Monitors

- **Loss vs log(2N − 1):** a collapsed model scores exactly log(2N − 1) (6.93 for N = 512). Loss well below it proves the model distinguishes items.
- **`emb-std`:** mean per-dimension spread of embeddings; near 0 means collapse.
- **Host-split kNN** (only with `--eval`): each labeled connection classified by its 5 nearest neighbours from other hosts. Necessary condition for good HDBSCAN clusters (HDBSCAN density is built on nearest-neighbour distances) and free of clustering hyperparameters. Training monitor only, never a reported result. Use validation data, not the test set.
- **[TODO]** effective rank of the embedding matrix (dimensional collapse check).

### 8.5 Outputs

Written to `--out` (default `models/encoder`; use one directory per feature set, e.g. `models/A1+A2+B`): `encoder.pt`, `encoder.onnx` (encoder only), `meta.json` (feature version and set, vocabularies, augmentation settings, all arguments), `test_vectors.json` (featurized inputs and expected embeddings for the Rust port). ONNX and PyTorch agree within 1.5e-7.

---

## 9. Clustering and evaluation (`scripts/evaluate.py`)

### 9.1 Clustering and labeling

**Clusters are built from unlabeled traffic only; labels are attached afterwards [MUST].** This is the deployment design (section 10): the honeypot clusters what it sees, and labeled connections only name the clusters.

1. Embed an **unlabeled reference set** with the model under test (`--reference`: a random sample of MAWI, honeypot captures). It never contains the labeled evaluation hosts, and its labels, if any, are ignored.
2. HDBSCAN on the reference embeddings (Euclidean on L2-normalized vectors, equivalent to cosine). `min_cluster_size = 15`, `min_samples = 5`, chosen on the validation set and frozen on 2026-11-02 (9.4.1).
3. **Merge close clusters:** clusters whose closest members are within **ε** are merged (single linkage over clusters). ε is derived **without labels or test data**: apply each training augmentation (8.2) on its own to reference tuples, keep the applications that change the featurized tuple, and take the 95th percentile of the embedding distance between tuple and augmented copy. ε therefore means "the variation the model was told to tolerate". Gower gets its own ε, computed the same way in Gower distance.
4. **No centroid and no radius.** Assignment (9.2) uses HDBSCAN's own density scale: the **core distance** of each cluster member (distance to its `min_samples`-th nearest fitted point, duplicates counted), floored by ε.
5. **Attach labels:** assign the labeled connections of the training hosts to the clusters (rule 9.2). A cluster is named L if ≥ 90% of the labeled connections it received carry L, `mixed` if no label reaches 90%, and **unnamed** if it received none. Done at family level (Windows, Linux, macOS, tool) and version level.

Why HDBSCAN: no fixed number of clusters, low-density points become noise (novelty) instead of being forced into a cluster, clusters of very different density are handled (a botnet flood next to a rare stack), and each point gets a membership probability. Cluster label confidence comes from composition (purity), a separate notion.

### 9.2 Assignment

A connection joins the cluster of its **nearest cluster member** m if its distance to m is at most `scale` × max(core distance of m, ε) (`--main-scale` = 1); otherwise it is **novel**. Flagged connections (novel or unnamed) also get a **closest known OS hint**: the family of the nearest member of a lab-named cluster, its distance, and the fields that differ (`--hint-max` 0.9, about the distance between OS families). The hint never changes the verdict and is scored separately (share of flagged connections hinted, share of hints naming the true family; `hints_*.csv`). This keeps the graph view of HDBSCAN (a point belongs where it is inside the dense neighbourhood of a member) and handles elongated clusters, e.g. scanners sweeping the window field, whose centroid lies in empty space. (Until this change: nearest centroid within the 95th percentile of member distances.) The cluster's name gives the prediction: a label, `mixed`, or `unnamed` (grouped with known but unlabeled traffic). The novel pool is clustered again with HDBSCAN to check whether unseen stacks form coherent new groups.

### 9.3 Protocol

- **Labeled data:** the merged file from `scripts/build_labeled.py` (CIC-IDS2017, UNSW daily traces, UNSW-IoTraffic, IoT-23, lab VMs). Every record carries a dataset and a label tier, fixed before any result was seen:
  - **A**: OS documented for that machine (CIC-IDS2017 hosts, lab VMs);
  - **C**: OS documented for the device or its product (e.g. Android phones, iPhone, Hue);
  - **C-indirect**: OS documented only for a related model or product line;
  - **D**: no documented OS; never names a cluster or is scored, used only to describe open-set behaviour.
  The **main result uses A and C** (`--tiers A C`); a **sensitivity run adds C-indirect**. Labels never come from the traffic's signature (section 5).
- **Validation and test.** CIC-IDS2017 Monday was the **development and validation set**: every design choice (model v4 over v5, feature sets, dropping the MSS-multiple feature, the ε rule, purity, assignment scale, hint distance, HDBSCAN parameters) was made on its results. All parameters were **frozen on 2026-11-02**, before any other labeled dataset was scored (9.4.1). The **test sets** are the UNSW daily traces, UNSW-IoTraffic, IoT-23 and the lab VMs. CIC hosts still name clusters in test folds (naming data, not tuning), but CIC scores are reported separately as validation numbers; the headline result is over the non-CIC hosts. Before freezing, the lab and UNSW signatures were inspected only to check labels and to define the data filters below (traffic a honeypot cannot receive), never scored.
- **Reference set:** MAWI 2017 (2017-07-03), MAWI 2026 (day 1, the encoder's training day) and the honeypot hour, 300,000 connections sampled from each MAWI file. Both years are needed because the labeled devices span 2016 to 2026; a second run with MAWI 2026 and the honeypot only is the deployment check (how many old-stack connections become novel because of their age). The clusters are inspected without labels first (`--clusters-only`).
- **Leave-one-host-out** (`--holdout host`): the reference clusters are fixed; all other labeled hosts name them, the held-out host is tested, repeat for every host.
- **Leave-one-dataset-out** (`--holdout dataset`): each fold holds out every host of one dataset group, so names come only from other datasets: does a fingerprint learned in one network name the same OS in another? The UNSW daily traces and UNSW-IoTraffic are one group (same lab, same devices).
- **Leave-one-family-out** (`--holdout family`): each fold holds out every host of one OS family, so that family is unseen. Any named verdict is then a mislabel; the right outcomes are novel or unnamed. This is the family-level novelty test (in the other modes every family stays seen).
- Hosts whose OS is absent from the hosts that name the clusters in that fold must come out as **novel** or unnamed: this is the novelty test.
- **Level:** classification is by OS family (Windows, Linux, macOS). Version level is reported only for hosts with a known version; hosts labeled `unknown` or `unspecified` neither name clusters nor are scored at version level.
- **Lab captures** keep only traffic a honeypot could receive: IPv4, public destinations, no connections from the OS to its own vendor's network, no update checks (`scripts/ingest_lab.py`). Late SYN retransmissions are dropped everywhere (same 4-tuple and ISN within 130 s).
- **Metrics:** for seen-OS hosts, coverage (share assigned to a named or mixed cluster), accuracy on those (family and version), unnamed share, false-novel rate; for unseen-OS hosts, novelty (share novel) and not-mislabeled (novel + unnamed); purity of clusters formed from the novel pool; reference statistics (clusters, noise share, named / mixed / unnamed clusters).
- Report **per connection and per host** (chatty hosts otherwise dominate), plus unique-fingerprint counts, **per dataset group and per tier**.
- **Accuracy vs coverage curves:** sweep the assignment threshold multiplier (`--scales` 0.5 to 3) instead of comparing at one threshold.
- **Per-machine verdict:** each held-out machine's most frequent outcome; a machine counts as identified if that outcome is its label (seen OS) or novel / unnamed (unseen OS). Reported as identified / total.
- **Version level:** a cluster whose labeled connections reach no single version with 90% is named by the smallest set of versions (most frequent first) that does, if they share a family, e.g. `linux/{ubuntu12|ubuntu14|ubuntu16}`; a prediction is correct if the true version is in the set, and the mean set size is reported. The **version ceiling** (each tuple predicted as its most frequent version, all labels known) bounds what any method can reach on these features.
- Version level is a secondary result with a confusion matrix (Windows 8.1 and 10 are expected to be hard to separate).

### 9.4 Comparisons

| Method | Input | Note |
|---|---|---|
| Exact match (A1) | A1 (the JA4T string) | each JA4T string present in the reference is a zero-tolerance cluster, named by the training hosts' connections with that string; string absent from the reference = novel; one point on the curve |
| Gower + HDBSCAN | same groups as compared model | hand-designed distance baseline (blocking on hard features, Gower within blocks) |
| Encoder + HDBSCAN | A1, A1+A2, A1+B, A1+A2+B | the method, one model per set |
| Supervised random forest | A1+A2+B | upper bound with labels normally unavailable; trained on the fold's labeled hosts, ignores the reference |
| p0f v3 | its own database (`p0f.fp`, Zalewski) | external expert database, not built from the evaluation hosts: no folds, every host scored once; run through Telltale's `f0p` (which matches against `p0f.fp`) on a classic-pcap copy of the labeled hosts' TCP packets (`filter_pcap.py`), scored by `baseline_p0f.py`; for the merged file, `--rebuild` writes each labeled record as a SYN (`distort.syn_packet`, validated 1799/1800) so p0f is scored on exactly the same connections, tiers and retransmission filter (the 59 IPv6 SYNs get no verdict); versions via an explicit consistency table |

In every fold, exact match, Gower, the encoder and the random forest learn from the same labeled hosts and are scored on the same held-out hosts. **Exact match** is an ablation, not the JA4T product: its "database" is the set of JA4T strings those hosts sent (and that occur in the reference), named by the same rule as the clusters; it isolates the value of learned tolerance over exact matching on identical information and identical naming data. p0f is the one external-database baseline.

### 9.4.1 Implementation choices in `evaluate.py`

- **Labels** are `family/version` strings written to `data/test/<dataset>/labels.csv` from the documented IP table (5.1) and attached by the extractor (`--labels --only-labeled`). CIC version labels: `ubuntu12`, `ubuntu14`, `ubuntu16`, `vista`, `7`, `8.1`, `10`, `unknown` (Mac); 32 and 64-bit builds share a version.
- **Reference sample:** each `--reference` file contributes a uniform random sample (reservoir, seeded) of `--reference-sample` = 300,000 connections; records whose host is a labeled evaluation host are dropped.
- **HDBSCAN input:** unique tuples of the active feature set, each repeated min(count, `--max-repeat` = 25) times, at most `--max-fit` = 100,000 points (Gower: at most `--max-block` = 4000 points per block). Bounds cost and keeps a chatty tuple from dominating density while a single-tuple stack can still form a cluster.
- **Reference clusters do not depend on the held-out host or on the labeled data at all**, so they are computed once per feature set and method; only naming changes per fold. The reference records come first in the tuple table (their indices, hence sampling and HDBSCAN input order, ignore the labeled file) and each method's clustering has its own seeded generator. `cluster_hash` (in `metrics.json` and `clusters_summary.json`) fingerprints a clustering by its feature tuples, so a `--clusters-only` run and an evaluation run can be checked to use identical clusters. `clusters_<method>_<features>.csv` lists them with the names they get when all labeled hosts attach labels.
- **Why the merge (3) is needed:** without it, every tuple with enough connections becomes its own perfectly dense HDBSCAN cluster (its copies are at distance 0), so the radius is 0 and assignment degenerates into exact matching. Example in MAWI: two clusters with the same JA4T, TTL range, DF and handshake status, differing only in source port range, sat 0.1 apart.
- **Merge implementation:** HDBSCAN's own `cluster_selection_epsilon` plays this role, but scikit-learn's implementation crashes on data with many duplicate points, so `merge_close` applies the merge after HDBSCAN. `--epsilon` accepts a fixed value instead of `auto`.
- **Distances** are computed in float64 so that identical tuples are at distance exactly 0 (float32 left ~3e-4 of rounding noise, enough to make every exact match novel against a radius-0 cluster).
- **Mixed clusters:** a connection assigned to a `mixed` cluster counts as assigned but not correct; its share is reported as `mixed`.
- **Seen / unseen** is decided per fold and level: a held-out host is unseen if no remaining host carries its label at that level.
- **Gower baseline:** blocks = exact match on option layout, shift, TTL bucket, handshake outcome and the binary A2 tells; inside a block Gower distance over window/MSS numerics, `ipid_zero`, `eol_pad`, the B numerics, `sport_bucket` and `ipid_change` (equal weights, ranges from the fitting data). HDBSCAN runs per block on the precomputed matrix; centroids are per-feature mean (numerics) and mode (categoricals).
- **JA4T** string `window_options_mss_wscale` with option kind numbers, `00` for an absent MSS or WS.
- **Random forest:** 200 trees, closed set, sample weights so every training host contributes equally.
- **Novel pool:** novel connections at the main percentile are pooled over all folds before re-clustering (one fold's pool is a single host and trivially pure).
- **Leakage guard:** `evaluate.py` refuses a model whose training file lies under `data/test/` or `data/validation/` or is the test file, and a reference file that is the test file. Using the encoder's own training data (MAWI) as reference is allowed: it is unlabeled and not evaluation data. Honeypot captures used as reference or evaluation must then be excluded from encoder training.
- **Frozen settings (2026-11-02, chosen on CIC-IDS2017 Monday, the script defaults):** model `models/v4_nomult`; HDBSCAN `min_cluster_size` 15, `min_samples` 5; ε = 95th percentile of augmentation distances over 3,000 reference tuples; naming purity 0.9; assignment scale 1.0; hint distance 0.9; reference names need 3 sources and a labeled share of 0.5; scanner rule 100 destinations; reference sample 300,000 per file; `--max-repeat` 25, `--max-fit` 100,000; seed 0. Changing any of these after test data has been scored makes the test result a validation result.
- **Post-freeze change (2026-11-04): hint distance.** The frozen hint distance (0.9) hints every flagged connection, so an unseen family is always hinted, always wrongly (`results/final/AC_family`). Reported hints now use a per-method limit chosen on the CIC hosts only (`scripts/hint_thresholds.py` -> `results/final/hint_thresholds.json`: the largest distance at which at most 1% of the CIC connections of the leave-one-family-out run get a hint; the frozen 0.9 is kept where an unseen family is never hinted). It is applied to the saved hints (each keeps its distance; same as a re-run) and changes no verdict; the strict scores are unaffected. Results are reported strict and +hints side by side, and the +hints numbers are marked as post-freeze.

### 9.4.2 Reference labels for unnamed clusters (`reference_labels.py`)

Clusters that no labeled host names may get a **reference label** from their unlabeled members. Labels are given **per source**, computed over the whole reference file, and every name records its provenance (`lab`, `signature`, `behaviour`):

| Label | Rule | Source |
|---|---|---|
| `scanner/zmap` | IP ID statically 54321 | Durumeric, Bailey, Halderman, *An Internet-Wide View of Internet-Wide Scanning*, USENIX Security 2014, sec. 3 |
| `scanner/masscan` | IP ID = (dst addr XOR dst port XOR TCP seq) mod 2^16 | same, sec. 3 |
| `scanner/mirai` | TCP sequence number = destination IPv4 address | Antonakakis et al., *Understanding the Mirai Botnet*, USENIX Security 2017, sec. 3 |
| *scan behaviour* (attribute, not a label) | source contacted >= 100 distinct addresses on one destination port | Durumeric et al. 2014 scan definition (>= 100 unique addresses on the same port and protocol) |

- **Only signature labels name clusters.** Scanning behaviour describes what a source *does*, not how its stack builds a SYN: a scan through an ordinary OS socket carries that OS's stack. When behaviour was allowed to name clusters it named real stacks "scanner" (a 2017 macOS cluster, and 5.7% of the CIC Mac's connections). Behaviour is therefore reported per cluster as **scan share** (share of its reference connections from scan-like sources) and used for the independent check below, never as a name. Signature tools craft their own packets, so for them the stack is the tool.
- As in Durumeric et al., a source gets a tool label only if **all** its packets match. The 16-bit rules (ZMap, Masscan) also require >= 2 connections from the source (one connection matches by chance with probability 1/65536: ~48 false sources in 3 M connections).
- **Anonymized traces:** Masscan and Mirai compare against the real destination address, so they cannot fire on address-anonymized traces such as MAWI; there only ZMap and the behaviour rule apply. They do apply to the honeypot captures (not anonymized). Nmap has no rule: the same paper found no easily identifiable characteristics for Nmap probes.
- All reference labels share the family `scanner`; the part after the slash names the tool. As for lab names, purity is measured among the **labeled** reference connections: a cluster gets a reference label if >= 50% of its reference connections carry one (`--ref-min-labeled`), >= 90% of those carry the same one, and they come from >= 3 sources (`--ref-min-sources`); otherwise `scanner/mixed` (family `scanner`). Lab names always win. A lab-named cluster whose reference connections are >= 50% signature-labeled is reported as a **conflict**.
- A labeled host assigned to a scanner cluster counts as **assigned and wrong** (`scan/c`).
- **Circularity [MUST be stated with results]:** `scanner/zmap` and `scanner/mirai` use fields that are encoder features (`ipid_54321`, `isn_eq_dst`, group A2), so they are circular for A1+A2 and A1+A2+B; `scanner/masscan` and `scanner/unknown` use only metadata (ISN, raw addresses and ports), never features. Reference labels are reported as naming and agreement, never as accuracy. **Independent check:** the share of signature-named clusters whose sources also behave like scanners.
- Threats: the 100-address threshold was designed for a /8 darknet; a backbone link sees part of each scan, and a honeypot (one address) never reaches it, so honeypot sources get signature labels only.

### 9.4.3 Distortion and spoofing experiment (`distortion_eval.py`, simulation only)

Same protocol as 9.3: reference clusters fixed, named per fold by the 11 training hosts with their **original** traffic; only the held-out host's connections are modified (up to 2000 sampled per host and scenario). Three groups with different expected behaviour:

| Group | Scenarios | Desired outcome |
|---|---|---|
| path (network) | TTL 0 to 30 hops fewer; MSS clamp to 1440 ... 1200 by a middlebox (MSS option only) or a host tunnel (MSS and MSS-derived window); IP ID rewrite | correct label |
| tuning (user) | Linux: default TTL 128, timestamps off, SACK off, window scaling off, ECN on; Windows: default TTL 64, timestamps on, window scaling off, ECN on; macOS: default TTL 128 | correct or flagged, never a wrong label |
| spoof | each host imitates the most frequent SYN of another family; **SYN-only** (kernel ACK unchanged: real ACK TTL, ACK window read with the spoofed scale) and **full** (SYN and ACK) | never the imitated label (attack success = labeled as the target) |

- **Grounding [MUST]:** Linux option orders from the kernel's `tcp_options_write()` (net/ipv4/tcp_output.c); Windows layouts from p0f.fp ("Windows 7 or 8": `8192,2:mss,nop,ws,sok,ts`, `8192,0:mss,nop,nop,sok`); ECN-setup SYN from RFC 3168 6.1.1; default TTL from the OS settings. Settings without a documented effect are left out (Linux receive buffer, macOS RFC 1323 off).
- **p0f** receives the distorted records as rebuilt SYN packets (`distort.syn_packet`); validated: on undistorted connections the rebuilt SYNs give p0f's verdict on the real packets in 1799 of 1800 cases.
- **Outcomes** (family level): correct, fooled (target for spoof), flagged (novel / unnamed), mixed. For the unseen Mac, novel or unnamed counts as correct.
- **Assumptions to state:** SYN-only spoofing assumes the server offered window scaling (it then reads the kernel's ACK window with the spoofed scale); the spoof template is the most frequent SYN of the target family in the CIC data. No real captures validate the simulation (threat to validity).

### 9.4.4 Coarse keys: one key per OS family (`coarse_key.py`, post-freeze experiment of 2026-11-04)

The encoder separates versions of one family about as far as it separates families (its training positives are distorted copies of one tuple), so its clusters fragment a family and its distances cannot tell a new version from a new OS (thesis lessons E21). p0f covers families by hand-written wildcards over the fields that vary between versions. This experiment tests that idea without an embedding: exact matching on keys coarser than JA4T.

- **Candidate keys, fixed before any result** (fine to coarse): K0 = JA4T (check: reproduces the exact baseline); K1 = option layout + initial TTL bucket + DF + scale; K2 = option layout + TTL bucket + DF; K3 = option layout + TTL bucket.
- **Choice on CIC-IDS2017 only** (leave-one-host-out among the 12 CIC hosts): the finest key with no wrong family on CIC and at most 1% of the scanner-signature reference connections (zmap, masscan, Mirai: crafted packets, not an OS) in keys named as an OS; among those, the most CIC connections named. Chosen: **K2** (`results/final/coarse_select/choice.json`).
- **Scoring:** as the exact baseline (same reference sample, a labeled key absent from the reference is novel, purity 0.9, reference signature names, `evaluate.host_record` / `aggregate`), with host, dataset and family holdouts on all labeled hosts (`results/final/coarse_AC_*`). Also reported: the share of the reference that the labeled hosts would name as an OS.
- **Two levels:** family from the coarse key, version (or "new stack within the family") from the encoder clusters; no retraining.
- **Stability of the base key** (`coarse_key_report.py` -> `results/final/coarse_keys/`): per family and labeled version, the share of connections in the family's base key, placed at the release year (2007-2026); the K2 keys the labeled hosts name, with their reference coverage; and, for MAWI 2017 and 2026 (non-scanning sources), the family shares of the named connections next to StatCounter's all-platform shares (October 2026). The comparison with StatCounter describes the reference population (a transit link, TCP only), it is not a validation of the shares.
- **Limit:** only three families are labeled and they already differ in TTL and option layout, so the unseen-family test is weak for coarse keys: an OS sharing a known family's layout would be named as that family. The scanner-signature check is the only measured "not this OS" class.

### 9.4.5 Version level: clustering within family-key groups (`evaluate.py --partition k2`, post-freeze, 2026-11-06)

The family comes from the coarse key (9.4.4); the encoder's job is the level below. 70-79% of the labeled connections send a tuple that more than one version also sends, so a version answer is a **set of versions** where versions are identical, and the useful outputs are: the version set, a **new stack within a known family**, and device class within a family (Android vs desktop Linux, iPhone vs Mac).

- **`--partition k2`:** reference tuples are split by their K2 key (option layout, TTL bucket, DF), which is read from the packet (no labels). HDBSCAN (frozen settings, `allow_single_cluster` inside a group, one generator per group) runs inside each group, and a labeled tuple is assigned only to a cluster of its own group (a group without clusters: novel). Model, ε, naming, scoring and hints are unchanged.
- **`--holdout version`:** each fold holds out every host of one label, so the held-out version is unseen at version level (family still seen). The right outcome for a held-out version is novel or unnamed **when its tuple differs from every other version's**; when it is identical, any answer names another version, so the two cases are reported separately (`assignments_*.csv` now carries the version prediction per tuple).
- **Runs:** `results/final/AC_version`, `AC_version_k2`, `AC_host_k2` (tiers A + C, the 2017 + 2026 + honeypot reference).
- **Decision rule, fixed before the runs, on CIC hosts only:** adopt `--partition k2` if, at version level, (a) host-holdout accuracy on named connections does not drop, and (b) the mean version-set size drops or the share of held-out-version connections with a distinct tuple that come out novel or unnamed rises. Test hosts are then reported for both settings.
- **Outcome (2026-11-06):** the rule is met only at rounding level (encoder A1+B and A1+A2+B: about 45 of 51,000 CIC connections move from novel to named, so the mean set size goes from 2.884 to 2.882 and accuracy is unchanged); Gower is identical. Unpartitioned A1+A2 and A1+A2+B clusters never span two K2 groups, so the partition is close to a no-op. Recorded as no material effect, so it is **not adopted**, and the unpartitioned runs stay the reported ones (thesis lessons E24).

### 9.4.6 Spoofing check on the final setup (`distortion_eval.py`, post-freeze, 2026-11-06)

Re-run of the spoof scenarios (9.5 #5) with the final selection (tiers A + C, retransmission filter, the 2017 + 2026 +
honeypot reference, all labeled hosts, one host held out) and an undistorted scenario (`--groups none`), which gives
each method's flag rate on normal traffic: a consistency check is only useful if it flags spoofs and not real hosts.
Methods added next to p0f, exact, Gower, encoder and random forest, all on the same A1+A2+B tuple:

- **coarse (K2):** the family from the coarse key, no check (the SYN-only reading, like p0f).
- **rule_ttl:** K2 family, flagged when the handshake ACK's TTL differs from the SYN's.
- **rule_lookup:** K2 family, flagged when the exact A1+A2+B tuple was never seen (training hosts or reference): an
  embedding-free check on the same features.
- **k2+encoder:** K2 family, flagged when the encoder (A1+A2+B) does not name the same family.

Read as: SYN-only spoof flagged / fooled, full spoof (SYN and ACK rewritten) fooled (no method can see it), and the
flag rate on undistorted traffic, for CIC and test hosts apart. Results: `results/final/spoof_AC/`.
- **Outcome (2026-11-06):**
  - **SYN-only spoofs** are flagged in 99% (CIC) and 98% (test) of connections by K2 + encoder, and in 99% and 97% by the lookup rule. p0f, exact JA4T, random forest and K2 alone are fooled 100%.
  - **Cost on real traffic:** the lookup rule flags 1.6% (CIC) and 15.7% (test); K2 + encoder flags 17.6% and 36%.
  - **TTL rule:** flags 0–0.7% of real traffic, but only catches spoofs that change the initial TTL (Windows against Linux or macOS: 97–99%; Linux against macOS: 0%).
  - **Full spoofs** (SYN and ACK rewritten) fool every method.
  - **Conclusion:** the handshake features (B) detect the spoof, and the embedding adds nothing over an exact lookup on the same tuple (thesis lessons E27).
  - **Path changes on real traffic (`results/final/path_AC/`, same setup, `--groups none path`):**
    - **MSS clamping:** the lookup rule flags 90–91% of clamped real connections (CIC / test). K2 + encoder flags 21% / 36%, close to its undistorted rate.
    - **IP ID rewriting:** lookup 8% / 74%, K2 + encoder 18% / 44%.
    - **TTL hops:** no method changes.
    - **Revised conclusion:** the encoder's contribution is tolerance to path changes. An exact lookup on the same features cannot tell a clamped connection from a spoof (thesis lessons E29).
  - **Flag variants (`results/final/flag_variants_AC/`, chosen on CIC hosts only):**
    - **Strict** (flag only when the encoder names another family): catches no spoofs; rejected.
    - **Encoder + lookup** (flag only when the tuple is unseen and the encoder disagrees): spoofs 0.99 / 0.97, normal 0.016 / 0.155, MSS clamping 0.21 / 0.34 (CIC / test). Chosen as the final check (thesis lessons E30).

### 9.4.7 Random per-connection split (`random_split.py`, post-freeze, 2026-11-13)

For comparability with the literature, which mostly uses random splits over connections or sessions (for example
10-fold cross-validation in Fan et al. 2019): every labeled connection goes to one of 5 folds at random, so a test
connection's host, and usually its exact tuple, is also in training. The record selection, reference, clustering,
naming and scoring are the same as evaluate.py (functions reused). Methods: exact JA4T, coarse K2, Gower and encoder
(A1+A2+B), random forest. Family and version level, CIC and test hosts apart. This is a comparison row only: it measures
recognition of known hosts, not of new ones, so the host holdout stays the main result. Results: `results/final/random_split/`.

### 9.4.8 Final configuration (chosen 2026-11-18, exported to Telltale)

The architecture the thesis ends with, and exactly what `scripts/export_telltale.py` exports
(`models/v4_nomult/telltale/`; `meta.json` there records every setting and a hash of each file).

- **Family:** the coarse key K2 (option layout / initial-TTL bucket / DF, SPEC 9.4.4). In Telltale this is f0p
  (p0f.fp), which gives the same family (0.9997 on the original captures). No learning involved. **Not exported:**
  K2 adds nothing over f0p, so Telltale gets one new method only, the A1+A2+B fingerprint with the encoder inside it.
  Fusion compares that method's cluster family with f0p's family.
- **Version:** not identifiable from the SYN (ceiling 0.61-0.67). Reported as the version set (era) of the tuple's
  named encoder cluster, never as a single version.
- **Spoof check (chosen on CIC hosts only, thesis lessons E30, code name `k2+enc_lookup`):** flag a connection when
  its A1+A2+B tuple is **not in the fingerprint set** AND the **encoder's cluster does not name the K2 / f0p family**.
  Otherwise the family stands. Measured (CIC / test): SYN-only spoofs flagged 0.99 / 0.97; false flags on normal
  traffic 0.016 / 0.155, MSS clamping 0.21 / 0.34, IP ID rewriting 0.04 / 0.26.
- **Fingerprint set:** every exact A1+A2+B tuple seen in the reference sample or the labeled data (tiers A C).
- **Encoder and clusters:**
  - model `models/v4_nomult` (feature version 3, masked training, used with A1+A2+B);
  - reference: `mawi_20170703`, `mawi_day1_isn` (MAWI 2026), honeypot `hp-20260928-23`, 300,000 connections per
    file, seed 0, sources with at least 100 destinations removed as scanners;
  - HDBSCAN min_cluster_size 15, min_samples 5, epsilon auto (95th percentile), max_fit 100,000, one clustering over
    all reference tuples (no K2 partition);
  - assignment: nearest member within max(core distance, epsilon) x 1.0;
  - names: labeled majority at purity 0.9 from all labeled hosts (tiers A C, retransmission filter), then
    reference names (at least 3 sources, at least half the connections labeled).
  These are the settings of `results/final/AC_host`, except that no host is held out when naming. The clustering
  itself is that of the spoof, path and flag-variant runs (`spoof_AC`, `path_AC`, `flag_variants_AC`, and
  `random_split`): epsilon 0.0554, 258 clusters, so the exported check is the one whose numbers are quoted above.
  `AC_host` got epsilon 0.0497 and 271 clusters with the same settings. The only difference is the order of the table
  (`evaluate.py` puts the reference first, the others the labeled records), which changes which 3,000 tuples the
  automatic epsilon samples. Both are label-free; epsilon moves by about 10% between the two samples.
- **Export (2026-11-18):** 52,078 fingerprints (one per tuple; raw key -> features checked one-to-one), 48 named
  clusters, search table 4,908 of 37,521 member tuples (646 named + 4,262 that can block them). The cut-down search
  equals the full search on all 52,078 known and 20,000 augmented tuples, in float64 and float32. Files: fingerprints
  2.8 MB, search table 2.1 MB, encoder 138 KB.
- **Deployment addition: anchors (2026-11-18, `export_telltale.py --anchors`, thesis lessons E32).** Labeled tuples
  in no named cluster (92, e.g. Server 2019 / 2025, IoT-23, Dropcams) become anchors, named by their own labels at
  purity 0.9. They are searched only when the reference clusters give no name, within epsilon (0.0554), so no named
  answer changes and `search.tsv` stays identical. Measured with anchors from the training hosts only
  (`results/final/anchors_AC/`, CIC / test): SYN-only spoofs flagged 0.990 / 0.971 (unchanged); false flags on MSS
  clamping 0.211 / 0.262 (was 0.212 / 0.335) and IP ID rewriting 0.040 / 0.181 (was 0.040 / 0.258); full-stack spoofs
  flagged 0.002 / 0.085 (was 0.002 / 0.153; these are real stacks and were never claimed). Untested: a single-VM
  version matching its own anchors (the holdout removes them). Exports: `models/v4_nomult/telltale/` (evaluated
  configuration, no anchors) and `models/v4_nomult/telltale_anchors/` (with anchors, the one to deploy); labeled
  connections in a named cluster or anchor 1.000 (0.952 without; in-sample by construction).
- **Not part of it:** the encoder or Gower as a standalone family classifier, random forest, the TTL rule, the strict
  encoder variant (catches no spoofs), K2-partitioned clustering (section 13 / SPEC 9.4.5, a version experiment only).
- **Open:** whether a hand-made fingerprint that ignores MSS and IP ID tolerates path changes as well as the encoder.
  If it does, the encoder can be dropped from the check without changing the method's output fields.

### 9.5 Experiments

1. **Main:** methods above under leave-one-host-out.
2. **Feature sets:** effect of A2 and B on coverage, accuracy, novelty.
3. **Distortion robustness:** apply TTL decrements, MSS clamping with adjusted windows and IP ID rewriting to held-out connections; plot accuracy and coverage against distortion strength. JA4T coverage is expected to collapse.
4. **Cross-network:** clusters from all of CIC-IDS2017, test on ToN_IoT (Windows 7 and 10, Ubuntu 14 and 18).
5. **Adversarial:** rewrite SYN fields to imitate another OS while keeping the handshake ACK (mimics SYN-rewriting tools); test whether A1+A2+B flags what A1 misses (inconsistent embedding, novel, or wrong-cluster detection via `ttl_change` and window ratio).
6. **Real honeypot traffic:** share of connections identified by the method vs single methods (no labels; coverage and agreement only).

---

## 10. Framework integration [TODO]

- **Adapter:** loads `encoder.onnx` with the `ort` crate and the exported cluster centroids, radii and labels.
- **Featurizer:** Rust port of `featurize()`; must reproduce `opt_ids`, `cats` and `nums` of `test_vectors.json` exactly before use [MUST]. The Python extractor is the reference: both extractors must emit identical records for the same pcap.
- **Triggers (YAML):** SYN (provisional result, A1/A2), handshake ACK or session timeout (refined result with B). Each update is appended as a new result record.
- **Output fields:** `cluster_id`, `label`, `confidence`, `is_novel`, `model_version`.
- **Performance:** tuple cache from feature tuple to embedding and cluster, keyed by model version; nearest-centroid assignment online, HDBSCAN offline and periodic. Measured inference on a 2-core VM, one thread: 91 µs per connection at batch 1, about 9 µs per connection batched (over 100,000 connections/s). Re-measure on target hardware for the thesis.
- **Model updates** move the embedding space: recompute clusters, map old cluster ids to new ones by member overlap, version everything.

---

## 11. Reproducibility [MUST]

- Fixed seeds; `meta.json` stores every argument and the augmentation settings.
- Bump `FEATURE_VERSION` on any change to features, vocabularies or encodings.
- Record dataset files, dates, capture filters, label tables and exclusion lists with every result.
- Pin library versions (PyTorch, ONNX, onnxruntime, dpkt, hdbscan or scikit-learn) in `requirements.txt`; regenerate it with `pip freeze` whenever a dependency is added.

---

## 12. Threats to validity (thesis)

- **CIC-IDS2017 is small and easy:** 12 hosts, one LAN, one path, dated OS versions. Robustness and cross-network experiments compensate.
- **Few hosts per OS:** results per host are noisy; report per-host spread.
- **Label artifacts:** testbed configuration can leak labels; sanity checks in section 5.
- **Contrastive false negatives:** different connections from the same OS in one batch are pushed apart; mild with many distinct stacks.
- **Augmentation assumptions:** the encoder tolerates exactly what the augmentations encode; the distortion experiment showed this both ways (tunnel clamping tolerated, middlebox clamping not, until augmentation 2b was added).
- **Training distribution:** honeypot data is skewed toward scanners and servers; MAWI adds ordinary clients but group B stays scarce there.
- **Middleboxes:** "hard" features are rarely, not never, changed by the path.
- **Per-OS values quoted in explanations** (typical windows, ACK windows) are indicative; the method does not depend on them, but any number written in the thesis must come from measured data.

---

## 13. Decision log

| Considered | Decision | Reason |
|---|---|---|
| RTO via dropping the first SYN | rejected, future work | needs active intervention (breaks "passive"), unavailable in public datasets, costs stateless-scanner sessions; precedent RING, Snacktime, Hershel shows RTOs carry OS information |
| SYN RTO on closed ports | rejected | attackers mostly target open ports |
| TCP congestion variant (Hagos) | rejected | nearly all modern OSes default to CUBIC; needs bulk transfers honeypots do not see; supervised |
| Hand-written stack models / probabilistic matching | not pursued, possible future work | explainable and label-free but only covers modeled stacks, no novelty grouping |
| Weak supervision | rejected | a labeling strategy, not a fingerprinting method |
| Autoencoder | rejected | reconstruction keeps nuisance variance, drops rare tells (7.3) |
| Pretrained traffic encoders (ET-BERT etc.) | rejected as method, possible baseline | wrong invariances, far larger, removes the contribution |
| Training on CIC | rejected | leakage into the test set, too little variety |
| ToN_IoT for training | not used | too few hosts; kept for validation or cross-network test |
| LLM for fusion | out of scope here | non-deterministic, hard to evaluate; fusion is a separate later step |
| Group C (RTO) | removed | see first row |
| A1 / A2 split | adopted | A1 = JA4T information, isolates method value from feature value |
| Family cap | adopted as implementation choice, not evaluated | section 6.2 |
| Middlebox MSS clamping augmentation (8.2 #2b) | tried (v3), retired | the failure came from a brittle feature, not missing training; fixed in the features (4.4) |
| `win_is_mss_mult` (A1) | removed (FEATURE_VERSION 3) | flipped for any MSS change; continuous window/MSS ratio kept (4.4) |
| p0f-style middlebox augmentations (8.2 #7) | tried (v5), not adopted | ECN tolerance gained for Linux, but SYN-only spoof wrong labels rose (A1+B 0.02 -> 0.24) and IP ID rewriting broke A1+A2+B: zeroing IP IDs weakened the SYN->ACK IP ID signal |
| Scan behaviour naming clusters | demoted to an attribute (scan share) | named real OS stacks "scanner" (9.4.2) |
| Source port bucket (A2) | removed (FEATURE_VERSION 2) | separated hosts, not versions; host configuration and NAT (4.4) |
| Centroid + radius assignment | replaced by nearest member within core distance | radius ignores HDBSCAN's density graph and fails on elongated clusters (9.2) |
| "JA4T" baseline name | renamed exact match (A1) | no JA4T database is used; it is an ablation (9.4); p0f is the external-database baseline |
| `data/` split by role (train / validation / test) | adopted | makes the leakage rule (section 5) visible in every command line (2.1) |

---

## 14. Instructions for Claude Code

1. Read this spec before changing `scripts/extract_connections.py`, `scripts/train_encoder.py` or anything under evaluation. Update the spec in the same change when behavior changes.
2. Keep `featurize()` the single source of truth for features; the Rust port and any evaluation code must call or mirror it, never re-derive features independently.
3. Never let evaluation data (CIC-IDS2017, and ToN_IoT when used for testing) reach training, deduplication statistics or augmentation tuning. Nothing under `data/test/` or `data/validation/` is a training input.
4. New features go into the right group with a documented rationale and a `FEATURE_VERSION` bump.
5. Every script must run on synthetic data from `make_synthetic.py` as a smoke test; synthetic results are never reported.
6. Prefer the standard library plus the pinned dependencies; the summary tool must stay dependency-free.
7. Next task: implement `scripts/evaluate.py` per section 9 (leave-one-host-out, HDBSCAN, cluster labeling and radii, novelty, accuracy-coverage curves, JA4T and Gower baselines on the same protocol, per-connection and per-host metrics).
