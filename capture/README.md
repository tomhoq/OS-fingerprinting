# Lab capture protocol: labeled Linux, Windows and macOS traffic

Goal: labeled client TCP connections from known, current operating systems. The label comes from what you
installed (a manifest written by the script), never from the traffic.

## What to set up

Three versions per family, and if time allows a second instance of each version. Leave-one-host-out can only test
whether a version is *identified* when another host has the same version; a version with one instance always
counts as unseen.

| Family | Suggested versions (instance id, version label) | How |
|---|---|---|
| Linux | `ubuntu2404-a ubuntu24.04`; `debian12-a debian12`; `fedora-a fedora` (or Rocky 9 for an older kernel) | VMs |
| Windows | `win11-a windows11`; `win10-a windows10`; `server2022-a server2022` | VMs (Microsoft's free evaluation ISOs) |
| macOS | `macos14`, `macos15`, `macos26`, plus `macos15` on Intel | GitHub Actions runners (below); a borrowed or rented Mac is a useful second instance |

A second instance is most useful on a different hypervisor or on physical hardware, not as a plain clone. Clones
only repeat the same stack; record what you did, as `virtualization` in the manifest does automatically.

## Rules that keep the data valid

1. **Capture inside the guest,** which is what the scripts do. VirtualBox and VMware NAT can re-originate TCP
   connections on the host, so a capture on the host may show the *host's* stack. Inside the guest the SYN is
   always the guest's own.
2. **Do not tune anything:** default TCP settings, no VPN, no iCloud Private Relay, no proxy. The scripts save the
   settings so this can be checked later.
3. **Ordinary MTU** (1500). Some hypervisors or cloud networks lower it, which changes the MSS.
4. **Fresh machine, no personal accounts, no logins.** Only the first 128 bytes of each packet are kept, but those
   can still include visited hostnames. `data/` is not versioned; anonymize before sharing anything.
5. **One instance id per installation.** Never reuse an id.
6. **IPv4 only.** The scripts switch IPv6 off on the capture interface and restore it at the end, because window and MSS
   differ on IPv6. **Connect to the machine over IPv4**, or the session drops when IPv6 goes off, and run long captures
   inside `tmux`. On a server with a static IPv6 address the address may not return when IPv6 is restored: on Linux run
   `sudo netplan apply` or reboot.

## Running

Install beforehand: Linux `tcpdump` and a browser (Chromium or Firefox); Windows and macOS need nothing extra (Edge or
Safari is used; Chrome is used too on macOS if present). Copy the whole `capture/` folder to the machine.

```bash
sudo ./capture_linux.sh ubuntu2404-a ubuntu24.04 3
```
```bash
sudo ./capture_macos.sh macos14-a macos14 3
```
```powershell
powershell -ExecutionPolicy Bypass -File capture_windows.ps1 win11-a windows11 3
```
(Windows: from a terminal opened as Administrator.)

The last number is the rounds; 3 takes roughly 1 to 3 hours per machine. Each round visits the sites in `urls.txt` with
curl and a browser, then a smaller set with other tools (Python, wget or PowerShell, DNS over TCP, git, ssh), so the
data shows whether the application affects the SYN. Traffic is ordinary page loads of public sites.

**Do a 10-minute pilot first** on one machine of each family: edit `urls.txt` down to 10 sites, use 1 round, and run the
ingest below. Fix anything it warns about before spending hours.

### macOS on GitHub Actions

[`.github/workflows/capture-macos.yml`](../.github/workflows/capture-macos.yml) runs `capture_macos.sh` once per runner
image, started by hand. Its defaults are the pilot (1 round, 10 sites); for the full capture use 3 rounds and 0 sites. A
job is limited to 6 hours, and the workflow stops at 350 minutes, so a run that is cut off has a capture but no manifest.

```bash
gh workflow run capture-macos.yml -f rounds=1 -f max_sites=10
```
```bash
gh run download <run-id> --dir data/test/lab/raw
```

Check in the pilot:

- **Safari:** GitHub's documentation doesn't say whether runners have a logged-in GUI session. If `open -a Safari` fails,
  curl, Chrome and the other tools still produce connections; the manifest's `browser` field then overstates.
- **Runner's own traffic:** the capture includes the Actions agent talking to GitHub. It is the same OS stack, so the label
  holds, but a large share would mean fewer distinct destinations than the site list suggests.
- **MSS:** runners sit behind a cloud network that may lower the MTU, which changes the MSS. Ingest warns about this.
- **Independence:** runs of one image are clones, not new hosts. Count one image as one host in leave-one-host-out, and
  merge repeat runs under one instance id.
- **Artifacts:** retention is 7 days; artifacts of a public repository can be downloaded by anyone logged in to GitHub.

## After each capture

Each run writes `lab_capture/<instance-id>/` with the capture, `manifest.json` and `tool_log.tsv`. Copy that directory
to `data/test/lab/raw/<instance-id>/` on the analysis machine, then:

```bash
python scripts/ingest_lab.py data/test/lab/raw -o data/test/lab/records/lab.jsonl
```

It prints, per instance: connections, handshake share, main TTL range, top option layouts and top window values, plus
warnings: too few connections (under 2000), handshakes missing, an unexpected TTL range, an unusual MTU.
Expected: Linux and macOS TTL range <= 64, Windows <= 128, handshake seen for most connections.

## Not tested yet

The scripts passed syntax checks, and the ingest was tested on rebuilt packets, but **none has been run on a real
Linux, macOS or Windows capture**. That's what the pilot is for. In particular, check that `pktmon` output on Windows
is parsed correctly (a sensible connection count and 100% of the expected TTL range).
