#!/bin/bash
# Labeled traffic capture on a Mac (see capture/README.md). Bash 3.2 compatible.
#
#   sudo ./capture_macos.sh <instance-id> <version-label> [rounds]
#   sudo ./capture_macos.sh sonoma-a macos14 3
#
# Keep the Mac awake and logged in (Safari opens pages in the background), with
# iCloud Private Relay and any VPN switched off. Writes
# lab_capture/<instance-id>/{capture.pcap,manifest.json,tool_log.tsv}.
set -u
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
[ $# -ge 2 ] || { echo "usage: sudo $0 <instance-id> <version-label> [rounds]"; exit 1; }
ID=$1; VERSION=$2; ROUNDS=${3:-3}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$PWD/lab_capture/$ID"; mkdir -p "$OUT"
USER_NAME=${SUDO_USER:-$(stat -f%Su /dev/console)}
IFACE=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')
[ -n "$IFACE" ] || { echo "no default route"; exit 1; }
case "$IFACE" in utun*) echo "default route is a tunnel ($IFACE): switch off the VPN / Private Relay"; exit 1;; esac
HOSTS=$(grep -v '^#' "$HERE/urls.txt")
LOG="$OUT/tool_log.tsv"; printf 'time\ttool\ttarget\n' > "$LOG"

# IPv4 only: IPv6 is off for the capture and restored afterwards (window and MSS differ on IPv6)
SERVICE=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $IFACE)" | head -1 | sed 's/^([^)]*) //')
[ -n "$SERVICE" ] || { echo "no network service found for $IFACE"; exit 1; }
V6_WAS=$(networksetup -getinfo "$SERVICE" | awk -F': ' '/^IPv6:/ {print $2}')
[ "$V6_WAS" != Manual ] || echo "note: IPv6 is set manually on $SERVICE; set it again after the capture"
restore_ipv6() { [ "$V6_WAS" = Off ] || networksetup -setv6automatic "$SERVICE" >/dev/null 2>&1; }
trap restore_ipv6 EXIT
networksetup -setv6off "$SERVICE" || { echo "could not switch IPv6 off on $SERVICE"; exit 1; }
sleep 3
curl -sS -m 15 -o /dev/null https://www.google.com/ || { echo "no connectivity over IPv4: stopping"; exit 1; }

tcpdump -i "$IFACE" -n -s 128 -U -w "$OUT/capture.pcap" ip and tcp 2>"$OUT/tcpdump.log" &
TCPDUMP=$!
trap 'kill $TCPDUMP 2>/dev/null; caffeinate_stop; restore_ipv6' EXIT
caffeinate -dims & CAFF=$!
caffeinate_stop() { kill $CAFF 2>/dev/null; }
sleep 2
kill -0 $TCPDUMP 2>/dev/null || { echo "tcpdump failed:"; cat "$OUT/tcpdump.log"; exit 1; }
STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
mark() { printf '%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" >> "$LOG"; }

CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
PROFILE=$(mktemp -d); chown "$USER_NAME" "$PROFILE"
limit() {                                  # macOS has no timeout(1)
    local t=$1; shift
    "$@" & local p=$!
    ( sleep "$t"; kill "$p" 2>/dev/null ) & local w=$!
    wait "$p" 2>/dev/null; kill "$w" 2>/dev/null
}

for round in $(seq 1 "$ROUNDS"); do
    echo "== round $round of $ROUNDS"
    for h in $HOSTS; do
        mark curl "$h"; curl -sS -L -o /dev/null -m 20 "https://$h/" 2>/dev/null
        mark safari "$h"; sudo -u "$USER_NAME" open -g -a Safari "https://$h/" 2>/dev/null; sleep 8
        if [ -x "$CHROME" ]; then
            mark chrome "$h"; limit 40 sudo -u "$USER_NAME" "$CHROME" --headless=new --disable-quic --no-first-run --user-data-dir="$PROFILE" --virtual-time-budget=8000 --dump-dom "https://$h/" >/dev/null 2>&1
        fi
    done
    sudo -u "$USER_NAME" osascript -e 'tell application "Safari" to close every window' >/dev/null 2>&1
    for h in $(echo "$HOSTS" | head -25); do
        mark dns-tcp "$h"; dig +tcp +time=5 +tries=1 "$h" >/dev/null 2>&1
        if xcode-select -p >/dev/null 2>&1; then
            mark python "$h"; limit 20 python3 -c "import urllib.request as u; u.urlopen('https://$h/', timeout=15).read(2048)" 2>/dev/null
        fi
    done
    if xcode-select -p >/dev/null 2>&1; then
        mark git github.com; limit 60 git ls-remote https://github.com/git/git HEAD >/dev/null 2>&1
    fi
    mark ssh github.com; limit 15 ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 git@github.com >/dev/null 2>&1
    if [ "$round" = 1 ]; then
        mark packages softwareupdate; limit 180 softwareupdate --list >/dev/null 2>&1
    fi
done
sleep 15
kill $TCPDUMP 2>/dev/null; wait $TCPDUMP 2>/dev/null; trap - EXIT; caffeinate_stop; restore_ipv6
sudo -u "$USER_NAME" osascript -e 'tell application "Safari" to quit' >/dev/null 2>&1
rm -rf "$PROFILE"

ADDRS=$(ifconfig "$IFACE" | awk '$1=="inet" {printf "\"%s\",", $2} $1=="inet6" {split($2,a,"%"); printf "\"%s\",", a[1]}' | sed 's/,$//')
SYSCTL=""
for k in net.inet.ip.ttl net.inet.tcp.rfc1323 net.inet.tcp.sack net.inet.tcp.mssdflt net.inet.tcp.recvspace net.inet.tcp.ecn_initiate_out net.inet.ip.portrange.first net.inet.ip.portrange.last; do
    SYSCTL="$SYSCTL\"$k\": \"$(sysctl -n "$k" 2>/dev/null)\", "
done
MODEL=$(sysctl -n hw.model); VIRT=$(sysctl -n kern.hv_vmm_present 2>/dev/null || echo 0)
cat > "$OUT/manifest.json" <<EOF
{"instance_id": "$ID", "family": "macos", "version": "$VERSION", "os_pretty": "$(sw_vers -productName) $(sw_vers -productVersion)",
 "kernel": "$(uname -r)", "machine": "$MODEL", "virtualization": "$([ "$VIRT" = 1 ] && echo vm || echo none)",
 "interface": "$IFACE", "mtu": $(ifconfig "$IFACE" | awk '/mtu/ {print $NF; exit}'), "addresses": [$ADDRS],
 "browser": "safari", "ip_version": "ipv4 only", "rounds": $ROUNDS, "started": "$STARTED", "finished": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
 "settings": {${SYSCTL%, }}}
EOF
chown -R "$USER_NAME" "$OUT"
SYNS=$(tcpdump -nr "$OUT/capture.pcap" 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null | wc -l | tr -d ' ')
echo "done: $OUT  ($SYNS SYN packets, aim for at least 2000)"
