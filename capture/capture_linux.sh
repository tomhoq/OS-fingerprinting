#!/usr/bin/env bash
# Labeled traffic capture on a Linux machine or VM (see capture/README.md).
#
#   sudo ./capture_linux.sh <instance-id> <version-label> [rounds]
#   sudo ./capture_linux.sh ubuntu2404-a ubuntu24.04 3
#
# Captures inside the guest, TCP only, first 128 bytes of each packet. Writes
# lab_capture/<instance-id>/{capture.pcap,manifest.json,tool_log.tsv}.
set -u
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
[ $# -ge 2 ] || { echo "usage: sudo $0 <instance-id> <version-label> [rounds]"; exit 1; }
ID=$1; VERSION=$2; ROUNDS=${3:-3}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$PWD/lab_capture/$ID"; mkdir -p "$OUT"
USER_NAME=${SUDO_USER:-root}
command -v tcpdump >/dev/null || { echo "install tcpdump first"; exit 1; }
IFACE=$(ip route show default | awk '/default/ {print $5; exit}')
[ -n "$IFACE" ] || { echo "no default route"; exit 1; }
HOSTS=$(grep -v '^#' "$HERE/urls.txt")
LOG="$OUT/tool_log.tsv"; printf 'time\ttool\ttarget\n' > "$LOG"

# IPv4 only: IPv6 is off for the capture and restored afterwards (window and MSS differ on IPv6)
V6_ALL=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo 1)
V6_DEFAULT=$(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null || echo 1)
restore_ipv6() {
    sysctl -qw net.ipv6.conf.all.disable_ipv6="$V6_ALL" net.ipv6.conf.default.disable_ipv6="$V6_DEFAULT" 2>/dev/null
}
trap restore_ipv6 EXIT
sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 2>/dev/null
sleep 3
curl -sS -m 15 -o /dev/null https://www.google.com/ || { echo "no connectivity over IPv4: stopping"; exit 1; }

KEEP_ROOT=""                               # Fedora's tcpdump would drop to this user and fail to write the file
id tcpdump >/dev/null 2>&1 && KEEP_ROOT="-Z root"
tcpdump $KEEP_ROOT -i "$IFACE" -n -s 128 -U -w "$OUT/capture.pcap" ip and tcp 2>"$OUT/tcpdump.log" &
TCPDUMP=$!
trap 'kill $TCPDUMP 2>/dev/null; restore_ipv6' EXIT
sleep 2
kill -0 $TCPDUMP 2>/dev/null || { echo "tcpdump failed:"; cat "$OUT/tcpdump.log"; exit 1; }
STARTED=$(date -u +%FT%TZ)
mark() { printf '%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$1" "$2" >> "$LOG"; }

BROWSER=""
for b in google-chrome chromium chromium-browser firefox; do
    command -v "$b" >/dev/null && { BROWSER=$b; break; }
done
PROFILE=$(mktemp -d); chown "$USER_NAME" "$PROFILE"
[ "$BROWSER" = firefox ] && echo 'user_pref("network.http.http3.enable", false);' > "$PROFILE/user.js"
browse() {
    case "$BROWSER" in
        firefox) sudo -u "$USER_NAME" timeout 40 firefox --headless --profile "$PROFILE" --screenshot "$PROFILE/s.png" "https://$1/" >/dev/null 2>&1 ;;
        "") ;;
        *) sudo -u "$USER_NAME" timeout 40 "$BROWSER" --headless=new --disable-quic --no-first-run --user-data-dir="$PROFILE" --virtual-time-budget=8000 --dump-dom "https://$1/" >/dev/null 2>&1 ;;
    esac
}

for round in $(seq 1 "$ROUNDS"); do
    echo "== round $round of $ROUNDS"
    for h in $HOSTS; do
        mark curl "$h"; curl -sS -L -o /dev/null -m 20 "https://$h/" 2>/dev/null
        mark browser "$h"; browse "$h"
    done
    for h in $(echo "$HOSTS" | head -25); do
        command -v wget >/dev/null && { mark wget "$h"; wget -q -O /dev/null -T 15 -t 1 "https://$h/"; }
        command -v python3 >/dev/null && { mark python "$h"; timeout 20 python3 -c "import urllib.request as u; u.urlopen('https://$h/', timeout=15).read(2048)" 2>/dev/null; }
        command -v dig >/dev/null && { mark dns-tcp "$h"; dig +tcp +time=5 +tries=1 "$h" >/dev/null 2>&1; }
    done
    command -v git >/dev/null && { mark git github.com; timeout 60 git ls-remote https://github.com/git/git HEAD >/dev/null 2>&1; }
    command -v ssh >/dev/null && { mark ssh github.com; timeout 15 ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 git@github.com >/dev/null 2>&1; }
    if [ "$round" = 1 ]; then
        command -v apt-get >/dev/null && { mark packages apt; timeout 300 apt-get update >/dev/null 2>&1; }
        command -v dnf >/dev/null && { mark packages dnf; timeout 300 dnf -q check-update >/dev/null 2>&1; }
    fi
done
sleep 15                                   # let closing handshakes and late replies arrive
kill $TCPDUMP 2>/dev/null; wait $TCPDUMP 2>/dev/null; trap - EXIT; restore_ipv6
rm -rf "$PROFILE"

. /etc/os-release 2>/dev/null
ADDRS=$(ip -o addr show dev "$IFACE" | awk '{split($4,a,"/"); printf "\"%s\",", a[1]}' | sed 's/,$//')
SYSCTL=""
for k in net.ipv4.ip_default_ttl net.ipv4.tcp_timestamps net.ipv4.tcp_sack net.ipv4.tcp_window_scaling net.ipv4.tcp_ecn net.ipv4.tcp_rmem net.ipv4.ip_local_port_range net.ipv4.ip_no_pmtu_disc; do
    SYSCTL="$SYSCTL\"$k\": \"$(sysctl -n "$k" 2>/dev/null | tr '\t' ' ')\", "
done
cat > "$OUT/manifest.json" <<EOF
{"instance_id": "$ID", "family": "linux", "version": "$VERSION", "os_pretty": "${PRETTY_NAME:-unknown}",
 "kernel": "$(uname -r)", "machine": "$(uname -m)", "memory_kb": $(awk '/MemTotal/ {print $2}' /proc/meminfo),
 "virtualization": "$(systemd-detect-virt 2>/dev/null || echo unknown)",
 "interface": "$IFACE", "mtu": $(cat /sys/class/net/"$IFACE"/mtu), "addresses": [$ADDRS],
 "browser": "$BROWSER", "ip_version": "ipv4 only", "rounds": $ROUNDS, "started": "$STARTED", "finished": "$(date -u +%FT%TZ)",
 "settings": {${SYSCTL%, }}}
EOF
chown -R "$USER_NAME" "$OUT"
SYNS=$(tcpdump -nr "$OUT/capture.pcap" 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null | wc -l)
echo "done: $OUT  ($SYNS SYN packets, aim for at least 2000)"
