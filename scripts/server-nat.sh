#!/bin/sh
# Let tunnel clients reach the internet through this Linux server. Needs root.
# Usage: server-nat.sh on|off <internet interface, e.g. eth0>
# Note: clients can also reach networks visible to the server.
set -eu
case "${1:-}" in
    on) op=-A; sysctl -qw net.ipv4.ip_forward=1 ;;
    off) op=-D ;;  # ip_forward is left as is; other software may need it
    *) echo "usage: $0 on|off <interface>" >&2; exit 1 ;;
esac
wan=${2:?interface required}
iptables -t nat $op POSTROUTING -s 10.77.0.0/24 -o "$wan" -j MASQUERADE
iptables $op FORWARD -s 10.77.0.0/24 -o "$wan" -j ACCEPT
iptables $op FORWARD -d 10.77.0.0/24 -i "$wan" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -t mangle $op FORWARD -p tcp --tcp-flags SYN,RST SYN -s 10.77.0.0/24 -j TCPMSS --set-mss 1360
iptables -t mangle $op FORWARD -p tcp --tcp-flags SYN,RST SYN -d 10.77.0.0/24 -j TCPMSS --set-mss 1360
