#!/bin/sh
# Real tunnel test on Linux with three namespaces:
# client (alru-c) - server (alru-s) - "internet" host (alru-w). Needs root.
set -eu
B=$(realpath "${1:-target/debug/alru-node}")
HERE=$(dirname "$(realpath "$0")")
K=$(mktemp -d)
S= C=
cleanup() {
    kill $S $C 2>/dev/null || true
    for n in c s w; do ip netns del alru-$n 2>/dev/null || true; done
    rm -rf "$K" /etc/netns/alru-c
}
trap cleanup EXIT
in_c() { ip netns exec alru-c "$@"; }
in_s() { ip netns exec alru-s "$@"; }
for n in c s w; do ip netns add alru-$n; ip -n alru-$n link set lo up; done
ip link add c0 netns alru-c type veth peer name s0 netns alru-s
ip link add s1 netns alru-s type veth peer name w0 netns alru-w
ip -n alru-c addr add 192.168.250.2/24 dev c0
ip -n alru-s addr add 192.168.250.1/24 dev s0
ip -n alru-s addr add 203.0.113.1/24 dev s1
ip -n alru-w addr add 203.0.113.10/24 dev w0
for l in c:c0 s:s0 s:s1 w:w0; do ip -n alru-${l%:*} link set ${l#*:} up; done
ip -n alru-c route add default via 192.168.250.1
V6=
if ip -6 -n alru-c addr add 2001:db8:1::2/64 dev c0 nodad 2>/dev/null; then
    V6=1
    ip -6 -n alru-c route add default via 2001:db8:1::1 dev c0
else
    echo "IPv6 is not available here: IPv6 checks SKIPPED"
fi
# Private resolv.conf for the client namespace, so the host one is untouched.
mkdir -p /etc/netns/alru-c
echo "nameserver 192.168.250.1" > /etc/netns/alru-c/resolv.conf
"$B" keygen "$K"
in_s sh "$HERE/server-nat.sh" on s1
server() { ip netns exec alru-s "$B" tunnel-serve 192.168.250.1:7443 "$K" & S=$!; }
server
sleep 1
ip netns exec alru-c "$B" tunnel-connect 192.168.250.1:7443 "$K" --all & C=$!
sleep 2
echo "== through the tunnel (the web host has no route back without NAT)"
in_c ip route get 203.0.113.10
in_c ping -c 2 -W 2 203.0.113.10
echo "== leaks closed: DNS replaced, IPv6 unreachable"
in_c cat /etc/resolv.conf
[ -z "$V6" ] || in_c ip -6 route get 2001:db8:2::1 2>&1 || true
echo "== server restart"
kill $S; wait $S 2>/dev/null || true
sleep 2
in_c ip route get 203.0.113.10
server
sleep 12
in_c ping -c 2 -W 2 203.0.113.10
echo "== Ctrl+C restores routes"
kill -INT $C; wait $C
C=
in_c ip route
in_c cat /etc/resolv.conf
[ -z "$V6" ] || in_c ip -6 route get 2001:db8:2::1
