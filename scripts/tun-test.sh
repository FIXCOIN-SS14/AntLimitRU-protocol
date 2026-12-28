#!/bin/sh
# Real tunnel test on Linux: two network namespaces on one machine. Needs root.
set -eu
B=${1:-target/debug/alru-node}
K=$(mktemp -d)
cleanup() {
    kill ${S:-} ${C:-} 2>/dev/null || true
    ip netns del alru-a 2>/dev/null || true
    ip netns del alru-b 2>/dev/null || true
    rm -rf "$K"
}
trap cleanup EXIT
ip netns add alru-a
ip netns add alru-b
ip link add alru-va netns alru-a type veth peer name alru-vb netns alru-b
ip -n alru-a addr add 192.168.250.1/24 dev alru-va
ip -n alru-b addr add 192.168.250.2/24 dev alru-vb
ip -n alru-a link set alru-va up
ip -n alru-b link set alru-vb up
"$B" keygen "$K"
ip netns exec alru-a "$B" tunnel-serve 192.168.250.1:7443 "$K" & S=$!
sleep 1
ip netns exec alru-b "$B" tunnel-connect 192.168.250.1:7443 "$K" & C=$!
sleep 2
ip netns exec alru-b ping -c 3 -W 2 10.77.0.1
ip netns exec alru-b ping -c 2 -W 2 -s 1300 10.77.0.1
