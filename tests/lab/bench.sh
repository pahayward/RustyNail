#!/usr/bin/env bash
# M0 benchmark: plain forwarding vs nftables-only firewall vs RustyNail, on the
# same Docker lab. veth numbers only show relative cost and catch regressions;
# they are not cloud figures.  Usage: tests/lab/bench.sh [runs]
set -uo pipefail
cd "$(dirname "$0")"
export COMPOSE_PROJECT_NAME=rustynail-lab
RUNS=${1:-3}
dc() { docker compose "$@"; }
client() { dc exec -T client "$@"; }
node() { dc exec -T node "$@"; }

median() { python3 -c "import sys,statistics;v=[float(x) for x in sys.argv[1:]];print(f'{statistics.median(v):.1f}')" "$@"; }

measure() {
    local mode=$1 tcp=() udp=() crr=()
    for _ in $(seq 1 "$RUNS"); do
        tcp+=("$(client sh -c 'iperf3 -c 10.20.0.10 -t 8 -O 1 -J' | python3 -c "import sys,json;print(json.load(sys.stdin)['end']['sum_received']['bits_per_second']/1e9)")")
        udp+=("$(client sh -c 'iperf3 -c 10.20.0.10 -u -l 64 -b 0 -t 5 -J' | python3 -c "
import sys,json
s=json.load(sys.stdin)['end']['sum']
print((s['packets']-s['lost_packets'])/s['seconds']/1e3)")")
        crr+=("$(client python3 -c "
import socket,time
n=0;end=time.time()+5
while time.time()<end:
    s=socket.create_connection(('10.20.0.10',9000),timeout=2);s.recv(64);s.close();n+=1
print(n/5)")")
    done
    printf "%-10s  tcp %6s Gbit/s   udp-64B %8s kpps   tcp connects %7s /s\n" "$mode" "$(median "${tcp[@]}")" "$(median "${udp[@]}")" "$(median "${crr[@]}")"
}

start_node() {
    local mode=$1
    dc rm -sf node >/dev/null 2>&1
    docker run --rm -v /sys/fs/bpf:/bpf --entrypoint rm rustynail-node:lab -rf /bpf/rustynail-lab
    if [[ $mode == rustynail ]]; then
        dc up -d node >/dev/null
        for _ in $(seq 1 60); do node rustynail-agent status >/dev/null 2>&1 && break; sleep 0.5; done
        sleep 1
    else
        BENCH_NFT=/bench/$mode.nft dc -f compose.yaml -f bench/compose.bench.yaml up -d node >/dev/null
        sleep 2
    fi
}

dc up -d >/dev/null
echo "runs per figure: $RUNS (median shown); host: $(nproc) CPUs, kernel $(uname -r)"
for mode in baseline nftonly rustynail; do
    start_node "$mode"
    measure "$mode"
done
dc down -t 1 >/dev/null 2>&1
docker run --rm -v /sys/fs/bpf:/bpf --entrypoint rm rustynail-node:lab -rf /bpf/rustynail-lab
