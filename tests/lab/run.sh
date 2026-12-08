#!/usr/bin/env bash
# RustyNail lab: build, start client -> node -> server containers, run the
# tests, tear everything down (including the bpffs pin directory).
#
#   tests/lab/run.sh            build + test + tear down
#   KEEP=1 tests/lab/run.sh     leave the lab running afterwards
#   SKIP_BUILD=1 ...            reuse the images already built
#
# Everything runs inside the lab containers' own network namespaces.
set -uo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
export COMPOSE_PROJECT_NAME=rustynail-lab

dc() { docker compose "$@"; }
node() { dc exec -T node "$@"; }
client() { dc exec -T client "$@"; }
server() { dc exec -T server "$@"; }
agent() { node rustynail-agent "$@"; }
counter() { agent status --json | python3 -c "import sys,json;print(json.load(sys.stdin)['counters']['$1'])"; }
rule_hits() { agent status --json | python3 -c "import sys,json;print(sum(r['hits'] for r in json.load(sys.stdin)['rules'] if r['id']==$1))"; }

export -f dc node client server agent counter rule_hits
PASS=0
FAIL=0
FAILED=()
ok() { echo "PASS  $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL  $1 (got: $2)"; FAIL=$((FAIL + 1)); FAILED+=("$1"); }
# expect NAME WANT-PREFIX command...  : passes if the command's output starts with WANT-PREFIX
expect() {
    local name=$1 want=$2
    shift 2
    local got
    got=$("$@" 2>&1 | tail -1)
    if [[ "$got" == "$want"* ]]; then ok "$name"; else bad "$name" "$got"; fi
}

build() {
    echo "== build"
    (cd "$ROOT" && cargo build --release -p rustynail-agent) || exit 1
    mkdir -p "$ROOT/target/docker"
    cp "$ROOT/target/release/rustynail-agent" "$ROOT/target/docker/"
    docker build -q -t rustynail-node:lab -f "$ROOT/deploy/node.Dockerfile" "$ROOT/target/docker" >/dev/null || exit 1
    docker build -q -t rustynail-labhost:lab -f labhost.Dockerfile . >/dev/null || exit 1
}

teardown() {
    if [[ "${KEEP:-0}" == 1 ]]; then
        echo "== lab left running (KEEP=1); tear down with: docker compose -p rustynail-lab -f $PWD/compose.yaml down -t 1"
        return
    fi
    echo "== teardown"
    dc logs node >"$ROOT/target/lab-node.log" 2>&1 || true
    dc down -t 1 >/dev/null 2>&1
    docker run --rm -v /sys/fs/bpf:/bpf --entrypoint rm rustynail-node:lab -rf /bpf/rustynail-lab
    echo "node log saved to target/lab-node.log"
}

wait_ready() {
    for _ in $(seq 1 60); do
        if agent status --json 2>/dev/null | python3 -c "import sys,json;d=json.load(sys.stdin);sys.exit(0 if d['policy'] and d['policy']['ok'] and d['links']>=4 else 1)" 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    echo "agent did not become ready"
    dc logs node | tail -40
    return 1
}

# A fixed-rate UDP stream (50 Mbit/s, below what the lab receiver can absorb):
# iperf3 counts lost datagrams by sequence number.
udp_start() {
    RCVBUF0=$(rcvbuf_errors)
    FWDROP0=$(fw_drops)
    client sh -c 'iperf3 -c 10.20.0.10 -u -b 50M -l 1200 -t 8 -J > /tmp/udp.json 2>&1' &
    UDP=$!
    sleep 2
}
# Datagrams the server's socket dropped because its receive buffer was full
# (the receiver fell behind; not a network loss).
rcvbuf_errors() { server sh -c 'grep "^Udp:" /proc/net/snmp | tail -1' | awk '{print $6}'; }
# RustyNail's IPv4 drop counters added up (IPv6 neighbour traffic is unrelated).
fw_drops() { agent status --json | python3 -c "import sys,json;print(sum(v for k,v in json.load(sys.stdin)['counters'].items() if k.startswith('blocked_') and k != 'blocked_ipv6'))"; }
udp_check() {
    wait $UDP
    local r lost sent rcv fw
    r=$(client python3 -c "import json;s=json.load(open('/tmp/udp.json'))['end']['sum'];print(s['lost_packets'], s['packets'])" 2>/dev/null || echo "error error")
    lost=${r% *}
    sent=${r#* }
    rcv=$(( $(rcvbuf_errors) - RCVBUF0 ))
    fw=$(( $(fw_drops) - FWDROP0 ))
    if [[ "$lost" == 0 ]]; then
        ok "$1 ($sent packets)"
    elif [[ "$lost" =~ ^[0-9]+$ && "$lost" -le "$rcv" && "$fw" == 0 ]]; then
        ok "$1 ($sent packets; $lost dropped by the receiving socket's full buffer, none in the network)"
    else
        bad "$1" "lost $lost of $sent, receiver buffer drops $rcv, firewall drops $fw"
    fi
}

# Kills the agent; the container loop restarts it unless /tmp/hold exists.
kill_agent() { node sh -c 'pkill -9 -x rustynail-agent; sleep 0.3; true'; }

[[ "${SKIP_BUILD:-0}" == 1 ]] || build
docker run --rm -v /sys/fs/bpf:/bpf --entrypoint rm rustynail-node:lab -rf /bpf/rustynail-lab
trap teardown EXIT
echo "== start lab"
dc up -d --force-recreate >/dev/null || exit 1
wait_ready || exit 1

echo "== M0: environment"
expect "node container is not privileged" "false" docker inspect -f '{{.HostConfig.Privileged}}' rustynail-lab-node-1
expect "programs attached with tcx links (2 interfaces x 2)" "4" bash -c "agent status --json | python3 -c 'import sys,json;print(json.load(sys.stdin)[\"links\"])'"

echo "== M1: forwarding and policy"
expect "allowed TCP is forwarded and masqueraded" "open 10.20.0.2" client probe.py tcp 10.20.0.10 9000
expect "allowed TCP port 80" "open" client probe.py tcp 10.20.0.10 80
expect "default deny drops TCP 22" "timeout" client probe.py tcp 10.20.0.10 22
expect "reject rule answers TCP 23 with a reset" "refused" client probe.py tcp 10.20.0.10 23
expect "ICMP echo allowed by rule" "PING" bash -c "client ping -c1 -W2 10.20.0.10 | head -1"
expect "allowed UDP gets its reply" "reply 10.20.0.2" client probe.py udp 10.20.0.10 9001
expect "ICMP port unreachable for a tracked flow reaches the client" "refused" client probe.py udp 10.20.0.10 9999
expect "inbound from wan to lan is denied" "timeout" server probe.py tcp 10.10.0.10 9000
expect "port forward wan:8080 -> client:9000" "open 10.20.0.10" server probe.py tcp 10.20.0.2 8080
expect "lan may ping the node (zone node rule)" "PING" bash -c "client ping -c1 -W2 10.10.0.2 | head -1"
expect "wan may not ping the node" "timeout" bash -c "server ping -c1 -W2 10.20.0.2 >/dev/null && echo replied || echo timeout"
hits=$(rule_hits 20)
if [[ "$hits" -gt 0 ]]; then ok "rule hit counters (rule 20: $hits)"; else bad "rule hit counters" "$hits"; fi

echo "== M0/M1: fragments"
expect "fragmented UDP through an allowed flow, both directions" "reply 10.20.0.2 4000" client probe.py udp 10.20.0.10 9001 4000
expect "fragmented UDP from wan to lan is denied" "timeout" server probe.py udp 10.10.0.10 9001 4000

echo "== M1: stateless checks"
before=$(counter blocked_tcp_no_flow)
client python3 -c "from scapy.all import *; send(IP(dst='10.20.0.10')/TCP(sport=40001,dport=80,flags='A'), verbose=0)"
sleep 0.3
after=$(counter blocked_tcp_no_flow)
if [[ "$after" -gt "$before" ]]; then ok "TCP without SYN cannot open a flow"; else bad "TCP without SYN cannot open a flow" "$before -> $after"; fi
before=$(counter blocked_icmp_unrelated)
server python3 -c "from scapy.all import *; send(IP(dst='10.10.0.10')/ICMP(type=3,code=3)/IP(src='10.10.0.10',dst='10.20.0.10')/UDP(sport=1234,dport=5678), verbose=0)"
sleep 0.3
after=$(counter blocked_icmp_unrelated)
if [[ "$after" -gt "$before" ]]; then ok "unrelated ICMP error is dropped"; else bad "unrelated ICMP error is dropped" "$before -> $after"; fi

echo "== hazard 1: rejected client retrying with the same ports"
expect "first attempt from port 40023 is refused" "refused" client probe.py tcpsport 10.20.0.10 23 40023
expect "retry from the same port is still refused" "refused" client probe.py tcpsport 10.20.0.10 23 40023
n=$(agent flows --json | python3 -c "import sys,json;print(sum(1 for f in json.load(sys.stdin) if f['dst'].endswith(':23') or f['src'].endswith(':23')))")
if [[ "$n" == 0 ]]; then ok "no flow state created by the reset"; else bad "no flow state created by the reset" "$n flows"; fi

echo "== M1: policy reload"
udp_start
r1=$(counter flows_revoked_by_policy)
agent apply /policies/basic.toml >/dev/null && agent apply /policies/basic.toml >/dev/null && agent apply /policies/basic.toml >/dev/null
udp_check "three reloads during a UDP stream: no packet lost"
r2=$(counter flows_revoked_by_policy)
if [[ "$r1" == "$r2" ]]; then ok "reloads with an unchanged policy revoke no flow"; else bad "reloads revoke no flow" "$r1 -> $r2"; fi

client probe.py hold 10.20.0.10 9000 6 >/tmp/rn-hold.txt 2>&1 &
HOLD=$!
sleep 1.5
agent apply /policies/no-9000.toml >/dev/null
wait $HOLD
got=$(tail -1 /tmp/rn-hold.txt)
if [[ "$got" == "cut after"* ]]; then ok "removing the allow rule cuts an established flow ($got)"; else bad "removing the allow rule cuts an established flow" "$got"; fi
expect "new connection to 9000 now denied" "timeout" client probe.py tcp 10.20.0.10 9000
agent apply /policies/basic.toml >/dev/null
expect "allowed again after restoring the policy" "open" client probe.py tcp 10.20.0.10 9000
expect "invalid policy is rejected and the old one kept" "error" bash -c "printf '[[rule]]\nname=\"x\"\naction=\"allow\"\ndport=[\"1\"]\n' | node sh -c 'cat > /tmp/bad.toml'; agent apply /tmp/bad.toml >/dev/null 2>&1 && echo applied || echo error"

echo "== M0/M1: agent crash and restart (pinned maps and links)"
client probe.py hold 10.20.0.10 9000 8 >/tmp/rn-hold.txt 2>&1 &
HOLD=$!
udp_start
kill_agent
sleep 2.5
kill_agent
udp_check "two agent restarts during a UDP stream: no packet lost"
wait $HOLD
got=$(tail -1 /tmp/rn-hold.txt)
if [[ "$got" == "held"* ]]; then ok "established flow survives two agent restarts ($got)"; else bad "established flow survives agent restarts" "$got"; fi
wait_ready && ok "agent back and policy applied after restart" || bad "agent restart" "not ready"
if [[ $(dc logs node 2>&1 | grep -c "replaced programs") -gt 0 ]]; then ok "restart replaced programs behind pinned tcx links"; else bad "link replacement" "no log line"; fi

echo "== fail closed while the agent is down"
node touch /tmp/hold
kill_agent
expect "agent down: denied traffic still dropped" "timeout" client probe.py tcp 10.20.0.10 22
expect "agent down: allowed traffic still forwarded" "open" client probe.py tcp 10.20.0.10 9000

echo "== hazard 3: nftables ruleset flushed while the agent is down"
node nft flush ruleset
expect "rejected traffic is not forwarded without nftables" "timeout" client probe.py tcp 10.20.0.10 23
expect "denied traffic is not forwarded without nftables" "timeout" client probe.py tcp 10.20.0.10 22
eg=$(counter blocked_egress_guard)
if [[ "$eg" -gt 0 ]]; then ok "egress guard dropped the REJECT-marked packets ($eg)"; else bad "egress guard counter" "$eg"; fi
node rm -f /tmp/hold
wait_ready || true
expect "agent restores nftables on start: reject works again" "refused" client probe.py tcp 10.20.0.10 23
node nft flush ruleset
sleep 3
expect "agent restores a flushed ruleset while running" "table inet rustynail" bash -c "node nft list ruleset | head -1"

echo "== detach keeps the guard"
node touch /tmp/hold
kill_agent
agent detach >/dev/null
expect "after detach nothing is forwarded" "timeout" client probe.py tcp 10.20.0.10 9000
node rm -f /tmp/hold
wait_ready || true
expect "agent re-attaches on start" "open" client probe.py tcp 10.20.0.10 9000

echo
echo "== $PASS passed, $FAIL failed"
for f in "${FAILED[@]}"; do echo "   failed: $f"; done
[[ $FAIL == 0 ]]
