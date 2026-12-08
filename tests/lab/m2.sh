#!/usr/bin/env bash
# M2 lab: console + PostgreSQL + two nodes. Nodes enroll with join tokens,
# receive policy, a policy that cannot be confirmed rolls back by itself, the
# operator rolls back to an earlier version, and a read-only user is refused
# every change. Everything runs in the lab containers' own network namespaces.
#
#   tests/lab/m2.sh            build + test + tear down
#   KEEP=1 tests/lab/m2.sh     leave the lab running afterwards
#   SKIP_BUILD=1 ...           reuse the images already built
set -uo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
export COMPOSE_PROJECT_NAME=rustynail-m2
export COMPOSE_FILE=compose.console.yaml

dc() { docker compose "$@"; }
api() { dc exec -T driver api.py "$@"; }
ro_api() { dc exec -T driver api.py -s ro "$@"; }
client() { dc exec -T client "$@"; }
agent1() { dc exec -T node1 rustynail-agent "$@"; }
agent2() { dc exec -T node2 rustynail-agent "$@"; }
# json EXPR: evaluates EXPR with `d` = the JSON body of an api.py reply on stdin
json() { python3 -c "import sys,json;s=sys.stdin.read().split(' ',1);d=json.loads(s[1]);print($1)"; }
export -f dc api ro_api client agent1 agent2 json

PASS=0
FAIL=0
FAILED=()
ok() { echo "PASS  $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL  $1 (got: $2)"; FAIL=$((FAIL + 1)); FAILED+=("$1"); }
expect() {
    local name=$1 want=$2
    shift 2
    local got
    got=$("$@" 2>&1 | tail -1)
    if [[ "$got" == "$want"* ]]; then ok "$name"; else bad "$name" "$got"; fi
}
# wait_for NAME WANT SECONDS command... : polls until the output starts with WANT
wait_for() {
    local name=$1 want=$2 secs=$3
    shift 3
    local got=""
    for _ in $(seq 1 $((secs * 2))); do
        got=$("$@" 2>&1 | tail -1)
        if [[ "$got" == "$want"* ]]; then ok "$name"; return 0; fi
        sleep 0.5
    done
    bad "$name" "$got"
    return 1
}

build() {
    echo "== build"
    # The console embeds the web UI, so build it first.
    (cd "$ROOT/web" && { [[ -d node_modules ]] || npm ci --no-audit --no-fund; } && npm run build) || exit 1
    (cd "$ROOT" && cargo build --release -p rustynail-agent -p rustynail-console) || exit 1
    mkdir -p "$ROOT/target/docker"
    cp "$ROOT/target/release/rustynail-agent" "$ROOT/target/release/rustynail-console" "$ROOT/target/docker/"
    docker build -q -t rustynail-node:lab -f "$ROOT/deploy/node.Dockerfile" "$ROOT/target/docker" >/dev/null || exit 1
    docker build -q -t rustynail-console:lab -f "$ROOT/deploy/console.Dockerfile" "$ROOT/target/docker" >/dev/null || exit 1
    docker build -q -t rustynail-labhost:lab -f labhost.Dockerfile . >/dev/null || exit 1
}

teardown() {
    if [[ "${KEEP:-0}" == 1 ]]; then
        echo "== lab left running (KEEP=1): web UI at https://${UI_BIND:-127.0.0.1}:${UI_PORT:-8443}/ (self-signed certificate)"
        echo "   admin / lab admin password, viewer / lab viewer password"
        echo "   tear down with: docker compose -p rustynail-m2 -f $PWD/compose.console.yaml down -t 1"
        return
    fi
    echo "== teardown"
    dc logs console >"$ROOT/target/m2-console.log" 2>&1 || true
    dc logs node1 node2 >"$ROOT/target/m2-nodes.log" 2>&1 || true
    dc down -t 1 >/dev/null 2>&1
    docker run --rm -v /sys/fs/bpf:/bpf --entrypoint rm rustynail-node:lab -rf /bpf/rustynail-m2
    echo "logs saved to target/m2-console.log and target/m2-nodes.log"
}

[[ "${SKIP_BUILD:-0}" == 1 ]] || build
dc down -t 1 >/dev/null 2>&1
docker run --rm -v /sys/fs/bpf:/bpf --entrypoint rm rustynail-node:lab -rf /bpf/rustynail-m2
trap teardown EXIT

echo "== start console"
dc up -d db console driver client server >/dev/null 2>&1 || { dc up -d db console driver client server; exit 1; }
wait_for "console answers over HTTPS" "200" 60 api GET /api/health
expect "console serves the web UI" "ui" bash -c "dc exec -T driver curl -sk https://10.30.0.5:8443/nodes | grep -q 'id=\"root\"' && echo ui"

echo "== users"
expect "console asks for first-time setup" "True" bash -c "api GET /api/setup | json 'd[\"needed\"]'"
expect "console runs as a non-root user" "10001" bash -c "dc exec -T console id -u"
TOKEN=$(dc exec -T console cat /var/lib/rustynail-console/setup-token)
expect "wrong setup token refused" "403" api POST /api/setup '{"token":"wrong","username":"admin","password":"lab admin password"}'
expect "first admin created with the setup token" "200" api POST /api/setup "{\"token\":\"$TOKEN\",\"username\":\"admin\",\"password\":\"lab admin password\"}"
expect "setup token works only once" "403" api POST /api/setup "{\"token\":\"$TOKEN\",\"username\":\"admin2\",\"password\":\"lab admin password\"}"
expect "admin signs in" "200" api login admin "lab admin password"
expect "wrong password refused" "401" api login admin "not the password"
expect "admin creates a read-only user" "201" api POST /api/users '{"username":"viewer","password":"lab viewer password","role":"readonly"}'
expect "read-only user signs in" "200" ro_api login viewer "lab viewer password"
expect "session cookie is Secure, HttpOnly, SameSite=Strict" "ok" bash -c \
    "dc exec -T driver python3 -c \"
import json,ssl,urllib.request
c=ssl.create_default_context();c.check_hostname=False;c.verify_mode=ssl.CERT_NONE
r=urllib.request.Request('https://10.30.0.5:8443/api/auth/login',json.dumps({'username':'viewer','password':'lab viewer password'}).encode(),{'content-type':'application/json'})
h=urllib.request.urlopen(r,context=c).headers['set-cookie']
print('ok' if all(x in h for x in ('Secure','HttpOnly','SameSite=Strict','__Host-')) else h)\""

echo "== enrollment"
GROUP=$(api POST /api/groups '{"name":"edge"}' | json 'd["id"]')
T1=$(api POST /api/join-tokens "{\"description\":\"node1\",\"group_id\":$GROUP}" | json 'd["token"]')
T2=$(api POST /api/join-tokens '{"description":"node2"}' | json 'd["token"]')
expect "join token carries the CA fingerprint" "rn1." echo "$T1"
NODE1_TOKEN=$T1 NODE2_TOKEN=$T2 dc up -d node1 node2 >/dev/null 2>&1
wait_for "two nodes enroll and connect" "2" 60 bash -c "api GET /api/nodes | json 'sum(1 for n in d if n[\"online\"])'"
N1=$(api GET /api/nodes | json '[n["id"] for n in d if n["hostname"]=="node1"][0]')
N2=$(api GET /api/nodes | json '[n["id"] for n in d if n["hostname"]=="node2"][0]')
expect "token's group is applied to node1" "edge" bash -c "api GET /api/nodes/$N1 | json 'd[\"group_name\"]'"
expect "node key is private to the node (0600)" "600" bash -c "dc exec -T node1 stat -c %a /var/lib/rustynail/console/node.key"
expect "a used join token is refused" "refused" bash -c \
    "dc exec -T node1 rustynail-agent --state-dir /tmp/again enroll --console 10.30.0.5:8444 --token '$T1' 2>&1 | grep -q 'join token is invalid, used or expired' && echo refused || echo accepted"
expect "a token for another CA is refused" "refused" bash -c \
    "dc exec -T node1 rustynail-agent --state-dir /tmp/again2 enroll --console 10.30.0.5:8444 --token 'rn1.x.$(printf 'a%.0s' $(seq 64))' 2>&1 | grep -q 'does not match the fingerprint' && echo refused || echo accepted"
expect "no policy yet: node1 forwards nothing" "timeout" client probe.py tcp 10.50.0.10 9000

echo "== policy rollout"
mkpolicy() { python3 -c "import json,sys;print(json.dumps({'name':sys.argv[1],'toml':open(sys.argv[2]).read()}))" "$1" "$2"; }
PID=$(api POST /api/policies "$(mkpolicy lab policies/m2-basic.toml)" | json 'd["id"]')
V1=$(api POST /api/policies/$PID/publish '{"comment":"basic"}' | json 'd["version_id"]')
H1=$(api GET /api/versions/$V1 | json 'd["hash"]')
expect "read-only user cannot deploy" "403" ro_api POST /api/deployments "{\"version_id\":$V1,\"target\":{\"kind\":\"all\"}}"
expect "deploy version 1 to all nodes" "201" api POST /api/deployments "{\"version_id\":$V1,\"target\":{\"kind\":\"all\"},\"confirm_timeout_secs\":15}"
wait_for "node1 applies and confirms version 1" "confirmed" 30 bash -c "api GET /api/nodes/$N1 | json 'd[\"deploy_state\"]'"
wait_for "node2 applies and confirms version 1" "confirmed" 30 bash -c "api GET /api/nodes/$N2 | json 'd[\"deploy_state\"]'"
expect "node1 reports the version 1 hash" "$H1" bash -c "api GET /api/nodes/$N1 | json 'd[\"active_hash\"]'"
expect "node1 enforces it: allowed TCP forwarded" "open 10.50.0.2" client probe.py tcp 10.50.0.10 9000
expect "node1 enforces it: default deny" "timeout" client probe.py tcp 10.50.0.10 22
expect "node1 reports interface zones" "lan" bash -c "api GET /api/nodes/$N1 | json 'sorted(i[\"zone\"] for i in d[\"interfaces\"] if i[\"zone\"])[0]'"

echo "== reporting"
for p in 25 26 27; do client probe.py tcp 10.50.0.10 $p 1 >/dev/null; done
wait_for "blocked connections show up as events" "True" 30 bash -c \
    "api 'GET' '/api/events?node=$N1&kind=drop&addr=10.40.0.10/32' | json 'any(e[\"dport\"]==25 for e in d[\"events\"])'"
wait_for "counters reach the console" "True" 30 bash -c "api GET '/api/stats/summary?range=1h&node=$N1' | json 'd[\"counters\"].get(\"rx_packets\",0)>0 and d[\"blocked_total\"]>0'"
wait_for "rule hits reach the console with names" "True" 30 bash -c "api GET '/api/stats/rules?range=1h' | json 'any(r[\"name\"] for r in d[\"rules\"])'"
expect "top blocked sources include the client" "10.40.0.10" bash -c "api GET '/api/stats/top-blocked?range=1h' | json 'd[\"sources\"][0][\"src\"]'"
expect "time series per minute" "1m" bash -c "api GET '/api/stats/series?range=1h' | json 'd[\"resolution\"]'"
expect "read-only user can read reports" "200" ro_api GET '/api/stats/summary?range=1h'

echo "== commit-confirm: a policy node2 cannot confirm rolls back by itself"
# Block NEW connections from node2 to the console. The existing stream stays
# up, so only a confirmation over a new connection can tell the difference.
dc exec -T node2 nft -f - <<'EOF'
table inet labblock {
  chain out {
    type filter hook output priority 0; policy accept;
    ip daddr 10.30.0.5 tcp dport 8444 ct state new drop
  }
}
EOF
api PUT /api/policies/$PID/draft "$(python3 -c "import json;print(json.dumps({'toml':open('policies/m2-no-9000.toml').read()}))")" >/dev/null
V2=$(api POST /api/policies/$PID/publish '{"comment":"no 9000"}' | json 'd["version_id"]')
expect "deploy version 2 to node2 (confirm within 10 s)" "201" api POST /api/deployments "{\"version_id\":$V2,\"target\":{\"kind\":\"node\",\"id\":\"$N2\"},\"confirm_timeout_secs\":10}"
wait_for "node2 applies version 2" "applied" 15 bash -c "api GET /api/nodes/$N2 | json 'd[\"deploy_state\"]'"
wait_for "node2 cannot confirm and rolls back" "rolled_back" 40 bash -c "api GET /api/nodes/$N2 | json 'd[\"deploy_state\"]'"
expect "node2 is back on version 1" "$H1" bash -c "api GET /api/nodes/$N2 | json 'd[\"active_hash\"]'"
expect "node2 stayed connected (old stream survived)" "True" bash -c "api GET /api/nodes/$N2 | json 'd[\"online\"]'"
expect "rollback shows as an alert" "True" bash -c "api GET /api/alerts | json 'any(a[\"kind\"]==\"deploy_rolled_back\" for a in d[\"alerts\"])'"
dc exec -T node2 nft delete table inet labblock
sleep 4
expect "a rolled-back version is not pushed again" "rolled_back" bash -c "api GET /api/nodes/$N2 | json 'd[\"deploy_state\"]'"

echo "== operator rollback on node1"
expect "deploy version 2 to node1" "201" api POST /api/deployments "{\"version_id\":$V2,\"target\":{\"kind\":\"node\",\"id\":\"$N1\"}}"
wait_for "node1 confirms version 2" "confirmed" 30 bash -c "api GET /api/nodes/$N1 | json 'd[\"deploy_state\"]'"
expect "version 2 blocks port 9000 on node1" "timeout" client probe.py tcp 10.50.0.10 9000
expect "roll back: deploy version 1 to node1 again" "201" api POST /api/deployments "{\"version_id\":$V1,\"target\":{\"kind\":\"node\",\"id\":\"$N1\"}}"
wait_for "node1 confirms version 1" "confirmed" 30 bash -c "api GET /api/nodes/$N1 | json 'd[\"deploy_state\"]'"
expect "port 9000 open again after the rollback" "open" client probe.py tcp 10.50.0.10 9000
expect "version history lists both versions" "2" bash -c "api GET /api/policies/$PID/versions | json 'len(d)'"
expect "diff is empty while the draft equals version 2" "False" bash -c "api GET /api/policies/$PID/diff | json 'd[\"changed\"]'"
api PUT /api/policies/$PID/draft "$(python3 -c "import json;print(json.dumps({'toml':open('policies/m2-basic.toml').read()}))")" >/dev/null
expect "diff shows port 9000 added to the draft" "True" bash -c "api GET /api/policies/$PID/diff | json 'd[\"changed\"] and any(l.startswith(\"+\") and \"9000\" in l for l in d[\"diff\"].splitlines())'"
api PUT /api/policies/$PID/draft "$(python3 -c "import json;print(json.dumps({'toml':open('policies/m2-no-9000.toml').read()}))")" >/dev/null
expect "simulator agrees with the node (port 9000 under v1)" "allow" bash -c \
    "ro_api POST /api/simulate '{\"version_id\":$V1,\"src\":\"10.40.0.10\",\"dst\":\"10.50.0.10\",\"proto\":\"tcp\",\"dport\":9000,\"in_zone\":\"lan\",\"out_zone\":\"wan\"}' | json 'd[\"action\"]'"

echo "== resilience"
dc stop -t 1 console >/dev/null 2>&1
expect "console down: node1 keeps enforcing (allowed)" "open" client probe.py tcp 10.50.0.10 9000
expect "console down: node1 keeps enforcing (denied)" "timeout" client probe.py tcp 10.50.0.10 22
dc start console >/dev/null 2>&1
wait_for "nodes reconnect when the console returns" "2" 60 bash -c "api GET /api/nodes | json 'sum(1 for n in d if n[\"online\"])'"
expect "admin session survives a console restart (server-side sessions)" "200" api GET /api/auth/me
dc exec -T node1 sh -c 'touch /tmp/hold; pkill -f "rustynail-agent run"' >/dev/null 2>&1
wait_for "agent stop shows node1 offline" "False" 30 bash -c "api GET /api/nodes/$N1 | json 'd[\"online\"]'"
dc exec -T node1 rm -f /tmp/hold
wait_for "agent restart: node1 back online" "True" 30 bash -c "api GET /api/nodes/$N1 | json 'd[\"online\"]'"
expect "after restart node1 still on version 1, confirmed" "confirmed $H1" bash -c "api GET /api/nodes/$N1 | json 'd[\"deploy_state\"]+\" \"+d[\"active_hash\"]'"

echo "== read-only user is refused every change"
for r in "POST /api/users {}" "PATCH /api/users/1 {}" "DELETE /api/users/1" "POST /api/policies {}" \
         "PUT /api/policies/$PID/draft {}" "POST /api/policies/$PID/publish {}" "DELETE /api/policies/$PID" \
         "POST /api/versions/$V1/restore {}" "POST /api/deployments {}" "PATCH /api/nodes/$N1 {}" \
         "POST /api/nodes/$N1/revoke {}" "DELETE /api/nodes/$N1" "POST /api/groups {}" "DELETE /api/groups/$GROUP" \
         "POST /api/join-tokens {}" "PUT /api/settings {}" "GET /api/audit" "GET /api/users"; do
    set -- $r
    expect "read-only: $1 $2 -> 403" "403" ro_api "$@"
done

echo "== revocation"
expect "admin revokes node2" "200" api POST /api/nodes/$N2/revoke
wait_for "revoked node2 is disconnected" "False" 15 bash -c "api GET /api/nodes/$N2 | json 'd[\"online\"]'"
sleep 5
expect "revoked node2 cannot reconnect" "False" bash -c "api GET /api/nodes/$N2 | json 'd[\"online\"]'"
wait_for "node2 tries again and is refused" "refused" 40 bash -c "dc logs node2 2>&1 | grep -q 'revoked, expired or unknown' && echo refused"

echo "== audit"
for a in setup.first_admin login user.create join_token.create node.enroll policy.publish deployment.create node.revoke; do
    expect "audit log records $a" "True" bash -c "api GET '/api/audit?limit=1000' | json 'any(e[\"action\"]==\"$a\" for e in d[\"entries\"])'"
done
expect "audit log is append-only in the database" "refused" bash -c \
    "dc exec -T db psql -U rustynail -c 'DELETE FROM audit_log' 2>&1 | grep -q 'append-only' && echo refused"

echo
echo "== $PASS passed, $FAIL failed"
for f in "${FAILED[@]}"; do echo "   failed: $f"; done
[[ $FAIL == 0 ]]
