#!/usr/bin/env python3
"""RustyNail vs nftables (linear, set-based, with flowtable) at 10/100/1000 rules.

Every configuration is measured once per round in random order, so machine
noise spreads over all of them. Usage: bench.py [rounds]
The last rule allows lan->wan; all earlier ones are denies that do not match.
"""
import json, os, random, statistics as st, subprocess, sys, time
os.chdir(os.path.dirname(os.path.abspath(__file__)))
ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 7
os.makedirs("gen", exist_ok=True)
NAT = """flush ruleset
table inet bench {
  chain postrouting { type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.60.0.0/24 ip daddr 10.70.0.0/24 masquerade
  }
"""
EST = "    ct state established,related accept\n    ct state invalid drop\n"
END = "    ip saddr 10.60.0.0/24 ip daddr 10.70.0.0/24 accept\n"
fill = lambda n: [(f"10.99.{i//250}.{i%250+1}", 1000+i) for i in range(n-1)]
def w(name, s): open(f"gen/{name}", "w").write(s)
def generate():
    w("plain.nft", NAT + "}\n")
    for n in (10, 100, 1000):
        lin = "".join(f"    ip daddr {a} udp dport {p} drop\n" for a, p in fill(n))
        head = "  chain forward { type filter hook forward priority filter; policy drop;\n"
        w(f"linear{n}.nft", NAT + head + EST + lin + END + "  }\n}\n")
        s = "  set deny { type ipv4_addr . inet_service; elements = { " + ", ".join(f"{a} . {p}" for a, p in fill(n)) + " } }\n"
        w(f"set{n}.nft", NAT + s + head + EST + "    ip daddr . udp dport @deny drop\n" + END + "  }\n}\n")
        ft = '  flowtable ft { hook ingress priority 0; devices = { eth0, eth1 }; }\n'
        w(f"flow{n}.nft", NAT + ft + head + "    meta l4proto { tcp, udp } ct state established flow add @ft\n" + EST + lin + END + "  }\n}\n")
        t = '[[zone]]\nname="lan"\nsubnets=["10.60.0.0/24"]\n[[zone]]\nname="wan"\nsubnets=["10.70.0.0/24"]\n[[masquerade]]\nout_zone="wan"\nsources=["10.60.0.0/24"]\n'
        for i, (a, p) in enumerate(fill(n)):
            t += f'[[rule]]\nid={i+1}\nname="f{i}"\naction="deny"\nproto="udp"\ndst=["{a}/32"]\ndport=["{p}"]\n'
        w(f"rn{n}.toml", t + f'[[rule]]\nid={n}\nname="allow"\naction="allow"\nin_zone=["lan"]\nout_zone=["wan"]\nsrc=["10.60.0.0/24"]\ndst=["10.70.0.0/24"]\n')
    subprocess.run(["gcc", "-O2", "-static", "-o", "gen/newflow", "newflow.c"], check=True)
def sh(*a, env=None, check=True):
    r = subprocess.run(a, capture_output=True, text=True, env={**os.environ, **(env or {})})
    if check and r.returncode: raise RuntimeError(f"{a}: {r.stdout}{r.stderr}")
    return r.stdout
dc = lambda *a, **k: sh("docker", "compose", *a, **k)
ex = lambda svc, *a, **k: dc("exec", "-T", svc, *a, **k)
def clean_pins(): sh("docker","run","--rm","-v","/sys/fs/bpf:/bpf","--entrypoint","rm","rustynail-node:lab","-rf","/bpf/rustynail-rulebench")
def start(mode, n):
    dc("rm", "-sf", "node"); clean_pins()
    if mode == "rustynail": cmd = f"exec rustynail-agent run --policy /gen/rn{n}.toml --events none"
    else: cmd = f"nft -f /gen/{mode}{n or ''}.nft && exec sleep infinity"
    dc("up", "-d", "node", env={"NODE_CMD": cmd})
    for _ in range(60):
        if "ok" in ex("client", "sh", "-c", "ping -c1 -W1 10.70.0.10 >/dev/null && echo ok", check=False): break
        time.sleep(.5)
    else: raise RuntimeError(f"{mode}{n} does not forward: " + dc("logs","node"))
    time.sleep(1)
rx = lambda: int(ex("server", "cat", "/sys/class/net/eth0/statistics/rx_packets"))
def measure(check):
    r = {}
    r["tcp"] = json.loads(ex("client","iperf3","-c","10.70.0.10","-t","5","-O","1","-J"))["end"]["sum_received"]["bits_per_second"]/1e9
    # 16384-flow half-open tier in RustyNail: LRU eviction here is part of its cost.
    v = []
    for i in range(4):
        ex("node", "conntrack", "-F", check=False)
        a = rx(); secs, err = ex("client","/gen/newflow","10.60.0.10","10.70.0.10","9999","40000").split()
        time.sleep(.3); got = rx() - a
        v.append(got/float(secs)/1e3); r["lost"] = r.get("lost",0) + 40000 - got
    r["newflow"] = st.median(v)
    u = json.loads(ex("client","iperf3","-c","10.70.0.10","-u","-l","64","-b","0","-t","4","-J"))["end"]["sum"]
    r["udp"] = u["packets"]/u["seconds"]/1e3
    r["udp_rx_loss"] = u["lost_percent"]
    if check: r["offload"] = "OFFLOAD" in ex("node","conntrack","-L", check=False)
    return r
CFG = [("plain",0)] + [(m,n) for m in ("linear","set","flow","rustynail") for n in (10,100,1000)]
res = {c: [] for c in CFG}
generate()
dc("down","-t","1",check=False); dc("up","-d")
try:
    for rnd in range(ROUNDS):
        for c in random.sample(CFG, len(CFG)):
            start(*c); res[c].append(measure(c[0]=="flow"))
            print(f"round {rnd+1} {c[0]}{c[1] or ''} " + json.dumps(res[c][-1]) + f" load={os.getloadavg()[0]:.1f}", flush=True)
finally:
    dc("down","-t","1",check=False); clean_pins()
json.dump([{"mode":c[0],"rules":c[1],"runs":r} for c,r in res.items()], open("gen/results.json","w"))
def f(c,k):
    v=[x[k] for x in res[c]]; return f"{st.median(v):7.2f} ({min(v):.2f}-{max(v):.2f})"
print("\nmedian (min-max) of", ROUNDS, "rounds")
for c in CFG: print(f"{c[0]:10}{c[1]:5}  tcp Gbit/s {f(c,'tcp')}  new-flow kpps {f(c,'newflow')}  udp64 sent kpps {f(c,'udp')}  udp loss% {f(c,'udp_rx_loss')}  newflow lost {sum(x['lost'] for x in res[c])}")
