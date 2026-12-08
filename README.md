# RustyNail

A cloud firewall: Rust eBPF programs on Linux TC (tcx) classify and track flows, nftables does NAT and acts as a fail-closed guard, and a Rust agent manages both. Nodes are managed from a console (Rust API over HTTPS, PostgreSQL) that they dial out to over gRPC with mutual TLS. See [docs/PLAN.md](docs/PLAN.md).

Status: M0 to M3. IPv4 forwarding with zones, first-match rules, NAT and port forwards; the console (users and roles, enrollment, policy versions and rollout with commit-confirm, statistics, events, audit log) and its web UI. No IPv6 forwarding (M4) or domain filtering (M5) yet.

## What it is

RustyNail turns a Linux VM (or any Docker host with host networking) into a gateway firewall: machines route through it, and it forwards only what the policy allows. Many such **nodes** are run from one **console**, where you write policies, roll them out, and watch traffic, with admin and read-only users.

## How it works

```mermaid
flowchart LR
    subgraph Users
        B["Browser<br/>admin / read-only"]
    end
    subgraph Console["Console host (Docker)"]
        UI["Web UI<br/>React, embedded"]
        API["rustynail-console<br/>HTTPS API :8443<br/>node gRPC :8444"]
        CA["Node CA<br/>key sealed in DB"]
        DB[("PostgreSQL<br/>users, policies, versions,<br/>deployments, metrics, events, audit")]
        UI --- API
        API --- CA
        API --- DB
    end
    subgraph Node["Firewall node (Docker, host network)"]
        AG["rustynail-agent<br/>compiles policy, enforces, reports"]
        subgraph Kernel["Linux kernel"]
            IN["eBPF TC ingress<br/>flow lookup, classify new flows, mark"]
            NFT["nftables<br/>NAT, reject, guard: drop unmarked"]
            EG["eBPF TC egress<br/>record reply tuple, drop unapproved"]
            MAPS[("eBPF maps<br/>rules, flows, counters")]
        end
        AG -- "load programs, write maps" --> MAPS
        AG -- "guard + NAT tables" --> NFT
        IN --- MAPS
        EG --- MAPS
    end
    C["Clients / LAN"] -- packets --> IN
    IN --> NFT --> EG
    EG -- allowed packets --> S["Servers / internet"]
    B -- HTTPS --> API
    AG -- "dials out: gRPC, mutual TLS<br/>policy down; status, stats, events up" --> API
```

**On a node.** Every packet entering an interface hits an eBPF program on Linux TC ingress. A packet of a known flow is matched in the flow table and passed straight on. The first packet of a new flow is classified against the compiled rules (zones, addresses, ports, protocol; first match wins) and is dropped, or marked *approved* or *reject*. nftables then does NAT and port forwards, sends TCP resets or ICMP errors for *reject*, and drops anything unmarked. On the way out, the egress program records the reply direction of the flow (after NAT, so replies match) and drops forwarded packets that are not approved. Both nftables and eBPF block unapproved traffic, so if one is missing or flushed, nothing extra gets through (fail closed).

**The agent** (`rustynail-agent`) is the node's daemon. It installs the guard first, attaches the eBPF programs, compiles the policy into maps, expires flows, re-checks live flows when the policy changes, and keeps counters, rule hits and drop events. It runs either from a local policy file or under a console.

**The console** (`rustynail-console`) is an HTTPS API and the web UI it serves, backed by PostgreSQL. Nodes **dial out** to it (no inbound port on nodes): a node enrolls once with a join token, checks the console's CA fingerprint, and gets a client certificate; after that it talks gRPC over mutual TLS. Policies are edited as drafts, published as immutable versions, and deployed to all nodes, a group or one node. **Commit-confirm:** a node applies a new version, then must confirm it over a *new* connection to the console; if it can't (for example, the policy cut it off), it rolls back by itself. Every change is written to an append-only audit log.

**Policy** is TOML (or JSON): zones (interfaces or subnets), masquerade and port forwards, ordered rules, and settings such as timeouts, rate limits and admin source addresses. `rustynail-agent check` and the console's packet simulator show what a policy will do before it is deployed.

**State.** Working: M0 to M3 (IPv4, console, web UI), tested in Docker labs. Not yet built: IPv6 forwarding, cloud images and Terraform (M4), and domain filtering (M5). On the lab machine's benchmarks, nftables with sets matches or beats the eBPF data plane; the owner has chosen to keep eBPF for now (see [docs/DESIGN-NOTES.md](docs/DESIGN-NOTES.md#rule-count-benchmark-2-december-2026)).

## Layout

| Path | Contents |
|---|---|
| `crates/common` | `no_std` types shared by the eBPF programs and userspace (map layouts, packet mark bits) |
| `crates/ebpf` | TC ingress and egress programs (built with the pinned nightly in `crates/agent/build.rs`) |
| `crates/policy` | Policy model, validation, compiler to classifier tables, reference evaluator |
| `crates/proto` | Node <-> console gRPC protocol |
| `crates/agent` | `rustynail-agent`: node daemon, CLI and console client |
| `crates/console` | `rustynail-console`: HTTPS API, node gRPC service, auth, migrations; serves the web UI |
| `web/` | Web UI: React, TypeScript, Vite, TanStack Query, uPlot; Playwright tests in `web/e2e` |
| `deploy/*.Dockerfile` | Node and console images |
| `tests/lab` | Docker labs (M1: client, node, server; M2: plus console, PostgreSQL, second node), tests and benchmark |

## Build

Needs Rust (the toolchain is pinned in `rust-toolchain.toml`), `nightly-2026-10-23` with `rust-src`, and `bpf-linker` 0.13 on `PATH`:

```sh
rustup toolchain install nightly-2026-10-23 --profile minimal --component rust-src
# bpf-linker: static binary from https://github.com/aya-rs/bpf-linker/releases (v0.13.0)
(cd web && npm ci && npm run build)   # the console embeds web/dist
cargo build --release -p rustynail-agent -p rustynail-console
cargo test -p rustynail-policy
# console tests need a PostgreSQL they can create databases in:
docker run -d --name rn-test-pg -p 127.0.0.1:55432:5432 -e POSTGRES_USER=rn -e POSTGRES_PASSWORD=rntest postgres:16-alpine
RUSTYNAIL_TEST_DATABASE_URL=postgres://rn:rntest@127.0.0.1:55432/rn cargo test -p rustynail-console
```

## Lab

Docker Engine with Compose v2. Runs as a member of the `docker` group; no sudo needed.

```sh
tests/lab/run.sh          # M1: build, start client -> node -> server, run the tests, tear down
tests/lab/m2.sh           # M2: console + PostgreSQL + two nodes: enrollment, rollout, rollback, roles
tests/lab/m3.sh           # M3: the M2 lab, then the web UI in Chrome (Playwright) as admin and read-only
KEEP=1 tests/lab/m3.sh    # ...and leave it running: UI at https://127.0.0.1:8443/
UI_BIND=0.0.0.0 KEEP=1 tests/lab/m3.sh   # reachable from the LAN at https://<this host>:8443/
KEEP=1 tests/lab/run.sh   # leave the lab running
tests/lab/bench.sh        # plain forwarding vs nftables-only vs RustyNail
(cd tests/lab/rulebench && python3 bench.py 5)   # 10/100/1000 rules: nftables linear, sets, flowtable vs RustyNail
```

Every eBPF program and nftables rule is applied inside the lab containers' own network namespaces. The node container is never started with host networking on a development machine. Pins go under `/sys/fs/bpf/rustynail-lab`, which teardown removes.

## Agent

```
rustynail-agent run [--policy FILE] [--console HOST:PORT --join-token TOKEN]
                                      daemon: guard, attach, apply, keep enforced; with a
                                      console, enroll once and then take policy from it
rustynail-agent enroll --console HOST:PORT --token TOKEN
rustynail-agent apply FILE            validate and hand a policy to the daemon
rustynail-agent check FILE            validate and show the compiled rule order
rustynail-agent eval FILE --src --dst --proto --dport --in-zone --out-zone
rustynail-agent status [--json]       counters, interfaces, rule hits
rustynail-agent flows [--json]        tracked flows
rustynail-agent flush                 delete all flows
rustynail-agent detach [--purge]      detach eBPF; the guard stays unless --purge
```

The node container needs `NET_ADMIN`, `BPF` and `PERFMON`, `/sys/fs/bpf` mounted, and `net.ipv4.ip_forward=1`. See `tests/lab/compose.yaml` and `tests/lab/policies/basic.toml` for a working example.

## Console

```
rustynail-console [serve]     HTTPS API on 8443, node gRPC (mutual TLS) on 8444
rustynail-console setup-token print a new one-time setup token (only while no user exists)
```

Configuration is by environment: `RUSTYNAIL_DATABASE_URL`, `RUSTYNAIL_SECRET` or `RUSTYNAIL_SECRET_FILE` (deployment secret, at least 16 characters; it seals the CA key and TOTP secrets, and must stay the same for the life of the database), `RUSTYNAIL_TLS_CERT`/`RUSTYNAIL_TLS_KEY` (otherwise a self-signed certificate is made in `RUSTYNAIL_DATA_DIR`), `RUSTYNAIL_HTTPS_NAMES`.

The web UI is served by the console on the same HTTPS port (`https://HOST:8443/`). Pages: sign-in (and first-time setup), dashboard, nodes (groups, join tokens), policies (draft editor, diff, publish, versions, packet test, deploy), deployments, events, users, audit log, settings, account (password, two-factor). Read-only users see everything except users, audit log and settings, without the controls that change things. Lab sign-ins: `admin` / `lab admin password`, `viewer` / `lab viewer password`.

First start: no user exists, so the console writes a one-time setup token to `$RUSTYNAIL_DATA_DIR/setup-token`; `POST /api/setup {token, username, password}` creates the first admin. Then:

1. Create a join token (`POST /api/join-tokens`); it embeds the console CA fingerprint.
2. Start the node with `--console HOST:8444 --join-token TOKEN` (or `RUSTYNAIL_CONSOLE` / `RUSTYNAIL_JOIN_TOKEN`). It checks the CA against the fingerprint, generates its key and gets a 90-day client certificate, renewed automatically.
3. Create a policy (TOML or JSON), publish a version, deploy it to all nodes, a group or one node. A node applies it, then confirms over a new connection; if it cannot within the deployment's timeout, it rolls back by itself. Rolling back on purpose is deploying an earlier version.

Every route and the role it needs are listed in `crates/console/src/api/mod.rs` (`ROUTES`); routes not listed there are refused. Read-only users can view everything except users, join tokens, the audit log and settings, and can use the packet simulator.
