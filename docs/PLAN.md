# RustyNail: portable cloud firewall

Approved by the project owner on 1 December 2026.

## Changes since approval

Development moved from a Windows machine to a Debian machine. Only these points were edited; the design is unchanged.

- Removed Windows, Docker Desktop and `git init` steps from M0 and Verification.
- The development container is now optional, because Debian can build natively.
- Added which Debian releases meet the kernel minimum.

### Owner's decisions after the plan review (1 December 2026)

- **M0 adds two experiments.** (a) A benchmark of an nftables-only firewall against the eBPF + nftables design, on the same lab. (b) A spike using kernel conntrack as the only flow state: TC ingress classifies new flows, nftables stores the result with `ct mark`, and later packets are matched by their conntrack entry. If (b) works, it would replace the eBPF flow and tuple maps. Report both to the owner before M1; the flow-tracking design changes only with the owner's approval.
- **Domain filtering moves to the last milestone** (now M5). The console and the deployment work come first.
- **Testing is Docker only for now.** The lab is client, node and server containers, each in its own network namespace, joined by internal Docker networks. The node container never uses host networking on the development machine. Production host-network mode (and so Docker's `DOCKER-USER` interaction) stays untested for now; the owner will decide when to add a test for it. Cloud testing comes later.
- **Packaging is Docker only.** No native packages for now.

Risks found after approval are in [DESIGN-NOTES.md](DESIGN-NOTES.md#hazards-found-after-approval). They add implementation requirements.

## Context

The owner wants a firewall that runs in Docker on any cloud, acts as the default gateway for any number of networks, inspects and forwards allowed traffic, and is managed from a web console with statistics, users, admin roles and read-only roles. Performance comes first, and it must not lose packets.

This is a new build. No code exists yet.

**Owner's decisions**

| Area | Choice |
|---|---|
| Data plane | Rust eBPF (Aya) in the Linux kernel; the kernel does routing |
| Inspection | IP/port/protocol, connection state, NAT, plus domain filtering (TLS SNI, HTTP Host, DNS), no decryption |
| Console | Rust (Axum) API, React/TypeScript UI, PostgreSQL |
| Topology | One console, many firewall nodes; no automatic failover yet |

**libpcap is not used.** It sees a copy of each packet, cannot block it, and drops copies under load. eBPF runs inline, so there is no capture buffer to overflow.

## Architecture

```
 Browser ──HTTPS──> rustynail-console (Axum + React) ──> PostgreSQL
                           ▲
                           │ gRPC over mutual TLS (node dials out)
                    rustynail-node (one per gateway VM)
                      agent (Rust userspace) + eBPF programs (Rust)
```

## 1. Firewall node

### Packet path

```
NIC rx
 └ eBPF TC ingress : parse → flow lookup → classify new flows → drop, or mark APPROVED / INSPECT / REJECT
    └ Linux        : defragment → DNAT → route
       └ nftables forward : reject │ drop unmarked (guard) │ queue INSPECT to agent (NFQUEUE)
          └ Linux  : SNAT / masquerade
             └ eBPF TC egress : record the reply-direction flow, count forwarded
                └ NIC tx
```

### Data plane
- **Hook:** TC (tcx), not XDP. It works on every cloud NIC, including jumbo frames. Minimum host kernel 6.6 (Debian 13 or Ubuntu 24.04 qualify; stock Debian 12 with 6.1 does not). XDP acceleration is a later option, only if benchmarks justify it.
- **Interfaces:** any number, or a single NIC. Each maps to a named zone; new interfaces are attached automatically.
- **Flow tracking:** one entry per direction, linked by a flow id passed from ingress to egress in the packet mark. Because egress records what actually left (after NAT), replies match with or without NAT. Half-open and established flows live in separate LRU tables so a SYN flood cannot evict live connections. TCP state and per-state timeouts; per-source new-flow rate limit.
- **Rule matching:** ordered first-match rules (source, destination, protocol, ports, in zone, out zone via `bpf_fib_lookup`), default deny. Each field looks up a rule bitmap and the bitmaps are ANDed, so cost does not grow linearly with rule count. Target 1,024 rules.
- **NAT:** the agent generates nftables masquerade and port-forward rules. Firewall rules see packets as they arrive (before DNAT); a port forward creates its matching allow rule.
- **Fragments and ICMP:** the first fragment is policy-checked; the kernel reassembles, so a datagram with a rejected first fragment never completes. ICMP errors related to a tracked flow are allowed (path MTU discovery keeps working).
- **Rule updates:** two copies of the policy maps with an atomic generation switch; no gap. Flows whose allowing rule was removed or changed are then torn down.
- **Fail closed, survive restarts:** the nftables guard drops anything eBPF did not approve, including before the agent first starts. Programs and maps are pinned in bpffs, so an agent crash or upgrade keeps filtering and keeps connections.
- **Safety rules:** always permit DHCP, ARP/NDP and node-to-console traffic; block forwarding to the cloud metadata address by default. With no policy yet, forward nothing but leave node SSH to the cloud security group. Once a policy is active, traffic to the node itself is denied except replies, safety rules and listed admin sources (SSH, health check).
- **Statistics:** per-CPU counters for ingress, forwarded, blocked (by reason) and per rule, counting GRO segments correctly. Sampled events go through a ring buffer; if it fills, events are lost and counted, never traffic.

### Domain filtering (only the opening packets of a flow reach userspace)
- If the first matching rule has a domain condition, the flow is marked pending. The handshake passes; client data goes to the agent through NFQUEUE (fail closed, multi-queue).
- The agent reassembles the TLS ClientHello (often two segments with post-quantum keys) or HTTP request, evaluates the full rule list with the name, and writes a verdict to a map. Later packets stay in the kernel.
- The segment that completes the name is held until the verdict. Conflicting overlaps, data in SYN and oversize or slow handshakes are denied. Replies carry no payload while pending.
- DNS queries crossing the node are allowed or refused by name.
- UDP 443 (QUIC) is blocked by default when TLS domain rules exist, so clients fall back to TCP.
- Optional strict mode: destination IP must match an address resolved for that name.

### Agent duties
Load and attach eBPF; compile policy; manage nftables (including the Docker `DOCKER-USER` chain, which would otherwise drop forwarded traffic); expire flows; export stats and Prometheus metrics; cache the last good policy; preflight checks; local CLI (`status`, `flows`, `apply <file>`, `detach`).

## 2. Management console
- **Nodes:** one-time join token (includes the CA fingerprint), node generates its key, console CA signs it; rotation and revocation. Nodes keep enforcing if the console is down.
- **Policy:** objects (address groups, domain lists), rules and NAT; draft → diff → publish → deploy to nodes or groups; version history and rollback. **Commit-confirm:** a node that cannot reach the console after applying rolls back by itself. A "test a packet" simulator uses the same Rust evaluator as the node.
- **Reporting:** ingress, forwarded and blocked over time (fleet and per node), per-rule hits, top blocked sources and domains, searchable events, flow-table utilisation alerts. PostgreSQL partitions with 1-minute and 1-hour rollups and retention settings.
- **Users:** `Admin` (everything) and `Read-only` (view dashboards, rules, nodes, events). Enforced on the server for every route. Admins manage users.
- **Pages:** sign-in, dashboard, nodes, rules, versions, events, users, audit log, settings.
- **Packaging:** one binary with the built UI embedded; OpenAPI spec generates the TypeScript client.

## Security
- The console serves HTTPS only (your certificate, or a self-signed one on first start).
- Argon2id passwords, TOTP two-factor, server-side sessions (Secure, HttpOnly, SameSite=Strict), CSRF protection, login rate limit and lockout, CSP headers.
- No default password: a one-time setup token creates the first admin.
- Append-only audit log of every change and sign-in.
- CA key encrypted at rest with a deployment secret.
- Node container uses host networking with specific capabilities (`NET_ADMIN`, `BPF`, `PERFMON`), not `--privileged`. Console runs non-root.
- `cargo-audit`, `cargo-deny`, `npm audit` in CI; fuzzing for every packet parser.

## Deployment
- Images `rustynail-node` and `rustynail-console`; compose files for node, console (+ Postgres) and a local lab. Managed Postgres supported.
- Host bootstrap (cloud-init + systemd): sysctls (forwarding, reverse-path filter, conntrack size), bpffs, boot-time guard table. A node host is dedicated to the firewall.
- Terraform examples: AWS (disable source/dest check, route table), Azure (NIC IP forwarding, user-defined routes), GCP (`can-ip-forward`, routes).

## Repository layout

```
crates/common    no_std types shared by kernel and userspace
crates/ebpf      TC ingress/egress programs (pinned nightly toolchain)
crates/policy    model, validation, compiler, reference evaluator
crates/inspect   TLS, HTTP, DNS parsers and reassembly
crates/agent     node daemon and CLI
crates/proto     gRPC definitions
crates/console   API, gRPC server, auth, migrations
web/             React app
deploy/          Dockerfiles, compose, bootstrap, Terraform
tests/           network-namespace lab, benchmarks
docs/            architecture, operations, limitations
.devcontainer/   optional reproducible build environment
```

## Milestones (built in order; each ends working and tested)

| # | Delivers | Done when |
|---|---|---|
| M0 | Toolchain, workspace, kernel spike, Docker lab | A counting eBPF program runs in the Docker lab; confirmed on the target kernel: tcx link pinning and replacement, NFQUEUE, reassembled fragments keep the mark, BPF test-run. nftables-only benchmark and conntrack-state spike reported to the owner. Crate versions pinned. |
| M1 | Working firewall from a local policy file: flows, classifier, NAT, guard, counters, CLI | Lab tests pass for allow/deny/reject, NAT, port forward, ICMP errors, fragments, reload and restart |
| M2 | Console backend: database, auth, roles, audit, enrollment, sync, rollout, stats | Two lab nodes enroll, receive policy, roll back a bad one; read-only user gets 403 on every change route |
| M3 | Web UI | All pages work against the lab in a browser, as admin and as read-only |
| M4 | IPv6, images, bootstrap, Terraform, benchmarks, docs | Clean install on a fresh cloud VM; benchmark report |
| M5 | Domain filtering | TLS (including split ClientHello), HTTP and DNS tests pass, plus evasion cases |

IPv6 addresses are in the data structures from the start; IPv6 forwarding is dropped until M4.

Milestones were renumbered on 1 December 2026: domain filtering was M2 and is now M5.

If M0 findings contradict this design, report them to the owner before changing direction. Commit only when the owner asks.

## Verification
- **Unit and property tests:** policy compiler; eBPF classifier compared with the reference evaluator on random policies and packets.
- **Fuzzing:** `cargo-fuzz` on all parsers.
- **End-to-end lab:** client → node → server Docker containers, each in its own network namespace, joined by internal Docker networks and driven by one command; also run in CI on Ubuntu 24.04. The node container gets `NET_ADMIN`, `BPF`, `PERFMON`, a bpffs mount and forwarding enabled by `--sysctl`; client and server route through it. Never host networking on the development machine.
- **Performance** (`iperf3`, `netperf` connection rate, `pktgen`), compared with plain Linux forwarding on the same host, with conntrack and NAT enabled in the baseline. Lab numbers over veth only catch regressions. Targets, to be measured: at least 90% of baseline packet rate on established flows; no RustyNail-caused drops at rates the baseline sustains; no loss on still-allowed established flows during reload or agent restart. Namespace results catch regressions; real figures need cloud VMs. Ask the owner before creating anything billable.

## Known limits
- Needs a VM-based Docker host with host networking. Serverless container services (Fargate, Cloud Run, Container Apps) cannot act as a gateway.
- "No packet loss" means none from capture buffers or rule changes. A saturated NIC or CPU still drops, as on any router. A flood of new domain-filtered connections can overflow the inspection queue, which drops them.
- Domain filtering: encrypted ClientHello hides the real name; a hostile client can send a false one (strict mode narrows this); only the first HTTP request on a connection is checked; the TCP handshake completes before the name is known; while the agent is down, new domain-filtered connections wait.
- DNS rules only see DNS that passes through the node. Cloud-provided resolvers usually bypass it.
- Each node is a single point of failure until failover is added.
- Production host-network mode, including Docker's `DOCKER-USER` interaction, is not tested yet; the lab gives the node its own network namespace.
