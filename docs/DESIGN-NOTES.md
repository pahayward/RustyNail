# Design notes

Detail behind [PLAN.md](PLAN.md). **Nothing here has been built or tested.** Treat mechanisms as proposals and kernel behaviour as assumptions until M0 or the lab proves them. The plan's decisions are fixed; these notes may change.

## Hazards found after approval

Each needs handling in the code and a lab test.

1. **State created by generated packets (bypass).** If egress records a reply tuple for every locally originated packet, the TCP RST that nftables `reject` sends (source address = the original destination) creates an entry that lets the rejected client through on a retry with the same ports. Create state from node-originated packets only when the source is a node address, and never from a TCP RST or an ICMP error.
2. **Torn-down flows coming back (bypass).** A reply in flight can recreate the original-direction entry after the agent deletes a flow. Keep one flow record per flow id; tuple entries are valid only while it exists. Egress creates the reply entry only for original-direction packets of a live flow.
3. **Ruleset flush (fail open).** Debian's `/etc/nftables.conf` starts with `flush ruleset`, so `nftables.service` can erase our tables. eBPF passes REJECT and INSPECT packets expecting nftables to act, so they would be forwarded. Egress must drop forwarded packets that still carry REJECT, or INSPECT without a verdict. The agent should also watch for ruleset changes and restore them, and the host bootstrap must deal with `nftables.service`.
4. **Commit-confirm false success.** The existing console stream survives a policy change. Confirm over a new connection opened after apply and flow teardown.
5. **Reassembly needs the initial sequence number.** The agent never sees the SYN. Ingress must store the ISN in the flow record.
6. **Inspector and server disagreeing.** Decoy segments (bad checksum, out of window, low TTL) can feed the inspector data the server discards. Verify checksums (honour the NFQUEUE "checksum not ready" flag) and sequence windows. Document low-TTL insertion if left unhandled.
7. **DNS is per query.** A one-time flow verdict is wrong for DNS: every query on the flow must be inspected.

## Rejected approaches

| Approach | Why not |
|---|---|
| libpcap / npcap | Copies packets, cannot block them, drops under load |
| XDP as the main hook | Driver-dependent; MTU limits conflict with cloud jumbo frames |
| nftables as the filter | Owner chose a Rust data plane. nftables is used only for NAT, guard, reject and queueing |
| Userspace packet engine (AF_XDP, or NFQUEUE for everything) | Lower throughput, more ways to lose packets |
| DPDK | Needs dedicated NICs and huge pages; not portable under Docker in cloud VMs |

## Packet mark (proposed)

| Bits | Meaning |
|---|---|
| 31 | APPROVED |
| 30 | INSPECT |
| 29 | REJECT |
| 28 | direction is reply |
| 27 | inspector verdict: allowed |
| 0–26 | flow id; insert the flow record with `BPF_NOEXIST` and retry on collision |

The node host is dedicated, so the whole mark is ours. Keep `fwmark_reflect` and `tcp_fwmark_accept` off.

## Maps (proposed)

| Map | Type | Holds | Writer |
|---|---|---|---|
| tuples | LRU hash | 5-tuple (128-bit addresses) → flow id, direction, last seen | eBPF |
| flows | LRU hash | flow id → rule id, state, ISN, policy generation, counters | eBPF; agent deletes |
| verdicts | LRU hash | flow id → inspector verdict, rule id | agent only |
| classifier ×2 | LPM trie, array | field value → rule bitmap | agent |
| rules ×2 | array | action, log, needs-domain, stable rule id | agent |
| config | array | active generation, timeouts, flags | agent |
| node addresses | hash | the node's own IPs | agent |
| interfaces | hash | ifindex → zone | agent |
| counters | per-CPU array | per interface, rule and drop reason | eBPF |
| events | ring buffer | sampled drops and new flows | eBPF |

- Keep verdicts separate from flows so each value has one writer.
- When two CPUs handle the two directions, give each direction its own fields or use atomics.
- Check timeouts against last-seen on lookup (lazy expiry), so correctness does not depend on a userspace sweep of a large map.
- LRU maps can evict before they are full. Size with headroom, export utilisation, and size `nf_conntrack_max` to match (NAT uses kernel conntrack too).
- Keep our TCP established timeout consistent with the kernel conntrack timeout.

## Classifier

- Bitmap `[u64; 16]` = 1,024 rules. Lowest set bit after ANDing all fields wins.
- Address tries: each prefix entry holds the union of every rule that covers it, including "any" rules, with a `/0` default entry.
- Ports: two levels (port → class id, class id → bitmap) instead of 65,536 full bitmaps.
- Negated matches compile to complemented bitmaps.
- Mind the 512-byte eBPF stack; AND through map pointers or per-CPU scratch.
- Out zone: `bpf_fib_lookup` with `BPF_FIB_LOOKUP_SKIP_NEIGH` (kernel 6.3+), for new flows only. A local destination means zone `node`; port forwards look local before DNAT.
- Generation switch: write the inactive copy, flip the index, and let a grace period pass before reusing the old copy. Programs read the index once per packet.
- Counters are keyed by stable rule id so they survive reordering.

## Other data-plane points

- Parse non-linear skbs with `bpf_skb_pull_data`. Count packets with `gso_segs`.
- Layer-3 interfaces (for example WireGuard) have no Ethernet header: handle them or exclude them in the first version.
- Do not attach to loopback.
- New TCP flows require SYN. Offer a setting for mid-stream pickup (after a host reboot).
- Non-first fragments pass unmarked and rely on kernel defragmentation, enabled by referencing `ct` in the nftables rules.
- Pinned maps outlive the agent: version their layouts and decide to migrate or flush on mismatch. Upgrade programs by updating the pinned link.

## nftables (sketch, syntax unverified)

```
table inet rustynail {
  chain forward {
    type filter hook forward priority -10; policy drop;
    meta mark & 0x20000000 != 0 meta l4proto tcp reject with tcp reset
    meta mark & 0x20000000 != 0 reject
    meta mark & 0x80000000 == 0 drop
    meta mark & 0x40000000 != 0 queue num 0-3 fanout
    accept
  }
}
```

- No queue `bypass` flag: with no listener, packets drop.
- Inspector denial: set REJECT on the mark and return the repeat verdict so the reject rule sends the reset. Allow: clear INSPECT, set bit 27, accept.
- A separate boot-time guard table covers the period before the agent starts.
- `accept` here does not override a drop in another table, hence the `DOCKER-USER` rule (or Docker's iptables management disabled on the node host).

## Inspection

- Hold only the segment that completes the contiguous ClientHello or request. Forwarding earlier or out-of-order pieces is safe because the server cannot act without the last one.
- Cap pending bytes (about 16 KB) and pending time (about 10 s).
- While pending, the reply direction may carry only SYN-ACK and pure ACKs.
- Domain conditions apply to declared services (TLS on 443, HTTP on 80 by default). Other protocols do not match them and fall through to later rules.
- The agent evaluates the same first-match rule list as the kernel, using the shared `policy` crate.
- QUIC initial packets can be decrypted to read the name; deferred. Until then, reject UDP 443 so clients fall back quickly.
- Encrypted ClientHello cannot be reliably told apart from browser GREASE. Removing the HTTPS/SVCB records that publish its keys is one control for DNS that crosses the node.
- Rules should be able to block DNS over TLS (853) and known DNS-over-HTTPS names.
- Inspector volume is low by design; set a large queue length and receive buffer, enable GSO on the queue, and use one queue per core.

## Console

- Tables: users, sessions, MFA, audit log, nodes, node groups, join tokens, certificates, policies, policy versions, deployments, 1-minute and 1-hour metrics, events (partitioned).
- Stream messages: enroll, hello, policy update, apply result, stats batch, event batch, heartbeat, rollback command.
- Policy travels as the `policy` crate's serialised form with version and hash.
- Agent caches the last confirmed policy on disk.
- Test authorisation by walking every changing route as a read-only user.

## Host tuning to benchmark

Multi-queue/RSS (RPS on single-queue NICs), GRO on, `netdev_max_backlog`, `nf_conntrack_max` and hash size.

## Candidate crates

`aya`, `aya-ebpf`, `aya-build`, `tokio`, `tonic`/`prost`, `rustls`, `rcgen`, `nfq`, `axum`, `sqlx`, `utoipa`, `argon2`, `tower-sessions`, `rust-embed`, `serde`; drive nftables through `nft -j`. Web: React, TypeScript, Vite, TanStack Query, and a time-series chart library. Check each is maintained and current before pinning.

## Verify in M0

1. Aya attaches with tcx, pins the link and replaces the program with no gap.
2. BPF test-run for TC programs is usable from Aya, or via the raw syscall.
3. A reassembled datagram carries the first fragment's mark.
4. NFQUEUE mark change plus repeat or accept behaves as above, without re-queueing.
5. Mark and ingress interface index of nftables-generated resets as seen at TC egress.
6. `bpf_fib_lookup` with the needed flags is exposed by Aya.
7. Interaction with Docker's forward chain. **Deferred by the owner:** needs host-network mode, which the Docker-only lab does not use.
8. `NET_ADMIN`, `BPF` and `PERFMON` suffice in a container (seccomp, AppArmor, bpffs mount) without `--privileged`.
9. **Benchmark:** an nftables-only firewall (sets, verdict maps, conntrack) against the eBPF + nftables design, same rules, same lab. Also try an nftables flowtable for established flows in both.
10. **Conntrack as the only flow state:** TC ingress marks new flows; nftables copies the mark to the conntrack entry (`ct mark set meta mark`); later packets are matched by `ct mark` in nftables or by `bpf_skb_ct_lookup` at TC ingress. Check which `nf_conn` fields eBPF can read on 6.12, that teardown with `conntrack -D` works, and how it handles hazards 1, 2 and 5. Report to the owner before M1.

## M0 results (1 December 2026)

Debian 13, kernel 6.12.69, Docker 29.2.1, Aya 0.16.0, bpf-linker 0.13.0, 2 CPUs. Evidence: `tests/lab/run.sh` (40 tests) and `tests/lab/bench.sh`.

| # | Result |
|---|---|
| 1 | **Confirmed.** tcx links pinned per interface; on restart the agent swaps the program behind the pinned link (`bpf_link_update`). A 50 Mbit/s UDP stream lost no packets across two agent kills, and an established TCP connection stayed up. |
| 2 | **Not done.** The classifier is checked by a property test that compares the compiled tables with the reference evaluator in userspace (400 random policies × 64 packets). Running the real program through `BPF_PROG_TEST_RUN` is still to do. |
| 3 | **Confirmed in effect.** A 4,000-byte UDP datagram fragments on the way in and on the way back, and arrives. The egress guard drops forwarded packets without APPROVED, so the reassembled packet must carry the first fragment's mark. A fragmented datagram on a denied path does not arrive. |
| 4 | **Not done.** NFQUEUE belongs to domain filtering (now M5). Note: `nfnetlink_queue` is not loaded on this host, and a container cannot load modules. |
| 5 | **Confirmed.** nftables-generated resets reach the client: at TC egress they have mark 0 and ingress ifindex 0, so the egress guard passes them as local, and they create no flow state (hazard 1 test). |
| 6 | **Confirmed.** Aya exposes the raw `bpf_fib_lookup` helper. `BPF_FIB_LOOKUP_SKIP_NEIGH` works; a local destination returns "not forwarded", which maps to zone `node`. |
| 7 | Deferred by the owner. |
| 8 | **Confirmed, with a finding.** `NET_ADMIN`, `BPF` and `PERFMON` suffice without `--privileged`, with Docker's default seccomp and AppArmor profiles. **But** the default AppArmor profile denies writes under `/sys/fs/*`, so pins in a container at `/sys/fs/bpf` fail with "Permission denied". Bind-mount the host's `/sys/fs/bpf` at `/run/rustynail/bpf` instead (now the agent's default). |
| 9 | **Done, indicative only** (see below). Flowtables not tried yet. |
| 10 | **Blocked in Aya.** The kfuncs (`bpf_skb_ct_lookup`, `bpf_ct_release`) exist on this kernel, but in the `nf_conntrack` *module's* BTF (`CONFIG_NF_CONNTRACK=m`). Aya 0.16 resolves kfuncs only against vmlinux BTF, so TC programs written with Aya cannot call them without changes to Aya. The nftables half (`ct mark`) needs no kfunc but cannot stop TC ingress classifying every packet. The approved design (eBPF flow tables) was therefore kept for M1. Owner to decide whether this is worth pursuing. |

### Benchmark (`tests/lab/bench.sh 3`, median of 3)

| Node mode | TCP, 1 stream | UDP, 64-byte | TCP connections |
|---|---|---|---|
| Plain forwarding + NAT (conntrack on) | 4.6 Gbit/s | 23.1 kpps | 478/s |
| nftables-only firewall, same rules | 4.8 Gbit/s | 26.0 kpps | 447/s |
| RustyNail | 4.3 Gbit/s | 22.1 kpps | 459/s |

- The host has 2 CPUs shared by iperf3, the containers and other services. Figures moved by about 10% between runs (nftables-only beat plain forwarding in this run), so the lab can detect large regressions but not settle the 90% target.
- A first run measured RustyNail at 3.7 Gbit/s TCP. Two changes brought it to 4.3: loading each header in one helper call, and leaving the flow id out of the mark once the reply tuple is recorded (egress then skips two hash lookups).
- UDP rates are limited by the iperf3 receiver; above about 100 Mbit/s of 1,200-byte datagrams, the server's socket buffer overflows (`RcvbufErrors`), with or without RustyNail.
- So far there is no evidence that the eBPF layer is faster than nftables alone. Real figures need dedicated or cloud VMs (owner approval needed).

### Implementation choices made in M1

- **Policy changes re-check flows lazily.** Each flow stores the policy generation that approved it. When a packet finds a flow from an older generation, the program re-evaluates the flow's original tuple against the new policy and either keeps it (with the new rule id) or deletes it. No userspace sweep is needed. This differs slightly from the plan's wording ("flows whose allowing rule was removed or changed are torn down"): a flow whose rule changed but is still allowed by the new policy keeps running.
- **Traffic to the node itself:** eBPF classifies it with out zone `node` but never drops it. Allowed packets are marked APPROVED; rejects are marked REJECT; everything else passes unmarked, and the nftables input chain decides (established/related, APPROVED, DHCP, neighbour discovery, admin SSH sources; otherwise drop). This keeps replies to the node's own connections working.
- **Egress guard** also drops forwarded packets (ingress ifindex not 0) that lack APPROVED, so a flushed nftables ruleset cannot open forwarding.
- **IPv6:** only ICMPv6 to link-local or multicast addresses passes; everything else is dropped at ingress, including IPv6 traffic to the node. MLD reports (hop-by-hop header) are dropped too; harmless in the lab.
- **The tuple map stores IPv4 as IPv4-mapped IPv6**, so the key layout is ready for IPv6.
- **Layer-3 interfaces** (no Ethernet header, e.g. WireGuard) are not handled yet; the program assumes Ethernet.
- **In the lab, a shell loop in the node container restarts the agent**, so tests can kill it without destroying the container's network namespace. In production (host networking) the namespace is the host's, and a container restart has the same effect.

## M2 implementation choices (1 December 2026)

- **Crates.** `crates/proto` (tonic 0.14 + prost; protoc is vendored by `protoc-bin-vendored`, so no system protobuf compiler) and `crates/console` (axum 0.8, axum-server with rustls, sqlx 0.9 runtime queries, rcgen 0.14, argon2 0.6). One TLS crypto provider everywhere: ring.
- **Two listeners.** HTTPS API on 8443 (your certificate, or a self-signed one kept in the data directory). Node gRPC on 8444 with mutual TLS; the server certificate is signed by the node CA with the fixed name `rustynail-console`, so nodes need not know the console's DNS name.
- **Enrollment.** Join token `rn1.<secret>.<CA sha256>`, one-time, 24 h default, only its hash stored. The node reads the console's chain over an unverified TLS handshake, keeps the CA only if its fingerprint matches the token, then enrolls over a verified connection. The node generates a P-256 key; the console takes only the public key from the CSR and sets the subject to the node id. Certificates last 90 days; the node renews with a new key when 30 days are left, and older certificates then stop working a day later.
- **Revocation** is checked on every gRPC call against `node_certs` and `nodes` (not with a CRL), and revoking closes the node's stream at once. A revoked node keeps enforcing its last policy.
- **Policy identity.** The hash is sha256 of the policy crate's canonical JSON. The node refuses a policy whose JSON does not hash to the sent value, or that does not re-serialise to the same JSON (catches version skew).
- **Commit-confirm (hazard 4).** The node saves a rollback point (`pending.json`, `rollback.toml`), applies, reports `applied` on the existing stream, then calls `Confirm` over a new TCP and TLS connection, retrying until the deployment's timeout (default 60 s, per deployment). If it fails or the console refuses, the node restores the previous policy (or none: forward nothing) and reports `rolled_back`. If the agent dies during the window, it rolls back at the next start. The outcome is kept in `last_result.json` and sent in every Hello, so a rolled-back version is not pushed again after a reconnect. Lab test: a separate nft table in node2 drops new connections to the console; the old stream survives and only the confirm fails.
- **Operator rollback** is deploying an earlier version; `POST /api/versions/{id}/restore` copies a version back into the draft.
- **Rollout states per node:** pending, sent, applied, confirmed, failed, rolled_back (and "superseded" in a deployment's view). Deployments go to all nodes, a group or one node at once; staged (canary) rollout is not built.
- **Access control.** Every route is in one table (`ROUTES` in `api/mod.rs`) with Public, User or Admin; the middleware refuses routes not in the table. A test checks that every changing route is Admin except the caller's own session and account routes and the packet simulator, and walks every route as a read-only user (403), signed out (401) and without a CSRF token (403).
- **Sessions** are server-side (random token in a `__Host-` cookie, Secure, HttpOnly, SameSite=Strict; only its hash stored), 2 h idle, 24 h absolute. CSRF: a per-session token in `x-csrf-token` on every changing request. Login: 20 attempts per 10 minutes per address, account lock for 15 minutes after 5 failures, constant-time path for unknown users. TOTP (RFC 6238, SHA-1, 6 digits, ±1 step, no code reuse). Passwords at least 12 characters, Argon2id.
- **Deployment secret** derives (Argon2id, stored salt) an AES-256-GCM key that seals the CA key and TOTP secrets. A known sealed value detects a wrong secret at start.
- **Audit log** is append-only by database triggers (UPDATE, DELETE and TRUNCATE raise errors). Audit writes happen after the change and are logged if they fail; they are not in the same transaction.
- **Metrics.** Nodes send counter and rule-hit increments every 10 s; the console adds them into `metrics_1m` (node, minute, name, value), partitioned by day. A job every minute recomputes the last three hours of `metrics_1h`, creates partitions ahead and drops expired ones (retention in settings: 7 days of minutes, 90 days of hours, 14 days of events). Events (drops and rejects) are capped at 500 per 2 s batch per node; the rest are counted as `events_suppressed`.
- **Alerts** are computed on request: node offline, flow table above the configured percentage, deployment failed or rolled back, drift (enforcing something other than the confirmed deployment), certificate expiring within 14 days.
- **Not built in M2:** OpenAPI spec and generated client (needed for M3), staged rollout, Prometheus endpoint on the node, domain reports (M5).

## M3 implementation choices (1 December 2026)

**Verified 2 December 2026:** `tests/lab/m3.sh` from a clean rebuild: 88 lab checks and both browser tests pass (about 2 minutes of browser tests on the owner's busy 2-CPU machine). The browser tests found one UI bug, now fixed: after a save the console returns reformatted TOML, the editor still counted as unsaved, and Publish stayed disabled.

- **Stack:** React 19, TypeScript 6, Vite 8, TanStack Query 5, React Router 8, uPlot for time series. Versions pinned exactly in `web/package.json` with a lockfile. TypeScript 7 (the native compiler) was skipped as too new.
- **Served by the console** from the same HTTPS origin. `web/dist` is embedded in the binary with rust-embed (debug builds read it from disk). Unknown `/api/...` paths stay JSON 404s; any other GET serves a file or `index.html`, so deep links work. Hashed assets are cached for a year; `index.html` is `no-store`.
- **CSP unchanged** (`script-src 'self'`, `style-src 'self'`): no inline scripts or style attributes in the built page. React and uPlot set styles through the CSSOM, which CSP allows. The browser tests fail on any CSP violation.
- **API client is hand-written and typed** (`web/src/api.ts`), not generated from an OpenAPI spec as the plan says. The spec is still not built; generating the client from it is the remaining step.
- **Read-only users** get the same pages without the controls that change things. Users, audit log and settings are hidden and show "Not available" if opened directly. The server enforces all of this anyway (M2 tests).
- **Lab access:** the console joins one extra, non-internal Docker network so its port 8443 can be published, on 127.0.0.1 by default. `UI_BIND=0.0.0.0` exposes it to the LAN. Nothing else in the lab is reachable from outside.
- **Browser tests** (`web/e2e/ui.spec.ts`, Playwright with the installed Google Chrome) run after the M2 lab has set things up. As admin, every page is used, including editing and publishing a policy, deploying it to node1 until it confirms, events filters, users, audit, settings and two-factor enrolment. As read-only, every page opens with no change controls, admin pages are refused, and a direct API write returns 403. Not covered in the browser: first-time setup (done through the API by m2.sh) and signing in with a two-factor code.

## Rule-count benchmark (2 December 2026)

`tests/lab/rulebench/bench.py 5`: one node in Docker, veth, random config order each round, load average about 6-12 on 2 CPUs. Medians at 1,000 rules:

| Config | New flows kpps (min-max) | TCP Gbit/s (min-max) | 64-byte UDP sent kpps | UDP loss % |
|---|---|---|---|---|
| no firewall | 28.07 (23.14-29.21) | 4.65 (3.66-5.44) | 27.38 | 4.42 |
| nftables, linear | 8.49 (8.19-8.85) | 4.82 (4.57-4.91) | 26.89 | 2.61 |
| nftables, sets | 24.42 (22.52-26.84) | 4.64 (4.56-5.70) | 25.91 | 2.95 |
| nftables, linear + flowtable | 7.87 (7.76-8.35) | 5.75 (5.40-6.05) | 34.26 | 7.66 |
| RustyNail | 18.81 (18.04-20.76) | 4.47 (2.74-4.65) | 23.67 | 1.66 |

RustyNail's new-flow rate does not fall as rules grow (17-19 kpps at 10, 100 and 1,000) and beats a linear list at 1,000, but is below sets. Limits: exact-match rules favour sets; overlapping ranges and sets + flowtable were not tested; veth shows relative cost only; the received-packet count is slightly above the sent count in most configs (a few packets per 40,000, not explained).
