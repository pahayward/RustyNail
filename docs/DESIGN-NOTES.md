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
7. Interaction with Docker's forward chain.
8. `NET_ADMIN`, `BPF` and `PERFMON` suffice in a container (seccomp, AppArmor, bpffs mount) without `--privileged`.
