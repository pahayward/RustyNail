# Handoff to the Debian machine

Written 1 December 2026.

## Start here

Open the repository in Claude Code on the Debian machine and send:

> Read CLAUDE.md and the files it lists, run tests/lab/run.sh, then continue with the next step under "State" in docs/HANDOFF.md.

## State

- Planning is complete and [PLAN.md](PLAN.md) is approved.
- On 1 December 2026 the plan was reviewed and the owner made four decisions (listed in PLAN.md under "Owner's decisions after the plan review"). The owner will review those edits.
- **M0 and M1 are built (first version), not yet committed.** The node agent forwards IPv4 between zones from a local policy file: eBPF classifier and flow tracking, NAT and port forwards, the nftables guard, counters, events and the CLI. `tests/lab/run.sh` passes all 40 tests on this machine (Debian 13, kernel 6.12.69). The policy crate's property test passes.
- M0 results, the benchmark and the implementation choices made in M1 are in [DESIGN-NOTES.md](DESIGN-NOTES.md#m0-results-1-december-2026).
- **M2 (console backend) is built, not yet committed.** `rustynail-console` (Axum HTTPS API, PostgreSQL, gRPC over mutual TLS for nodes) and the agent's console client. `tests/lab/m2.sh` passes all 88 checks (console, PostgreSQL and two nodes): both enroll with join tokens, receive and confirm policy, a policy node2 cannot confirm over a new connection rolls back by itself, the operator rolls node1 back by deploying an earlier version, and a read-only user gets 403 on the change routes. `cargo test -p rustynail-console` (needs a test PostgreSQL, see README) walks every route in the access table as a read-only user. Certificate renewal was never tested. The M1 lab (`run.sh`) was not re-run after the agent and eBPF map-size changes: the `rustynail-lab` containers (created 1 December 2026 13:51 UTC, origin unknown) are still up and the script would tear them down; that needs the owner's permission. M2 choices are in [DESIGN-NOTES.md](DESIGN-NOTES.md#m2-implementation-choices-1-december-2026).
- **M3 (web UI) is built, not yet committed.** `tests/lab/m3.sh` passed from a clean rebuild on 2 December 2026: 88 lab checks, then both browser tests (admin and read-only) in Chrome. Not covered in the browser: first-time setup and two-factor sign-in. The API client is hand-written, not generated from an OpenAPI spec as the plan says. Choices are in [DESIGN-NOTES.md](DESIGN-NOTES.md#m3-implementation-choices-1-december-2026).
- **Owner's decisions, 8 December 2026:** keep the eBPF data plane as it is for now, although the rule-count benchmark (DESIGN-NOTES) shows nftables sets ahead of RustyNail at 1,000 exact-match rules. The hand-written UI API client is accepted for now (OpenAPI spec deferred).
- **For the owner to decide:**
  1. The benchmark shows no speed gain over an nftables-only firewall on this 2-CPU lab (RustyNail about 90% of nftables-only TCP throughput, noise about 10%). Proper figures need dedicated or cloud VMs, which are billable.
  2. The conntrack-as-state trial is blocked: the kfuncs are in the `nf_conntrack` module's BTF, which Aya 0.16 does not search. M1 therefore uses the approved eBPF flow tables. The M0 plan said to report this before M1; it is reported here, after M1 was built on the unchanged design.
  3. Policy changes re-check flows against the new policy instead of tearing down every flow whose rule changed (see DESIGN-NOTES).
  4. M2 was built before the owner reviewed items 1-3 (the owner asked for it with `/goal do M2`).
- Not done from M0: BPF test-run of the real program, NFQUEUE (moved with domain filtering to M5), (nftables flowtables are now in the rule-count benchmark).
- Not done in M2 (listed in DESIGN-NOTES): OpenAPI spec (deferred by the owner; the M3 UI client is hand-written), staged/canary rollout, Prometheus metrics on the node, console-side certificate revocation lists (revocation is checked per call against the database instead).
- Next step: the owner decides the items above, then M4.

## Original request (owner's words)

> I want a portable firewall for use in cloud services - the architecture is in two parts at least ideally; there is a core which is the firewall itself; it accepts incoming traffic from however many ports incoming (so acting as a default gateway), inspects it and then forwards it onto it's destination if allowed. The core should be written in rust - you can pick any technology for the core, but ideally rust for maintenance purposes, perhaps libpcap (the wireshark library for packet capture). The firewall component should be given performance priority. It should not drop packets of course if you use libpcap/ncap whatever. The second component is a configuration and reporting interface - so firewall management, statistics (ingress, forwarded, blocked, rules), config etc, with user management, admin roles, read only roles for users. The solution should be secure, performant, deployable by docker to any cloud infrastructure.

## Questions already answered

| Question | Chosen | Declined |
|---|---|---|
| Engine, given libpcap cannot block packets | Rust eBPF | nftables with a Rust agent; Rust userspace engine |
| Inspection depth | Network and ports **plus domain filtering** | Network and ports only; intrusion detection signatures |
| Console technology | Rust API + React | ASP.NET Core + Blazor; server-rendered Rust |
| Firewalls per console | Many nodes | Single firewall; fleet with failover |
| Test the conntrack-only design and benchmark nftables alone in M0? | Yes | |
| When to build domain filtering | Last (M5) | Second (old M2) |
| Where to test first | Docker lab only; cloud later | A cloud VM after M1 |
| Packaging for node hosts | Docker only | Native .deb/VM image as the main option |
| Test production host-network mode in a local VM before M4 | Not for now | |

Not yet asked: which cloud to test first (once cloud testing starts), how urgent IPv6 is, and whether QUIC blocking should be a global switch or scoped to the traffic covered by domain rules.

## Debian setup

### Machine

- Debian 13 (kernel 6.12). Debian 12 needs a backports kernel of 6.6 or later.
- Preferably a disposable VM. Lab tests need root (namespaces, eBPF, nftables), and root access given to an agent amounts to control of that machine. The owner decides how to grant it.

Check the kernel:

```sh
uname -r
grep -E 'CONFIG_(BPF_SYSCALL|NET_CLS_BPF|NET_SCH_INGRESS|DEBUG_INFO_BTF|NETFILTER_NETLINK_QUEUE|NFT_QUEUE|NET_PKTGEN)=' /boot/config-$(uname -r)
```

### Packages

Package names and versions are from memory; confirm them with `apt`.

```sh
sudo apt update
sudo apt install -y build-essential pkg-config git curl ca-certificates rustup \
  nftables iproute2 conntrack ethtool tcpdump bpftool iperf3 dnsutils \
  protobuf-compiler nodejs npm postgresql
rustup toolchain install stable
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
```

- `bpf-linker` may need LLVM development packages; follow its README.
- Add `~/.cargo/bin` to `PATH`.
- Check the Node version against the chosen Vite release.
- Install Docker Engine with Compose v2. The lab runs in Docker from M0.
- `netperf` is in Debian's `non-free` section.

### What this machine actually needed (1 December 2026)

- No sudo: the user is in the `docker` group, so builds run as the user and the lab runs in containers.
- Rust 1.99.1 (pinned in `rust-toolchain.toml`; Aya 0.16 needs 1.98 or later), and `nightly-2026-10-23` with `rust-src` for the eBPF crate (the nightly bpf-linker 0.13.0 was tested with).
- bpf-linker 0.13.0 as the static release binary in `~/.local/bin` (no LLVM packages needed).
- Docker 29 with Compose. In containers, bind-mount the host's `/sys/fs/bpf` at `/run/rustynail/bpf`: the default AppArmor profile blocks writes under `/sys/fs`.
- Not needed so far: clang, bpftool, protoc, PostgreSQL, nftables on the host (the node image has it).

### Do not lock yourself out

Run every policy, guard table and eBPF attachment **inside lab network namespaces** (the lab containers' own namespaces). Never start the node container with `--network host` on this machine. Applying them to the machine's real interfaces can cut off SSH and Docker networking. Give each lab run its own bpffs pin directory, and make teardown remove it.

## M0 checklist (done; results in DESIGN-NOTES.md)

1. Check kernel and tools as above.
2. Look up current crate versions (see research note below) and pin them.
3. Create the Cargo workspace from the plan's layout, with a pinned nightly for `crates/ebpf`.
4. Build a one-command Docker lab: client, node and server containers on two internal Docker networks, with client and server routing through the node.
5. Load a packet-counting TC program in the node container's namespace.
6. Work through "Verify in M0" in [DESIGN-NOTES.md](DESIGN-NOTES.md#verify-in-m0), including the nftables-only benchmark and the conntrack-state spike (items 9 and 10).
7. Report results to the owner, especially anything that contradicts the design.

## Research notes

From web search summaries, not full reading of the pages.

- XDP without fragment support has a driver-dependent MTU ceiling, which supports using TC: [eBPF XDP documentation](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_XDP/), [AWS ENA driver documentation](https://docs.kernel.org/6.13/networking/device_drivers/ethernet/amazon/ena.html).
- Aya's latest version was unclear: one source showed 0.14.0, another suggested 0.16.0. Check [the repository](https://github.com/aya-rs/aya) or crates.io.

## Working agreements

- Build milestones in order; each ends working and tested.
- Commit and push only when the owner asks.
- Ask before creating billable cloud resources.
- Report M0 findings that contradict the design before changing direction.
