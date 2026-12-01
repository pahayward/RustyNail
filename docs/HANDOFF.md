# Handoff to the Debian machine

Written 1 December 2026.

## Start here

Open the repository in Claude Code on the Debian machine and send:

> Read CLAUDE.md and the files it lists, check the machine against the setup section of docs/HANDOFF.md, then start milestone M0.

## State

- Planning is complete and [PLAN.md](PLAN.md) is approved.
- No code, workspace or tests exist. Nothing has been verified on a Linux kernel.
- Next step: M0.

## Original request (owner's words)

> I want a portable firewall for use in cloud services - the architecture is in two parts at least ideally; there is a core which is the firewall itself; it accepts incoming traffic from however many ports incoming (so acting as a default gateway), inspects it and then forwards it onto it's destination if allowed. The core should be written in rust - you can pick any technology for the core, but ideally rust for maintenance purposes, perhaps libpcap (the wireshark library for packet capture). The firewall component should be given performance priority. It should not drop packets of course if you use libpcap/ncap whatever. The second component is a configuration and reporting interface - so firewall management, statistics (ingress, forwarded, blocked, rules), config etc, with user management, admin roles, read only roles for users. The solution should be secure, performant, deployable by docker to any cloud infrastructure.

## Questions already answered

| Question | Chosen | Declined |
|---|---|---|
| Engine, given libpcap cannot block packets | Rust eBPF | nftables with a Rust agent; Rust userspace engine |
| Inspection depth | Network and ports **plus domain filtering** | Network and ports only; intrusion detection signatures |
| Console technology | Rust API + React | ASP.NET Core + Blazor; server-rendered Rust |
| Firewalls per console | Many nodes | Single firewall; fleet with failover |

Not yet asked: which cloud to test first, how urgent IPv6 is, and whether QUIC blocking should be a global switch or scoped to the traffic covered by domain rules.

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
- Install Docker Engine with Compose v2 for images (needed by M5).
- `netperf` is in Debian's `non-free` section.

### Do not lock yourself out

Run every policy, guard table and eBPF attachment **inside lab network namespaces**. Applying them to the machine's real interfaces can cut off SSH and Docker networking. Give each lab run its own bpffs pin directory, and make teardown remove it.

## M0 checklist

1. Check kernel and tools as above.
2. Look up current crate versions (see research note below) and pin them.
3. Create the Cargo workspace from the plan's layout, with a pinned nightly for `crates/ebpf`.
4. Build a one-command lab: client, node and server namespaces joined by veth pairs.
5. Load a packet-counting TC program in the node namespace.
6. Work through "Verify in M0" in [DESIGN-NOTES.md](DESIGN-NOTES.md#verify-in-m0).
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
